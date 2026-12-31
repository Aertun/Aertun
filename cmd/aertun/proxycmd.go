// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

// `aertun proxy`: an MCP server that speaks over stdio, run behind this
// deployment's policy (internal/toolpolicy). The agent's host starts the
// proxy where it would have started the server, and the proxy starts the
// server. Every tools/call passes through three checks before the server
// sees it:
//   - the kill switch, the same one the hook and the witness obey;
//   - the policy: first match wins, then the default;
//   - the audit log, which must take the decision first.
//
// A call allowed goes on as it came. A call to redact goes on with its
// named fields masked. A denied call is answered with JSON-RPC error
// -32001, and one held for approval with -32002, naming the rule (codes
// as mcp-gate answers them). Each call the policy decides gets an audit
// record and an AEP receipt from the gateway's vantage, signed with the
// proxy's key: with the outcome its response showed, refused, or none
// when no response came by --deadline. Refusals are receipted and
// recorded within a rate per agent, so an agent retrying in a loop fills
// neither log. A redacted call's receipt is for the arguments the server
// got, and its audit record holds both digests. A message refused before
// it is decided, as malformed, is answered and counted.
//
// What reaches the server is what the proxy read:
//   - a message that is not strict JSON (two members of one name, invalid
//     UTF-8, a lone surrogate) is refused;
//   - so is one with two members whose names differ only in case, at any
//     depth, or with a protocol member (method, params, id, name,
//     arguments) spelt in another case: a server in Go reads names
//     whatever their case, and would read another member than the one
//     examined;
//   - so is a batch, which MCP dropped and which would carry a tool call
//     past the policy;
//   - a request may not reuse an id still waiting, whatever its method, so
//     a response is credited to the call it answers.
//
// Only tools/call is governed: resources/read, prompts/get and the rest
// pass unexamined, as does a task's later result (a task-augmented call is
// receipted when the task is made). A server that reads JSON inside a
// string argument, as some Python servers do for a parameter not typed as
// text, reads data the policy saw as text.
//
// There is no fail-open. The policy is checked when it loads, so deciding
// cannot fail. What can fail is recording the decision, and a call whose
// decision cannot be recorded is refused.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aertun/aertun/internal/aep"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/inverse"
	"github.com/aertun/aertun/internal/jcs"
	"github.com/aertun/aertun/internal/receiptlog"
	"github.com/aertun/aertun/internal/scitt"
	"github.com/aertun/aertun/internal/toolpolicy"
)

const proxyUsage = `usage: aertun proxy --policy F --agent NAME --target URI --issuer URI --key F [--inverses F] [--allow-unregistered] [--deadline 10m] -- COMMAND [ARG...]`

// The JSON-RPC errors the proxy answers with: mcp-gate's two for a
// policy's refusal, and JSON-RPC's own.
const (
	rpcDenied   = -32001 // a rule, or the kill switch, refused the call
	rpcApproval = -32002 // a rule wants a person to approve the call
	rpcParse    = -32700
	rpcInvalid  = -32600
	rpcParams   = -32602
	rpcInternal = -32603
)

const (
	proxyMaxLine     = 4 << 20  // one message from the agent
	proxyMaxID       = 256      // a request's id, as written
	proxyMaxWaiting  = 10000    // requests other than tool calls waiting for their responses
	proxyMaxResponse = 64 << 20 // a server's line read for its outcome; a longer one passes unread
)

// proxyStopWait is how long the server is given at each step of stopping
// it: after its input closes, and after SIGTERM.
var proxyStopWait = 5 * time.Second

// killSwitchRule is the rule a kill switch refusal names.
const killSwitchRule = "__kill_switch__"

// Where the agent's messages come from and its answers go: the agent's
// host, which started the proxy.
var (
	proxyStdin  io.Reader = os.Stdin
	proxyStdout io.Writer = os.Stdout
)

func cmdProxy(root string, args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	policyAt := fs.String("policy", "", "the policy, a JSON file: rules, the first match deciding, and a default")
	agent := fs.String("agent", "", "the agent the proxy carries calls for, as registered here (aertun agent add)")
	target := fs.String("target", "", "the server, as its own receipts and the agent's name it: a URI")
	issuer := fs.String("issuer", "", "the proxy's issuer URI, as its receipts name it")
	keyAt := fs.String("key", "", "the dual signing key the proxy's receipts are signed with (aertun content keygen makes one)")
	allowUnregistered := fs.Bool("allow-unregistered", false, "let an agent the registry does not hold act, receipted, instead of refusing it")
	deadline := fs.Duration("deadline", 10*time.Minute, "how long a call may wait for its response before it is receipted with no outcome")
	inversesAt := fs.String("inverses", "", "how the server's tools are undone (aertun/inverse/v1): what to capture before a call, and the calls that undo it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	command := fs.Args()
	if *policyAt == "" || *agent == "" || *target == "" || *issuer == "" || *keyAt == "" || len(command) == 0 {
		return errors.New("proxy needs --policy, --agent, --target, --issuer, --key, and the server's command after --\n" +
			proxyUsage)
	}
	if err := scitt.CheckClaim("issuer", *issuer); err != nil {
		return err
	}
	if *deadline < time.Second || *deadline > 24*time.Hour {
		return errors.New("--deadline is between 1s and 24h")
	}
	if err := (aep.Receipt{Action: aep.Action{Target: *target, Tool: "-"}, Vantage: "gateway",
		At: time.Now(), Actor: *agent}).Check(); err != nil {
		return fmt.Errorf("--target and --agent must be names a receipt can hold: %w", err)
	}
	caller := resolveCaller(root, flagToken)
	// Tune, as the witness: each receipt is signed in a party's name and
	// appended to this deployment's log, and the kill switch is applied.
	if err := authorise(root, caller, auth.ActTune, auth.AreaSecurity); err != nil {
		return err
	}
	dir := filepath.Join(root, "receipts")
	if !receiptlog.Exists(dir) {
		return errors.New("there is no receipt log here: aertun receipt init --log-name URI sets one up")
	}
	raw, err := readPolicy(*policyAt)
	if err != nil {
		return err
	}
	policy, err := toolpolicy.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", *policyAt, err)
	}
	l, err := receiptlog.Open(dir, "")
	if err != nil {
		return err
	}
	k, err := loadSigningKey(*keyAt)
	if err != nil {
		return err
	}
	signer, _, err := receiptlog.Signers(k)
	if err != nil {
		return err
	}
	var inv *inverse.Spec
	var invSum [32]byte
	if *inversesAt != "" {
		b, err := readPolicy(*inversesAt)
		if err != nil {
			return err
		}
		if inv, err = inverse.Parse(b); err != nil {
			return fmt.Errorf("%s: %w", *inversesAt, err)
		}
		if inv.Target != *target {
			return fmt.Errorf("%s is for %s, and this proxy's server is %s", *inversesAt, inv.Target, *target)
		}
		invSum = sha256.Sum256(b)
	}
	if policy.Default == toolpolicy.Allow {
		fmt.Fprintf(os.Stderr, "aertun proxy: %s allows by default: a call no rule names goes ahead\n", *policyAt)
	}
	sum := sha256.Sum256(raw)
	var sid [16]byte
	rand.Read(sid[:])
	p := &mcpProxy{
		rec:    newGatewayRecorder("proxy", root, dir, l, signer, *issuer, *allowUnregistered, *deadline),
		policy: policy, session: toolpolicy.NewSession(), sessionID: hex.EncodeToString(sid[:]),
		agent: *agent, target: *target, out: proxyStdout,
		audit: func(r audit.Record) error { return recordE(root, r) },
	}
	if inv != nil {
		p.inverses = newProxyInverses(inv, root)
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = serverEnv(os.Environ())
	cmd.Stderr = os.Stderr
	toServer, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	fromServer, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		p.rec.close()
		return fmt.Errorf("the server would not start: %w", err)
	}
	detail := map[string]string{"agent": *agent, "target": *target, "issuer": *issuer, "session": p.sessionID,
		"policy": policy.Name, "policy_version": policy.Version, "policy_sha256": hex.EncodeToString(sum[:]),
		"server": filepath.Base(command[0])}
	if inv != nil {
		detail["inverses_sha256"] = hex.EncodeToString(invSum[:])
	}
	if err := recordE(root, caller.auditRecord("proxy.started", *target, audit.Success, detail)); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		p.rec.close()
		return err
	}
	fmt.Fprintf(os.Stderr, "aertun proxy: %s for %s, under %s (%d rules, default %s)\n",
		filepath.Base(command[0]), *agent, policy.Name, len(policy.Rules), policy.Default)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// A host that goes away leaves a closed pipe: writing to it must be an
	// error to handle, not a signal that ends the proxy with its receipts
	// unwritten. Notify, not Ignore: an ignored signal is inherited across
	// exec, and the server and every pipeline it runs would lose it too.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	terminate := func(kill bool) {
		if kill {
			cmd.Process.Kill()
			return
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			cmd.Process.Kill() // no SIGTERM to send, as on Windows
		}
	}
	runErr := p.run(ctx, proxyStdin, toServer, fromServer, cmd.Wait, terminate)
	p.rec.sweep(true)
	p.rec.close()

	st, d := p.rec.stats(), p.decided()
	detail["receipted"], detail["refused"] = fmt.Sprint(st.receipted), fmt.Sprint(st.refused)
	detail["unanswered"], detail["failed"] = fmt.Sprint(st.unanswered), fmt.Sprint(st.failed)
	detail["unreceipted_refusals"], detail["malformed"] = fmt.Sprint(st.quiet), fmt.Sprint(d.malformed)
	rerr := recordE(root, caller.auditRecord("proxy.stopped", *target, audit.Success, detail))
	fmt.Fprintf(os.Stderr, "aertun proxy stopped: %d allowed, %d redacted, %d denied, %d held for approval, "+
		"%d refused by the kill switch, %d messages refused as malformed; %d receipted, %d refused "+
		"(%d more past the rate, unreceipted), %d with no response in time, %d could not be written\n",
		d.allowed, d.redacted, d.denied, d.held, d.killed, d.malformed,
		st.receipted, st.refused, st.quiet, st.unanswered, st.failed)
	return errors.Join(runErr, rerr)
}

// readPolicy reads a policy file, bounded.
func readPolicy(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, toolpolicy.MaxPolicy+1))
	if err != nil {
		return nil, err
	}
	if len(b) > toolpolicy.MaxPolicy {
		return nil, fmt.Errorf("%s is over %d bytes", path, toolpolicy.MaxPolicy)
	}
	return b, nil
}

// serverEnv is the proxy's environment without Aertun's own variables:
// the server is another program, and a token or a passphrase meant for
// this one is not its to read.
func serverEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		if !strings.HasPrefix(strings.ToUpper(kv), "AERTUN_") {
			out = append(out, kv)
		}
	}
	return out
}

// mcpProxy carries one agent's session with one server.
type mcpProxy struct {
	rec       *gatewayRecorder
	policy    *toolpolicy.Policy
	session   *toolpolicy.Session
	sessionID string
	agent     string
	target    string
	audit     func(audit.Record) error

	outMu sync.Mutex
	out   io.Writer // to the agent

	mu      sync.Mutex
	count   proxyStats
	waiting map[string]time.Time // requests other than tool calls, by id, until answered

	inverses *proxyInverses // nil without --inverses
}

type proxyStats struct{ allowed, redacted, denied, held, killed, malformed int }

func (p *mcpProxy) decided() proxyStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.count
}

func (p *mcpProxy) tally(n *int) {
	p.mu.Lock()
	*n++
	p.mu.Unlock()
}

// run carries messages both ways until the agent or the server is done,
// or the proxy is told to stop. Then it takes no new call, closes the
// server's input, and waits for the server to end: sent SIGTERM if it does
// not, then killed. wait is the server process's own, called once nothing
// reads its output.
func (p *mcpProxy) run(ctx context.Context, agent io.Reader, toServer io.WriteCloser, fromServer io.ReadCloser,
	wait func() error, terminate func(kill bool)) error {
	serverDone := make(chan error, 1)
	agentDone := make(chan error, 1)
	go func() { serverDone <- p.fromServer(fromServer) }()
	go func() { agentDone <- p.fromAgent(agent, toServer) }()
	tick := time.NewTicker(min(p.rec.deadline/4, 30*time.Second))
	defer tick.Stop()
	var agentErr, serverErr error
	// stopped is whether the server's output has stopped being read: it
	// ended, or writing it on to the agent failed.
	stopped := false
	for running := true; running; {
		select {
		case serverErr = <-serverDone:
			stopped, running = true, false
		case agentErr = <-agentDone:
			running = false
		case <-ctx.Done():
			running = false
		case <-tick.C:
			p.rec.sweep(false)
			p.sweepWaiting()
		}
	}
	p.rec.stop()
	toServer.Close()
	if !stopped {
		err, ended := escalate(ctx, serverDone, terminate)
		if !ended {
			// Something the server started still holds its output open.
			fromServer.Close()
			select {
			case err = <-serverDone:
			case <-time.After(proxyStopWait):
				err = errors.New("the server's output stayed open after it was killed")
			}
		}
		serverErr = err
	}
	exited := make(chan error, 1)
	go func() { exited <- wait() }()
	werr, ended := escalate(ctx, exited, terminate)
	if !ended {
		werr = errors.New("it did not end, even killed")
	}
	if werr != nil {
		werr = fmt.Errorf("the server: %w", werr)
	}
	return errors.Join(agentErr, serverErr, werr)
}

// escalate waits for done, sending the server SIGTERM after proxyStopWait
// and killing it after as long again, and reports whether done came. Once
// the proxy has been told to stop, each step comes at once, or after half
// a second: the host that told it may kill it soon, and the receipts are
// still to be written.
func escalate(ctx context.Context, done <-chan error, terminate func(kill bool)) (error, bool) {
	hurry := ctx.Done()
	if ctx.Err() != nil {
		hurry = nil
	}
	for step := 0; step < 3; step++ {
		pause := proxyStopWait
		if ctx.Err() != nil {
			pause = 500 * time.Millisecond
		}
		t := time.NewTimer(pause)
		select {
		case err := <-done:
			t.Stop()
			return err, true
		case <-t.C:
		case <-hurry:
			t.Stop()
			hurry = nil
		}
		if step < 2 {
			terminate(step == 1)
		}
	}
	return nil, false
}

// expects says whether a request's id is still waiting for its response,
// whatever its method.
func (p *mcpProxy) expects(key string) bool {
	p.mu.Lock()
	_, ok := p.waiting[key]
	p.mu.Unlock()
	return ok || p.rec.holds(key) || p.inverses.own(key)
}

// await keeps a request other than a tool call until its response, and
// reports false when as many are waiting as the proxy keeps.
func (p *mcpProxy) await(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.waiting == nil {
		p.waiting = map[string]time.Time{}
	}
	if len(p.waiting) >= proxyMaxWaiting {
		return false
	}
	p.waiting[key] = p.rec.now()
	return true
}

// answered forgets a request other than a tool call once answered.
func (p *mcpProxy) answered(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.waiting[key]
	delete(p.waiting, key)
	return ok
}

// sweepWaiting forgets requests unanswered past the deadline: a cancelled
// request may never be answered.
func (p *mcpProxy) sweepWaiting() {
	now := p.rec.now()
	p.sweepInverses(now)
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, since := range p.waiting {
		if now.Sub(since) >= p.rec.deadline {
			delete(p.waiting, k)
		}
	}
}

// fromAgent reads the agent's messages, one a line, and handles each.
func (p *mcpProxy) fromAgent(r io.Reader, server io.Writer) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, whole, err := readLine(br, proxyMaxLine)
		switch {
		case !whole:
			p.tally(&p.count.malformed)
			p.reply(nil, rpcInvalid, fmt.Sprintf("aertun: a message over %d bytes is refused", proxyMaxLine), nil)
		case len(line) > 0:
			if werr := p.handle(line, server); werr != nil {
				return werr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// readLine reads one line of at most max bytes, without its line ending.
// A longer one is read to its end and dropped: whole is false.
func readLine(br *bufio.Reader, max int) (line []byte, whole bool, err error) {
	whole = true
	for {
		var chunk []byte
		chunk, err = br.ReadSlice('\n')
		if whole && len(line)+len(chunk) > max+2 {
			whole, line = false, nil
		}
		if whole {
			line = append(line, chunk...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return bytes.TrimSpace(line), whole, err
	}
}

// handle examines one message from the agent. It returns an error only
// when the server can no longer be written to.
func (p *mcpProxy) handle(line []byte, server io.Writer) error {
	if _, err := jcs.Canonicalize(line); err != nil {
		p.tally(&p.count.malformed)
		p.reply(nil, rpcParse, "aertun: the message is not strict JSON, so it is not passed on: "+err.Error(), nil)
		return nil
	}
	if line[0] == '[' {
		p.tally(&p.count.malformed)
		p.reply(nil, rpcInvalid, "aertun: a batch is refused: MCP no longer has them, and a tool call inside "+
			"one would pass unexamined", nil)
		return nil
	}
	f, ok := exactFields(line)
	// A refusal names the request's id when it can be read, so the agent
	// is not left waiting for an answer it will never get.
	var id json.RawMessage
	if _, keyed := requestKey(f["id"]); ok && keyed {
		id = f["id"]
	}
	var whole any
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	if err := d.Decode(&whole); err == nil {
		err = toolpolicy.CheckNames(whole)
		if err != nil {
			p.tally(&p.count.malformed)
			p.reply(id, rpcInvalid, "aertun: "+err.Error(), nil)
			return nil
		}
	}
	var method string
	if !ok || (f["method"] != nil && json.Unmarshal(f["method"], &method) != nil) {
		p.tally(&p.count.malformed)
		p.reply(id, rpcInvalid, "aertun: a message is an object, and its method a string", nil)
		return nil
	}
	if spelt, want := foldedName(f, envelopeNames); spelt != "" {
		p.tally(&p.count.malformed)
		p.reply(id, rpcInvalid, fmt.Sprintf("aertun: %q is not %q: the protocol's members are exact, and a server "+
			"could read the one for the other", spelt, want), nil)
		return nil
	}
	if method == "tools/call" {
		return p.call(server, line, f)
	}
	if method != "" && f["id"] != nil {
		// A request of another kind: its id is kept until answered, so no
		// call can borrow it. One whose id cannot be kept (not a string or
		// a number, or past the bound) is refused: untracked, it could be
		// answered as if it were a call another id spelling names.
		key, ok := requestKey(f["id"])
		if !ok {
			p.tally(&p.count.malformed)
			p.reply(nil, rpcInvalid, fmt.Sprintf("aertun: a request's id is a string or a number of at most %d "+
				"bytes", proxyMaxID), nil)
			return nil
		}
		if p.expects(key) {
			p.tally(&p.count.malformed)
			p.reply(f["id"], rpcInvalid, "aertun: a request with this id is still waiting for its response", nil)
			return nil
		}
		if !p.await(key) {
			p.reply(f["id"], rpcInternal, fmt.Sprintf("aertun: %d requests are waiting for their responses, "+
				"as many as the proxy keeps", proxyMaxWaiting), nil)
			return nil
		}
	}
	return p.send(server, line)
}

// The protocol's member names, by their folded spelling.
var (
	envelopeNames = foldedNames("jsonrpc", "id", "method", "params")
	paramsNames   = foldedNames("name", "arguments", "_meta")
)

func foldedNames(names ...string) map[string]string {
	m := make(map[string]string, len(names))
	for _, n := range names {
		m[toolpolicy.FoldKey(n)] = n
	}
	return m
}

// foldedName finds a member that folds to one of names without being it.
func foldedName(m map[string]json.RawMessage, names map[string]string) (spelt, want string) {
	for k := range m {
		if w, ok := names[toolpolicy.FoldKey(k)]; ok && k != w {
			return k, w
		}
	}
	return "", ""
}

// call decides one tools/call, records the decision, and forwards or
// answers it.
func (p *mcpProxy) call(server io.Writer, line []byte, f map[string]json.RawMessage) error {
	rawID := f["id"]
	key, ok := requestKey(rawID)
	if !ok {
		p.tally(&p.count.malformed)
		if rawID == nil {
			// A notification: it wants no answer, and it does not pass.
			fmt.Fprintln(os.Stderr, "aertun proxy: a tools/call with no id was dropped")
			return nil
		}
		p.reply(nil, rpcInvalid, "aertun: a tool call's id is a string or a number", nil)
		return nil
	}
	if p.expects(key) {
		p.tally(&p.count.malformed)
		p.reply(rawID, rpcInvalid, "aertun: a call with this id is still waiting for its response", nil)
		return nil
	}
	params, ok := exactFields(f["params"])
	if spelt, want := foldedName(params, paramsNames); ok && spelt != "" {
		p.tally(&p.count.malformed)
		p.reply(rawID, rpcInvalid, fmt.Sprintf("aertun: %q is not %q: the protocol's members are exact, and a "+
			"server could read the one for the other", spelt, want), nil)
		return nil
	}
	var tool string
	if !ok || json.Unmarshal(params["name"], &tool) != nil || tool == "" {
		p.tally(&p.count.malformed)
		p.reply(rawID, rpcParams, "aertun: the call names no tool", nil)
		return nil
	}
	asked := params["arguments"]
	if len(asked) > aep.MaxArgs {
		p.tally(&p.count.malformed)
		p.reply(rawID, rpcParams, fmt.Sprintf("aertun: the arguments are over %d bytes, more than a receipt here "+
			"digests, so the call is refused", aep.MaxArgs), nil)
		return nil
	}
	args, err := toolpolicy.DecodeArgs(asked)
	if err != nil {
		p.tally(&p.count.malformed)
		p.reply(rawID, rpcParams, "aertun: "+err.Error(), nil)
		return nil
	}
	digest, err := aep.ArgsDigest(asked)
	if err != nil {
		p.tally(&p.count.malformed)
		p.reply(rawID, rpcParams, "aertun: "+err.Error(), nil)
		return nil
	}
	r := aep.Receipt{Action: aep.Action{Target: p.target, Tool: tool, Args: digest},
		Vantage: "gateway", At: p.rec.now(), Actor: p.agent, Grant: sessionGrant(p.agent, p.sessionID)}
	if err := r.Check(); err != nil {
		p.tally(&p.count.malformed)
		p.reply(rawID, rpcParams, "aertun: the call cannot be receipted, so it is refused: "+err.Error(), nil)
		return nil
	}

	var d toolpolicy.Decision
	if why := p.rec.refusal(p.agent, ""); why != "" {
		d = toolpolicy.Decision{Effect: toolpolicy.Deny, Rule: killSwitchRule, Reason: why}
	} else {
		d = p.policy.Decide(toolpolicy.Call{Tool: tool, Agent: p.agent, Args: args, Posture: p.posture(tool)}, p.session)
	}
	out, sent := line, digest
	if d.Effect == toolpolicy.Redact {
		masked, err := json.Marshal(toolpolicy.RedactArgs(args, d.Redact))
		if err == nil {
			out, err = withArguments(f, params, masked)
		}
		if err == nil {
			sent, err = aep.ArgsDigest(masked)
		}
		if err != nil {
			p.refuse(rawID, r, rpcInternal, "aertun: the arguments could not be redacted, so the call is refused: "+err.Error())
			return nil
		}
		r.Args = sent
	}
	rec := p.decisionRecord(tool, d, digest, sent)

	if d.Effect == toolpolicy.Deny || d.Effect == toolpolicy.RequireApproval {
		// Within the agent's rate, the refusal is receipted and recorded;
		// past it, counted.
		if p.rec.receiptRefusal(r) {
			if err := p.audit(rec); err != nil {
				fmt.Fprintf(os.Stderr, "aertun proxy: a refusal could not be recorded in the audit log: %v\n", err)
			}
		}
		code, n := rpcDenied, &p.count.denied
		switch {
		case d.Rule == killSwitchRule:
			n = &p.count.killed
		case d.Effect == toolpolicy.RequireApproval:
			code, n = rpcApproval, &p.count.held
		}
		p.tally(n)
		msg := fmt.Sprintf("aertun: %s by rule '%s'", d.Effect, d.Rule)
		if d.Rule == killSwitchRule {
			msg = d.Reason
		}
		p.reply(rawID, code, msg, map[string]string{"reason": d.Reason, "rule_id": d.Rule})
		return nil
	}

	stopping, full, taken := p.rec.hold(key, r)
	switch {
	case taken:
		p.tally(&p.count.malformed)
		p.reply(rawID, rpcInvalid, "aertun: a call with this id is still waiting for its response", nil)
		return nil
	case stopping:
		p.reply(rawID, rpcInternal, "aertun: the proxy is stopping", nil)
		return nil
	case full:
		p.refuse(rawID, r, rpcInternal, fmt.Sprintf("aertun: %d calls are waiting for their responses, as many as "+
			"the proxy holds", p.rec.maxPending))
		return nil
	}
	// The decision is recorded before the call goes on: what cannot be
	// recorded does not happen.
	if err := p.audit(rec); err != nil {
		p.rec.release(key)
		p.refuse(rawID, r, rpcInternal, "aertun: the decision could not be recorded in the audit log, so the "+
			"call is refused: "+err.Error())
		return nil
	}
	sentArgs := args
	if d.Effect == toolpolicy.Redact {
		sentArgs = toolpolicy.RedactArgs(args, d.Redact)
	}
	p.captureBefore(server, key, tool, sentArgs, r)
	if err := p.send(server, out); err != nil {
		p.rec.answer(key, "error")
		p.inverseAnswered(key, "error", nil)
		p.reply(rawID, rpcInternal, "aertun: the server can no longer be reached", nil)
		return err
	}
	p.policy.Commit(toolpolicy.Call{Tool: tool, Agent: p.agent, Args: args, Posture: p.posture(tool)}, d, p.session)
	if d.Effect == toolpolicy.Redact {
		p.tally(&p.count.redacted)
	} else {
		p.tally(&p.count.allowed)
	}
	return nil
}

// refuse answers a call the proxy itself could not carry, and receipts
// the refusal.
func (p *mcpProxy) refuse(id json.RawMessage, r aep.Receipt, code int, why string) {
	p.rec.receiptRefusal(r)
	p.reply(id, code, why, nil)
}

// decisionRecord is the audit record of one decision: who called which
// tool, the rule that decided and its effect, the digest of the arguments
// the agent sent and, for a redaction, of those the server got.
func (p *mcpProxy) decisionRecord(tool string, d toolpolicy.Decision, asked, sent [32]byte) audit.Record {
	outcome := audit.Success
	if d.Effect == toolpolicy.Deny || d.Effect == toolpolicy.RequireApproval {
		outcome = audit.Denied
	}
	detail := map[string]string{"agent": p.agent, "tool": tool, "rule": d.Rule, "effect": string(d.Effect),
		"session": p.sessionID, "args": hex.EncodeToString(asked[:])}
	if sent != asked {
		detail["forwarded"] = hex.EncodeToString(sent[:])
	}
	if !d.Threat.Clean() {
		detail["threat_score"] = fmt.Sprint(d.Threat.Score)
		detail["threat"] = strings.Join(d.Threat.Labels, ",")
	}
	for k, v := range d.Obligations {
		detail["obligation."+k] = v
	}
	return audit.Record{Action: "proxy.call", Resource: p.target, Outcome: outcome,
		Principal: "mcp-proxy", Kind: audit.KindAI, Model: "mcp-proxy", Verified: false, Detail: detail}
}

// withArguments is the message with its params' arguments replaced, and
// every other member as it came.
func withArguments(msg, params map[string]json.RawMessage, args []byte) ([]byte, error) {
	p := make(map[string]json.RawMessage, len(params))
	for k, v := range params {
		p[k] = v
	}
	p["arguments"] = args
	pb, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	m := make(map[string]json.RawMessage, len(msg))
	for k, v := range msg {
		m[k] = v
	}
	m["params"] = pb
	return json.Marshal(m)
}

// send writes one message to the server.
func (p *mcpProxy) send(server io.Writer, line []byte) error {
	_, err := server.Write(append(append(make([]byte, 0, len(line)+1), line...), '\n'))
	return err
}

// reply answers the agent with a JSON-RPC error.
func (p *mcpProxy) reply(id json.RawMessage, code int, message string, data map[string]string) {
	if id == nil {
		id = json.RawMessage("null")
	}
	e := map[string]any{"code": code, "message": message}
	if data != nil {
		e["data"] = data
	}
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": e})
	if err != nil {
		return
	}
	p.write(append(b, '\n'))
}

// write sends one whole line to the agent.
func (p *mcpProxy) write(line []byte) error {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	_, err := p.out.Write(line)
	return err
}

// fromServer passes the server's output to the agent as it is, line by
// line. A line answering a call the proxy holds has its receipt queued
// first, so the receipts are numbered in the order the agent is answered.
func (p *mcpProxy) fromServer(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := p.relay(br, proxyMaxResponse)
		if len(line) > 0 && p.routeCapture(line) {
			line = nil // the answer to a capture of the proxy's own
		}
		if len(line) > 0 {
			p.observe(line)
			if werr := p.write(line); werr != nil {
				return werr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// relay reads one line from the server and returns it; or, past max
// bytes, passes it on to the agent as it comes, unread, and returns
// nothing.
func (p *mcpProxy) relay(br *bufio.Reader, max int) (line []byte, err error) {
	for {
		var chunk []byte
		chunk, err = br.ReadSlice('\n')
		if len(line)+len(chunk) <= max {
			line = append(line, chunk...)
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			return line, err
		}
		p.outMu.Lock()
		_, werr := p.out.Write(line)
		for werr == nil {
			if _, werr = p.out.Write(chunk); werr != nil || !errors.Is(err, bufio.ErrBufferFull) {
				break
			}
			chunk, err = br.ReadSlice('\n')
		}
		p.outMu.Unlock()
		if werr != nil {
			return nil, werr
		}
		return nil, err
	}
}

// observe reads a server's line for a response to a call the proxy holds,
// and receipts the call with its outcome.
func (p *mcpProxy) observe(line []byte) {
	f, ok := exactFields(bytes.TrimSpace(line))
	if !ok || f["method"] != nil {
		return // a request or notification of the server's own
	}
	key, ok := requestKey(f["id"])
	if !ok || p.answered(key) {
		return // not an id the proxy knows, or a request other than a tool call
	}
	switch {
	case f["error"] != nil && string(f["error"]) != "null":
		p.rec.answer(key, "error")
		p.inverseAnswered(key, "error", nil)
	case f["result"] != nil:
		outcome := toolOutcome(f["result"])
		p.rec.answer(key, outcome)
		p.inverseAnswered(key, outcome, f["result"])
	}
}

// requestKey is a JSON-RPC id as one string, whichever way it was
// written: a string or a number, canonical.
func requestKey(id json.RawMessage) (string, bool) {
	t := bytes.TrimSpace(id)
	if len(t) == 0 || len(t) > proxyMaxID || !(t[0] == '"' || t[0] == '-' || (t[0] >= '0' && t[0] <= '9')) {
		return "", false
	}
	c, err := jcs.Canonicalize(t)
	if err != nil {
		return "", false
	}
	return string(c), true
}
