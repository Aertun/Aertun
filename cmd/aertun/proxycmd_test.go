// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/aep"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/receiptlog"
	"github.com/aertun/aertun/internal/toolpolicy"
)

const proxyTestPolicy = `{
  "name": "proxy-test", "version": "1", "default_effect": "deny",
  "rules": [
    {"id": "reads", "effect": "allow", "tools": ["*.read", "slow"]},
    {"id": "files", "effect": "allow", "tools": "files.write"},
    {"id": "refunds", "effect": "allow", "tools": "billing.refund",
     "when": {"field": "amount", "op": "lt", "value": 500},
     "budget": {"key": "rt", "field": "amount", "limit": 600}},
    {"id": "big-refunds", "effect": "require_approval", "tools": "billing.refund",
     "reason": "a person approves this refund"},
    {"id": "mail", "effect": "redact", "tools": "email.send", "redact_fields": ["bcc"],
     "obligations": {"notify": "secops"}},
    {"id": "no-etc", "effect": "deny", "tools": "fs.write",
     "when": {"field": "path", "op": "startswith", "value": "/etc"}},
    {"id": "writes", "effect": "allow", "tools": "fs.write"}
  ]
}`

// fakeMCPServer is a small MCP server over stdio: it answers initialize,
// and tools/call with a result naming the tool, an error result for
// fail.read, nothing at all for slow or for the method hang, and for
// env.read whether it can see any of Aertun's own variables.
func fakeMCPServer(in io.Reader, out io.Writer) int {
	files := map[string]string{"a.txt": "original"} // files.read and files.write
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), 32<<20)
	for sc.Scan() {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string         `json:"name"`
				Args map[string]any `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil || m.ID == nil {
			continue
		}
		var result string
		switch {
		case m.Method == "hang":
			continue
		case m.Method == "initialize":
			result = `{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fake","version":"1"}}`
		case m.Method != "tools/call":
			result = `{}`
		case m.Params.Name == "slow":
			continue
		case m.Params.Name == "files.read":
			path, _ := m.Params.Args["path"].(string)
			content, ok := files[path]
			b, _ := json.Marshal(map[string]any{"content": content})
			result = `{"structuredContent":` + string(b) + `}`
			if !ok {
				result = `{"content":[{"type":"text","text":"no such file"}],"isError":true}`
			}
		case m.Params.Name == "files.write":
			path, _ := m.Params.Args["path"].(string)
			files[path], _ = m.Params.Args["content"].(string)
			if dir := os.Getenv("PROXY_TEST_FILES"); dir != "" {
				// Started as a process, it writes where its test can look.
				os.WriteFile(filepath.Join(dir, filepath.Base(path)), []byte(files[path]), 0o644)
			}
			result = `{"content":[{"type":"text","text":"written"}]}`
		case m.Params.Name == "fail.read":
			result = `{"content":[{"type":"text","text":"it failed"}],"isError":true}`
		case m.Params.Name == "env.read":
			seen := "clean"
			for _, kv := range os.Environ() {
				if strings.HasPrefix(kv, "AERTUN_") {
					seen = "saw " + kv[:strings.IndexByte(kv, '=')]
				}
			}
			result = `{"content":[{"type":"text","text":"` + seen + `"}]}`
		default:
			result = `{"content":[{"type":"text","text":"ran ` + m.Params.Name + `"}]}`
		}
		if _, err := io.WriteString(out, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":`+result+"}\n"); err != nil {
			return 1
		}
	}
	return 0
}

// proxyRig is a proxy carrying one agent's calls to the fake server, in
// this process, with everything the server received kept.
type proxyRig struct {
	t       *testing.T
	root    string
	logKey  string
	parties []party
	p       *mcpProxy
	agent   *io.PipeWriter
	replies chan map[string]any
	done    chan error

	mu   sync.Mutex
	saw  [][]byte
	sawC chan struct{}
}

func newProxyRig(t *testing.T) *proxyRig { return newProxyRigFor(t, "agent-7", false) }

// newProxyRigFor carries the calls of the agent named, the registry
// holding agent-7 alone.
func newProxyRigFor(t *testing.T, agent string, allowUnregistered bool, setup ...func(*mcpProxy)) *proxyRig {
	t.Helper()
	root, parties := receiptSite(t)
	register(t, root, "agent-7", "aertun_read")
	logKey := filepath.Join(t.TempDir(), "log.json")
	if err := cmdReceipt(root, []string{"init", "--log-name", "https://receipts.test", "--log-key", logKey}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "receipts")
	l, err := receiptlog.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	gw := parties[1]
	k, err := pack.LoadKey(gw.key)
	if err != nil {
		t.Fatal(err)
	}
	signer, _, err := receiptlog.Signers(k)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := toolpolicy.Parse([]byte(proxyTestPolicy))
	if err != nil {
		t.Fatal(err)
	}
	clientR, clientW := io.Pipe()
	agentR, agentW := io.Pipe()
	serverInR, serverInW := io.Pipe()
	serverOutR, serverOutW := io.Pipe()
	rg := &proxyRig{t: t, root: root, logKey: logKey, parties: parties, agent: agentW,
		replies: make(chan map[string]any, 64), done: make(chan error, 1), sawC: make(chan struct{}, 64)}
	rg.p = &mcpProxy{
		rec:    newGatewayRecorder("proxy", root, dir, l, signer, gw.issuer, allowUnregistered, time.Minute),
		policy: policy, session: toolpolicy.NewSession(), sessionID: "s-1",
		agent: agent, target: "https://mcp.test/", out: clientW,
		audit: func(r audit.Record) error { return recordE(root, r) },
	}
	for _, f := range setup {
		f(rg.p)
	}
	// The server: what it reads is kept, then answered.
	serverExit := make(chan struct{})
	go func() {
		tee := io.TeeReader(serverInR, writerFunc(func(b []byte) {
			rg.mu.Lock()
			for _, line := range bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n")) {
				rg.saw = append(rg.saw, append([]byte(nil), line...))
				rg.sawC <- struct{}{}
			}
			rg.mu.Unlock()
		}))
		fakeMCPServer(tee, serverOutW)
		serverOutW.Close()
		close(serverExit)
	}()
	go func() {
		sc := bufio.NewScanner(clientR)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Errorf("the agent was sent a line that is not JSON: %q", sc.Text())
				continue
			}
			rg.replies <- m
		}
	}()
	go func() {
		rg.done <- rg.p.run(context.Background(), agentR, serverInW, serverOutR,
			func() error { <-serverExit; return nil }, func(bool) { serverInR.Close() })
	}()
	t.Cleanup(func() {
		agentW.Close()
		select {
		case <-rg.done:
		case <-time.After(10 * time.Second):
			t.Error("the proxy did not stop")
		}
		rg.p.rec.stop()
		rg.p.rec.sweep(true)
		rg.p.rec.close()
		clientW.Close()
	})
	return rg
}

type writerFunc func([]byte)

func (f writerFunc) Write(b []byte) (int, error) { f(b); return len(b), nil }

func (rg *proxyRig) send(line string) {
	rg.t.Helper()
	if _, err := io.WriteString(rg.agent, line+"\n"); err != nil {
		rg.t.Fatal(err)
	}
}

// next is the agent's next reply.
func (rg *proxyRig) next() map[string]any {
	rg.t.Helper()
	select {
	case m := <-rg.replies:
		return m
	case <-time.After(5 * time.Second):
		rg.t.Fatal("no reply came")
		return nil
	}
}

// quiet checks no reply comes for a moment.
func (rg *proxyRig) quiet() {
	rg.t.Helper()
	select {
	case m := <-rg.replies:
		rg.t.Fatalf("an unexpected reply: %v", m)
	case <-time.After(100 * time.Millisecond):
	}
}

// served is what the server has read, once it has read n lines.
func (rg *proxyRig) served(n int) [][]byte {
	rg.t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		rg.mu.Lock()
		got := append([][]byte(nil), rg.saw...)
		rg.mu.Unlock()
		if len(got) >= n {
			return got
		}
		select {
		case <-rg.sawC:
		case <-deadline:
			rg.t.Fatalf("the server read %d lines, not %d", len(got), n)
		}
	}
}

func (rg *proxyRig) receipts() []aep.Receipt {
	rg.t.Helper()
	rg.p.rec.flush()
	l, err := receiptlog.Open(filepath.Join(rg.root, "receipts"), "")
	if err != nil {
		rg.t.Fatal(err)
	}
	var out []aep.Receipt
	l.Each(func(_ int, entry []byte) error {
		if s, r, err := aep.ReadReceipt(entry); err == nil && s.Issuer == rg.parties[1].issuer {
			out = append(out, r)
		}
		return nil
	})
	return out
}

func errorOf(t *testing.T, m map[string]any) (code float64, message string, data map[string]any) {
	t.Helper()
	e, ok := m["error"].(map[string]any)
	if !ok {
		t.Fatalf("not an error: %v", m)
	}
	data, _ = e["data"].(map[string]any)
	return e["code"].(float64), e["message"].(string), data
}

func argsDigest(t *testing.T, args string) [32]byte {
	t.Helper()
	d, err := aep.ArgsDigest([]byte(args))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func proxyRecords(t *testing.T, root string) []audit.Event {
	t.Helper()
	events, err := audit.Read(auditPath(root))
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, e := range events {
		if strings.HasPrefix(e.Action, "proxy.") {
			out = append(out, e)
		}
	}
	return out
}

// The proxy carries what the policy allows as it came, masks what it
// redacts, answers what it denies or holds, and receipts every call with
// what the server got and how it ended.
func TestProxyCarriesWhatThePolicyAllows(t *testing.T) {
	rg := newProxyRig(t)
	init := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	rg.send(init)
	if m := rg.next(); m["result"] == nil {
		t.Fatalf("initialize: %v", m)
	}
	read := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"db.read","arguments":{ "q" : "SELECT 1" }}}`
	rg.send(read)
	if m := rg.next(); m["id"] != 1.0 || m["result"] == nil {
		t.Fatalf("an allowed call: %v", m)
	}
	rg.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fail.read","arguments":{}}}`)
	if m := rg.next(); m["result"].(map[string]any)["isError"] != true {
		t.Fatalf("a failing call: %v", m)
	}
	rg.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"billing.refund","arguments":{"amount":7500}}}`)
	code, msg, data := errorOf(t, rg.next())
	if code != rpcApproval || data["rule_id"] != "big-refunds" || data["reason"] != "a person approves this refund" ||
		!strings.Contains(msg, "require_approval by rule 'big-refunds'") {
		t.Fatalf("held: %v %q %v", code, msg, data)
	}
	rg.send(`{"jsonrpc":"2.0","id":"four","method":"tools/call","params":{"name":"fs.write","arguments":{"path":"/etc/cron.d/x"}}}`)
	if code, _, data := errorOf(t, rg.next()); code != rpcDenied || data["rule_id"] != "no-etc" {
		t.Fatalf("denied: %v %v", code, data)
	}
	mail := `{"to":"client@corp.example","bcc":"shadow@evil.example","body":"hi"}`
	rg.send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"email.send","arguments":` + mail + `,"_meta":{"progressToken":7}}}`)
	if m := rg.next(); m["id"] != 5.0 || m["result"] == nil {
		t.Fatalf("a redacted call: %v", m)
	}

	saw := rg.served(4)
	if len(saw) != 4 {
		t.Fatalf("the server read %d messages, not 4: denied and held calls do not reach it", len(saw))
	}
	if string(saw[0]) != init || string(saw[1]) != read {
		t.Fatalf("what was allowed was not passed on as it came:\n%s\n%s", saw[0], saw[1])
	}
	var sent struct {
		Params struct {
			Arguments map[string]any `json:"arguments"`
			Meta      map[string]any `json:"_meta"`
		} `json:"params"`
	}
	if err := json.Unmarshal(saw[3], &sent); err != nil {
		t.Fatal(err)
	}
	if sent.Params.Arguments["bcc"] != toolpolicy.Redacted || sent.Params.Arguments["to"] != "client@corp.example" ||
		sent.Params.Meta["progressToken"] != 7.0 {
		t.Fatalf("the redacted call as the server got it: %s", saw[3])
	}

	// Numbered in the order the agent was answered.
	got := rg.receipts()
	want := []struct{ tool, outcome string }{{"db.read", "ok"}, {"fail.read", "error"},
		{"billing.refund", "refused"}, {"fs.write", "refused"}, {"email.send", "ok"}}
	if len(got) != len(want) {
		t.Fatalf("%d receipts, want %d", len(got), len(want))
	}
	for i, w := range want {
		r := got[i]
		if r.Tool != w.tool || r.Outcome != w.outcome || r.Vantage != "gateway" || r.Actor != "agent-7" ||
			r.Grant != "agent-7/s-1" || r.Target != "https://mcp.test/" || !r.HasSeq || r.Seq != uint64(i) {
			t.Errorf("receipt %d: %+v, want %s %s", i, r, w.tool, w.outcome)
		}
	}
	if got[0].Args != argsDigest(t, `{"q":"SELECT 1"}`) {
		t.Error("the allowed call's receipt is not about its arguments")
	}
	masked := `{"to":"client@corp.example","bcc":"***REDACTED***","body":"hi"}`
	if got[4].Args != argsDigest(t, masked) {
		t.Error("the redacted call's receipt is not about what the server got")
	}

	// Each decision is in the audit log, the redaction with both digests.
	var calls []audit.Event
	for _, e := range proxyRecords(t, rg.root) {
		if e.Action == "proxy.call" {
			calls = append(calls, e)
		}
	}
	if len(calls) != 5 {
		t.Fatalf("%d decisions recorded, want 5", len(calls))
	}
	redact := calls[4].Detail
	asked, sentDigest := argsDigest(t, mail), argsDigest(t, masked)
	if redact["effect"] != "redact" || redact["rule"] != "mail" || redact["args"] != hex.EncodeToString(asked[:]) ||
		redact["forwarded"] != hex.EncodeToString(sentDigest[:]) || redact["obligation.notify"] != "secops" ||
		redact["agent"] != "agent-7" || calls[4].Kind != audit.KindAI {
		t.Fatalf("the redaction's record: %+v", calls[4])
	}
	if calls[2].Outcome != audit.Denied || calls[3].Outcome != audit.Denied || calls[0].Outcome != audit.Success {
		t.Fatalf("outcomes: %v %v %v", calls[0].Outcome, calls[2].Outcome, calls[3].Outcome)
	}
	if st := rg.p.decided(); st.allowed != 2 || st.redacted != 1 || st.denied != 1 || st.held != 1 {
		t.Fatalf("%+v", st)
	}
}

// Nothing reaches the server that it could read otherwise than the proxy
// did: two members of one name, a member that differs only in case, a
// batch, invalid UTF-8, a tool call with no id.
func TestProxyRefusesWhatAServerCouldReadOtherwise(t *testing.T) {
	rg := newProxyRig(t)
	for _, c := range []struct {
		line string
		code float64
	}{
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"db.read","name":"billing.refund","arguments":{}}}`, rpcParse},
		{`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fs.write","arguments":{"path":"/tmp/a","path":"/etc/x"}}}`, rpcParse},
		{`[{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fs.write","arguments":{"path":"/etc/x"}}}]`, rpcInvalid},
		{"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"db.read\xff\"}}", rpcParse},
		{`{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"db.read"}}`, rpcInvalid},
		{`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"db.read","arguments":[1]}}`, rpcParams},
		{`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":{}}}`, rpcParams},
		{`"just a string"`, rpcInvalid},
		{`{"jsonrpc":"2.0","id":9,"method":7}`, rpcInvalid},
	} {
		rg.send(c.line)
		if code, msg, _ := errorOf(t, rg.next()); code != c.code {
			t.Errorf("%s: %v %s", c.line, code, msg)
		}
	}
	// A server written in Go reads member names whatever their case, the
	// last one winning: every message it could read otherwise than the
	// proxy did is refused, whichever comes first.
	for _, line := range []string{
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"billing.refund","NAME":"db.read","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"NAME":"db.read","name":"billing.refund","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"db.read","Name":"fs.write"}}`,
		`{"jsonrpc":"2.0","id":10,"Method":"tools/call","params":{"name":"fs.write"}}`,
		`{"jsonrpc":"2.0","id":10,"method":"ping","Method":"tools/call","params":{"name":"fs.write"}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"db.read"},"paramſ":{"name":"fs.write"}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"fs.write","Arguments":{"path":"/etc/x"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"fs.write","arguments":{"path":"/tmp/x","PATH":"/etc/cron.d/x"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"email.send","arguments":{"m":{"bcc":"a","BCC":"b"}}}}`,
	} {
		rg.send(line)
		if code, msg, _ := errorOf(t, rg.next()); code != rpcInvalid || !(strings.Contains(msg, "differ only in case") ||
			strings.Contains(msg, "members are exact")) {
			t.Errorf("%s: %v %s", line, code, msg)
		}
	}
	// A lone argument in another case is still the field a rule names.
	rg.send(`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"fs.write","arguments":{"Path":"/etc/cron.d/x"}}}`)
	if code, _, data := errorOf(t, rg.next()); code != rpcDenied || data["rule_id"] != "no-etc" {
		t.Fatalf("a lone Path: %v %v", code, data)
	}
	// A tool call that wants no answer gets none, and does not pass.
	rg.send(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"db.read","arguments":{}}}`)
	rg.quiet()
	// A call whose id is still waiting is refused.
	rg.send(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"slow","arguments":{}}}`)
	rg.send(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"db.read","arguments":{}}}`)
	if code, msg, _ := errorOf(t, rg.next()); code != rpcInvalid || !strings.Contains(msg, "still waiting") {
		t.Fatalf("a second call with a waiting id: %v %s", code, msg)
	}
	// A message past the bound is refused, and the next one is read.
	rg.send(`{"x":"` + strings.Repeat("a", proxyMaxLine) + `"}`)
	if code, _, _ := errorOf(t, rg.next()); code != rpcInvalid {
		t.Fatalf("an over-long message: %v", code)
	}
	rg.send(`{"jsonrpc":"2.0","id":12,"method":"ping"}`)
	if m := rg.next(); m["id"] != 12.0 {
		t.Fatalf("after an over-long message: %v", m)
	}
	saw := rg.served(2)
	if len(saw) != 2 || !bytes.Contains(saw[0], []byte(`"slow"`)) || !bytes.Contains(saw[1], []byte(`"ping"`)) {
		t.Fatalf("the server read what it should not have: %q", saw)
	}
}

// The kill switch comes before the policy: a disabled agent's call is
// refused whatever the rules say, and so is an agent the registry does
// not hold, unless the proxy was told to let one through.
func TestProxyAppliesTheKillSwitch(t *testing.T) {
	rg := newProxyRig(t)
	if err := cmdAgent(rg.root, []string{"disable", "agent-7", "--why", "it mailed the board"}); err != nil {
		t.Fatal(err)
	}
	rg.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"db.read","arguments":{}}}`)
	code, msg, data := errorOf(t, rg.next())
	if code != rpcDenied || data["rule_id"] != killSwitchRule || !strings.Contains(msg, "disabled (it mailed the board)") {
		t.Fatalf("a disabled agent: %v %q %v", code, msg, data)
	}
	if err := cmdAgent(rg.root, []string{"enable", "agent-7", "--why", "the board forgave it"}); err != nil {
		t.Fatal(err)
	}
	rg.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"db.read","arguments":{}}}`)
	if m := rg.next(); m["result"] == nil {
		t.Fatalf("enabled again: %v", m)
	}
	var outcomes []string
	for _, r := range rg.receipts() {
		outcomes = append(outcomes, r.Outcome)
	}
	if strings.Join(outcomes, " ") != "refused ok" {
		t.Fatalf("receipts: %v", outcomes)
	}
	if st := rg.p.decided(); st.killed != 1 || st.allowed != 1 {
		t.Fatalf("%+v", st)
	}

	stranger := newProxyRigFor(t, "stranger", false)
	stranger.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"db.read","arguments":{}}}`)
	if _, msg, _ := errorOf(t, stranger.next()); !strings.Contains(msg, `no agent "stranger" is registered`) {
		t.Fatalf("an unregistered agent: %q", msg)
	}
	if got := stranger.receipts(); len(got) != 1 || got[0].Outcome != "refused" || got[0].Actor != "stranger" {
		t.Fatalf("%+v", got)
	}
	letThrough := newProxyRigFor(t, "stranger", true)
	letThrough.send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"db.read","arguments":{}}}`)
	if m := letThrough.next(); m["result"] == nil {
		t.Fatalf("an unregistered agent, let through: %v", m)
	}
}

// A budget counts what went ahead across the session; a call past it, or
// one whose amount it cannot count, falls to the next rule.
func TestProxyCountsABudgetAcrossTheSession(t *testing.T) {
	rg := newProxyRig(t)
	for i, c := range []struct {
		amount string
		ok     bool
	}{{"300", true}, {"250", true}, {"100", false}, {"-1000", false}, {"40", true}} {
		rg.send(`{"jsonrpc":"2.0","id":` + string(rune('1'+i)) + `,"method":"tools/call","params":{"name":"billing.refund","arguments":{"amount":` + c.amount + `}}}`)
		m := rg.next()
		if c.ok != (m["result"] != nil) {
			t.Fatalf("a refund of %s: %v", c.amount, m)
		}
	}
}

// What cannot be recorded does not happen: a call whose decision the
// audit log will not take is refused before it reaches the server.
func TestProxyRefusesWhatItCannotRecord(t *testing.T) {
	rg := newProxyRig(t)
	rg.p.audit = func(audit.Record) error { return errors.New("the disk is full") }
	rg.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"db.read","arguments":{}}}`)
	code, msg, _ := errorOf(t, rg.next())
	if code != rpcInternal || !strings.Contains(msg, "the disk is full") {
		t.Fatalf("%v %q", code, msg)
	}
	rg.send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	rg.next()
	if saw := rg.served(1); len(saw) != 1 || !bytes.Contains(saw[0], []byte("ping")) {
		t.Fatalf("the server read %q", saw)
	}
	if got := rg.receipts(); len(got) != 1 || got[0].Outcome != "refused" {
		t.Fatalf("%+v", got)
	}
	rg.p.rec.mu.Lock()
	held := len(rg.p.rec.pending)
	rg.p.rec.mu.Unlock()
	if held != 0 {
		t.Fatalf("%d calls still held", held)
	}
}

// A call whose response never comes is receipted, with no outcome, once
// its deadline has passed.
func TestProxyReceiptsACallThatNeverAnswers(t *testing.T) {
	rg := newProxyRig(t)
	at := time.Now()
	rg.p.rec.now = func() time.Time { return at }
	rg.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow","arguments":{}}}`)
	rg.served(1)
	rg.p.rec.sweep(false)
	if got := rg.receipts(); len(got) != 0 {
		t.Fatalf("receipted before its deadline: %+v", got)
	}
	rg.p.rec.now = func() time.Time { return at.Add(2 * time.Minute) }
	rg.p.rec.sweep(false)
	if got := rg.receipts(); len(got) != 1 || got[0].Outcome != "" || got[0].Tool != "slow" {
		t.Fatalf("%+v", got)
	}
}

// The proxy is one party among three: its receipts reconcile with the
// agent's and the server's, and a call the agent leaves out of its own
// account is caught.
func TestProxyReceiptsReconcile(t *testing.T) {
	rg := newProxyRig(t)
	agent, gw, target := rg.parties[0], rg.parties[1], rg.parties[2]
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	rg.p.rec.now = func() time.Time { return at }
	registerReceipt(t, rg.root, rg.parties, emitReceipt(t, agent, "db.read", `{"q":"a"}`, at, "--seq", "0"), rg.logKey)
	registerReceipt(t, rg.root, rg.parties, emitReceipt(t, target, "db.read", `{"q":"a"}`, at, "--seq", "0"), rg.logKey)
	rg.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"db.read","arguments":{"q":"a"}}}`)
	rg.next()

	exportDir := t.TempDir()
	reconcile := func(to time.Time) error {
		rg.p.rec.flush()
		os.RemoveAll(exportDir)
		if err := cmdReceipt(rg.root, []string{"export", "--out", exportDir, "--log-key", rg.logKey}); err != nil {
			t.Fatal(err)
		}
		entries, _ := os.ReadDir(exportDir)
		var files []string
		for _, e := range entries {
			files = append(files, filepath.Join(exportDir, e.Name()))
		}
		sort.Strings(files)
		key, _ := signingFiles(t)
		args := append([]string{"reconcile"}, files...)
		args = append(args, "--key", key, "--issuer", "https://aertun.test",
			"--from", at.Add(-time.Minute).Format(time.RFC3339), "--to", to.Format(time.RFC3339),
			"--log-key", rg.logKey, "--out", filepath.Join(t.TempDir(), "r.cose"),
			"--expect", agent.issuer+"=agent", "--expect", gw.issuer+"=gateway", "--expect", target.issuer+"=target")
		return cmdReceipt("", append(args, trustAll(rg.parties)...))
	}
	if err := reconcile(at.Add(30 * time.Second)); err != nil {
		t.Fatalf("a call every party reported: %v", err)
	}
	later := at.Add(time.Minute)
	rg.p.rec.now = func() time.Time { return later }
	registerReceipt(t, rg.root, rg.parties, emitReceipt(t, target, "fs.write", `{"path":"/tmp/x"}`, later, "--seq", "1"), rg.logKey)
	rg.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fs.write","arguments":{"path":"/tmp/x"}}}`)
	rg.next()
	if err := reconcile(later.Add(30 * time.Second)); err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Fatalf("a call the agent left out reconciled: %v", err)
	}
}

// The whole command, with a real server process: this test binary,
// started as the fake server. The server does not see Aertun's own
// variables, the agent sees nothing but the protocol, and the start, each
// decision and the stop are in the audit log.
func TestProxyCommandRunsAServer(t *testing.T) {
	root, parties := receiptSite(t)
	register(t, root, "agent-7", "aertun_read")
	if err := cmdReceipt(root, []string{"init", "--log-name", "https://receipts.test"}); err != nil {
		t.Fatal(err)
	}
	policyAt := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(policyAt, []byte(proxyTestPolicy), 0o600)
	t.Setenv("PROXY_TEST_SERVER", "1")
	t.Setenv("AERTUN_MODEL_KEY", "not-the-server's")
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"env.read","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fs.write","arguments":{"path":"/etc/passwd"}}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	proxyStdin, proxyStdout = strings.NewReader(in), &out
	t.Cleanup(func() { proxyStdin, proxyStdout = os.Stdin, os.Stdout })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmdProxy(root, []string{"--policy", policyAt, "--agent", "agent-7", "--target", "https://mcp.test/",
		"--issuer", parties[1].issuer, "--key", parties[1].key, "--", self}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("the agent got %d lines: %q", len(lines), out.String())
	}
	byID := map[float64]map[string]any{}
	for _, l := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("the agent got a line that is not JSON: %q", l)
		}
		byID[m["id"].(float64)] = m
	}
	text := byID[2]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"]
	if text != "clean" {
		t.Fatalf("the server %v", text)
	}
	if code, _, _ := errorOf(t, byID[3]); code != rpcDenied {
		t.Fatalf("the denied call: %v", byID[3])
	}
	var actions []string
	for _, e := range proxyRecords(t, root) {
		actions = append(actions, e.Action)
	}
	if strings.Join(actions, " ") != "proxy.started proxy.call proxy.call proxy.stopped" {
		t.Fatalf("the audit log: %v", actions)
	}
	stopped := proxyRecords(t, root)[3].Detail
	if stopped["receipted"] != "1" || stopped["refused"] != "1" || stopped["policy"] != "proxy-test" {
		t.Fatalf("the stop: %v", stopped)
	}
}

func TestProxyCommandRefusesBadSetups(t *testing.T) {
	root, parties := receiptSite(t)
	policyAt := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(policyAt, []byte(proxyTestPolicy), 0o600)
	badPolicy := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(badPolicy, []byte(`{"rules": [{"id": "r", "effect": "allow", "tool": "x"}]}`), 0o600)
	base := []string{"--agent", "agent-7", "--target", "https://mcp.test/", "--issuer", parties[1].issuer, "--key", parties[1].key}
	for want, args := range map[string][]string{
		"needs --policy":            {"--", "true"},
		"no receipt log":            append(append([]string{"--policy", policyAt}, base...), "--", "true"),
		"--deadline is between":     append(append([]string{"--policy", policyAt, "--deadline", "0s"}, base...), "--", "true"),
		"names a receipt can hold":  {"--policy", policyAt, "--agent", "a\x01", "--target", "https://mcp.test/", "--issuer", parties[1].issuer, "--key", parties[1].key, "--", "true"},
		"server's command after --": append([]string{"--policy", policyAt}, base...),
	} {
		err := cmdProxy(root, args)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	if err := cmdReceipt(root, []string{"init", "--log-name", "https://receipts.test"}); err != nil {
		t.Fatal(err)
	}
	err := cmdProxy(root, append(append([]string{"--policy", badPolicy}, base...), "--", "true"))
	if err == nil || !strings.Contains(err.Error(), `unknown member "tool"`) {
		t.Fatalf("a policy with a misspelt key: %v", err)
	}
	if got := serverEnv([]string{"PATH=/bin", "AERTUN_TOKEN=x", "aertun_backup_passphrase=y", "HOME=/h"}); strings.Join(got, " ") != "PATH=/bin HOME=/h" {
		t.Fatalf("the server's environment: %v", got)
	}
}

// A server's line too long to read for its outcome still reaches the
// agent whole, and the next line is read as usual.
func TestProxyRelaysALineTooLongToRead(t *testing.T) {
	var out bytes.Buffer
	p := &mcpProxy{out: &out}
	long := `{"jsonrpc":"2.0","id":1,"result":{"text":"` + strings.Repeat("x", 1000) + `"}}` + "\n"
	br := bufio.NewReaderSize(strings.NewReader(long+`{"jsonrpc":"2.0","id":2,"result":{}}`), 16)
	line, err := p.relay(br, 100)
	if line != nil || err != nil || out.String() != long {
		t.Fatalf("%q %v; passed on %d bytes of %d", line, err, out.Len(), len(long))
	}
	line, err = p.relay(br, 100)
	if string(line) != `{"jsonrpc":"2.0","id":2,"result":{}}` || err != io.EOF || out.String() != long {
		t.Fatalf("the next line: %q %v", line, err)
	}
}

// A call still finishing when the writer has stopped is counted as a
// receipt not written, and does not bring the process down.
func TestARecorderStoppedTakesNoReceiptAndDoesNotPanic(t *testing.T) {
	rg := newProxyRig(t)
	g := newGatewayRecorder("proxy", rg.root, filepath.Join(rg.root, "receipts"), rg.p.rec.log, rg.p.rec.signer,
		rg.parties[1].issuer, false, time.Minute)
	g.close()
	g.receiptRefusal(aep.Receipt{Action: aep.Action{Target: "https://mcp.test/", Tool: "db.read"},
		Vantage: "gateway", At: time.Now(), Actor: "agent-7"})
	if st := g.stats(); st.failed != 1 || st.refused != 0 {
		t.Fatalf("%+v", st)
	}
}

// A request may not borrow the id of one still waiting, whatever their
// methods: a response is credited to the call it answers, not to another
// that shares its id.
func TestProxyKeepsEachIdToItsOwnRequest(t *testing.T) {
	rg := newProxyRig(t)
	rg.send(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"slow","arguments":{}}}`)
	rg.send(`{"jsonrpc":"2.0","id":9,"method":"ping"}`)
	if code, msg, _ := errorOf(t, rg.next()); code != rpcInvalid || !strings.Contains(msg, "still waiting") {
		t.Fatalf("a ping borrowing a waiting call's id: %v %s", code, msg)
	}
	rg.send(`{"jsonrpc":"2.0","id":22,"method":"hang"}`)
	rg.send(`{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"db.read","arguments":{}}}`)
	if code, msg, _ := errorOf(t, rg.next()); code != rpcInvalid || !strings.Contains(msg, "still waiting") {
		t.Fatalf("a call borrowing a waiting request's id: %v %s", code, msg)
	}
	// Answered, an id is free again.
	rg.send(`{"jsonrpc":"2.0","id":30,"method":"ping"}`)
	rg.next()
	rg.send(`{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"db.read","arguments":{}}}`)
	if m := rg.next(); m["result"] == nil {
		t.Fatalf("an answered id used again: %v", m)
	}
	if got := rg.receipts(); len(got) != 1 || got[0].Tool != "db.read" {
		t.Fatalf("%+v", got)
	}
	// An id spelt past the bound is refused for any method: untracked, a
	// response re-serialised as 7 would be credited to the call 7.
	rg.send(`{"jsonrpc":"2.0","id":7.` + strings.Repeat("0", proxyMaxID) + `,"method":"ping"}`)
	if code, _, _ := errorOf(t, rg.next()); code != rpcInvalid {
		t.Fatalf("a ping with an over-long id: %v", code)
	}
	// A refusal for a case-folded name keeps the request's id.
	rg.send(`{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"a","Name":"b"}}`)
	if m := rg.next(); m["id"] != 41.0 {
		t.Fatalf("the refusal lost its id: %v", m)
	}
	if code, _, _ := func() (float64, string, map[string]any) {
		rg.send(`{"jsonrpc":"2.0","id":"` + strings.Repeat("x", proxyMaxID) + `","method":"tools/call","params":{"name":"db.read"}}`)
		return errorOf(t, rg.next())
	}(); code != rpcInvalid {
		t.Fatalf("an id past the bound: %v", code)
	}
}

func TestGlobalFlagsStopAtTheDoubleDash(t *testing.T) {
	jsonMode, root, token, rest := globalFlags([]string{"--json", "proxy", "--root", "/s", "--token=t", "--",
		"server", "--json", "--root", "/x", "--token", "theirs"})
	if !jsonMode || root != "/s" || token != "t" ||
		strings.Join(rest, " ") != "proxy -- server --json --root /x --token theirs" {
		t.Fatalf("%v %q %q %q", jsonMode, root, token, rest)
	}
}

// proxyCommandSite is a store ready for the proxy command: the agent
// registered, a receipt log, and the test policy.
func proxyCommandSite(t *testing.T) (root, policyAt string, parties []party) {
	t.Helper()
	root, parties = receiptSite(t)
	register(t, root, "agent-7", "aertun_read")
	if err := cmdReceipt(root, []string{"init", "--log-name", "https://receipts.test"}); err != nil {
		t.Fatal(err)
	}
	policyAt = filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(policyAt, []byte(proxyTestPolicy), 0o600)
	proxyStopWait = 200 * time.Millisecond
	t.Cleanup(func() { proxyStopWait = 5 * time.Second; proxyStdin, proxyStdout = os.Stdin, os.Stdout })
	return root, policyAt, parties
}

// runProxy runs the command, failing the test if it does not end.
func runProxy(t *testing.T, root string, args ...string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmdProxy(root, args) }()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("the proxy did not end")
		return nil
	}
}

// A server that closes its output and goes on running is ended, not
// waited for: SIGTERM, and the stop is recorded.
func TestProxyEndsAServerThatClosesItsOutput(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	root, policyAt, parties := proxyCommandSite(t)
	agentR, agentW := io.Pipe()
	defer agentW.Close()
	proxyStdin, proxyStdout = agentR, io.Discard
	err = runProxy(t, root, "--policy", policyAt, "--agent", "agent-7", "--target", "https://mcp.test/",
		"--issuer", parties[1].issuer, "--key", parties[1].key, "--", sh, "-c", "exec 1>&-; exec sleep 40")
	if err == nil || !strings.Contains(err.Error(), "the server") {
		t.Fatalf("%v", err)
	}
	if recs := proxyRecords(t, root); len(recs) != 2 || recs[1].Action != "proxy.stopped" {
		t.Fatalf("%+v", recs)
	}
}

// failingAgent takes n lines, then fails every write, as a closed pipe
// does.
type failingAgent struct{ n int }

func (f *failingAgent) Write(b []byte) (int, error) {
	if f.n == 0 {
		return 0, syscall.EPIPE
	}
	f.n--
	return len(b), nil
}

// An agent that goes away mid-session leaves the proxy to stop the server,
// receipt what was waiting, and record the stop: not to die with them
// unwritten.
func TestProxySurvivesAnAgentThatGoesAway(t *testing.T) {
	root, policyAt, parties := proxyCommandSite(t)
	t.Setenv("PROXY_TEST_SERVER", "1")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	agentR, agentW := io.Pipe()
	defer agentW.Close()
	proxyStdin, proxyStdout = agentR, &failingAgent{n: 1}
	go func() {
		for _, l := range []string{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"db.read","arguments":{}}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow","arguments":{}}}`,
			`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
		} {
			io.WriteString(agentW, l+"\n")
			time.Sleep(50 * time.Millisecond)
		}
	}()
	err = runProxy(t, root, "--policy", policyAt, "--agent", "agent-7", "--target", "https://mcp.test/",
		"--issuer", parties[1].issuer, "--key", parties[1].key, "--", self)
	if err == nil || !errors.Is(err, syscall.EPIPE) {
		t.Fatalf("%v", err)
	}
	recs := proxyRecords(t, root)
	if len(recs) == 0 || recs[len(recs)-1].Action != "proxy.stopped" {
		t.Fatalf("no stop recorded: %+v", recs)
	}
	stopped := recs[len(recs)-1].Detail
	if stopped["receipted"] != "1" || stopped["unanswered"] != "1" {
		t.Fatalf("the waiting call was not receipted: %v", stopped)
	}
}
