// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/aep"
	"github.com/aertun/aertun/internal/agentreg"
	"github.com/aertun/aertun/internal/atomicfile"
	"github.com/aertun/aertun/internal/cose"
	"github.com/aertun/aertun/internal/receiptlog"
	"github.com/aertun/aertun/internal/scitt"
)

// `aertun hook claude-code`: a coding agent under this deployment's kill
// switch, with a signed receipt for everything it does.
//
// Claude Code runs the command on PreToolUse, PostToolUse and
// PostToolUseFailure, with the event as JSON on standard input.
//
//   - Before a tool runs, the agent must be registered here and active.
//     Disabled (`aertun agent disable`), unregistered, or a registry that
//     cannot be read: the call is refused, exit 2 with the reason on
//     standard error, which is how a hook says no. Every other exit lets
//     the call go ahead, so this command refuses by exit 2 and nothing
//     else.
//   - Then the guard (hookguard.go): a snapshot of what the call may
//     change, and, only for a one-way door nothing local can take back, a
//     question to the person. It never answers allow.
//   - After it ran, an AEP action receipt from the agent's vantage is
//     signed with the agent's key and appended to the receipt log,
//     numbered in the agent's own sequence, with the outcome the event
//     says. An MCP tool (mcp__SERVER__TOOL) is receipted under the server's
//     resource and the server's own name for the tool when --mcp maps the
//     server, so the receipt lines up with the one the server makes; a
//     built-in tool is receipted under --target.
//
// The settings, in ~/.claude/settings.json or a project's
// .claude/settings.json, which `aertun hook install` writes:
//
//	{"hooks": {
//	  "PreToolUse":         [{"matcher": "*", "hooks": [{"type": "command", "command": "aertun hook claude-code --agent NAME --key F --issuer URI"}]}],
//	  "PostToolUse":        [{"matcher": "*", "hooks": [{"type": "command", "command": "...the same..."}]}],
//	  "PostToolUseFailure": [{"matcher": "*", "hooks": [{"type": "command", "command": "...the same..."}]}]}}

// MaxHookInput bounds the event read from standard input; a tool's input
// and response can be large, and are digested, never kept.
const MaxHookInput = 16 << 20

// hookStdin is where the event is read from.
var hookStdin io.Reader = os.Stdin

// errHookDeny is a refusal Claude Code must see as one: exit 2.
type errHookDeny struct{ reason string }

func (e errHookDeny) Error() string { return e.reason }

type hookEvent struct {
	Event     string          `json:"hook_event_name"`
	Tool      string          `json:"tool_name"`
	Input     json.RawMessage `json:"tool_input"`
	SessionID string          `json:"session_id"`
	ToolUseID string          `json:"tool_use_id"`
	Cwd       string          `json:"cwd"`
}

const hookUsage = `usage:
  aertun hook claude-code --agent NAME --key F --issuer URI [--target URI] [--mcp SERVER=URL]...
  aertun hook install --agent NAME --key F --issuer URI [--mcp SERVER=URL]... [--scope user|project] [--remove]
  aertun hook log [-n 20] | undo [SNAPSHOT] [--dry-run] | explain "COMMAND" [--cwd DIR] | rules`

func cmdHook(root string, args []string) error {
	if len(args) == 0 {
		return errors.New(hookUsage)
	}
	switch args[0] {
	case "explain":
		return hookExplain(args[1:])
	case "rules":
		return hookRules()
	case "log":
		return hookLog(root, args[1:])
	case "undo":
		return hookUndo(root, args[1:])
	case "install":
		return hookInstall(root, args[1:])
	case "claude-code":
	default:
		return errors.New(hookUsage)
	}
	fs := flag.NewFlagSet("hook claude-code", flag.ContinueOnError)
	agent := fs.String("agent", "", "the agent as registered here (aertun agent add)")
	keyAt := fs.String("key", "", "the agent's dual signing key file")
	issuer := fs.String("issuer", "", "who the receipts are from: the agent's identifier, a URI")
	host, _ := os.Hostname()
	target := fs.String("target", "claude-code://"+host, "the resource built-in tools act on")
	var mcp multiFlag
	fs.Var(&mcp, "mcp", "SERVER=URL: an MCP server's name in this agent's settings, and its resource")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *agent == "" || fs.NArg() != 0 {
		return errors.New(hookUsage)
	}
	body, err := io.ReadAll(io.LimitReader(hookStdin, MaxHookInput+1))
	if err != nil {
		return err
	}
	var ev hookEvent
	unread := ""
	switch {
	case len(body) > MaxHookInput:
		unread = fmt.Sprintf("the hook's event is past %d bytes", MaxHookInput)
	case json.Unmarshal(body, &ev) != nil:
		unread = "the hook's event is not JSON"
	}
	if unread != "" {
		// An event the kill switch cannot read must not let a call run
		// past it: refused, unless it plainly says it comes after a call
		// that has already run. Claude Code writes the event's name near
		// the start, before the tool's input.
		if name := firstEventName(body[:min(len(body), 64<<10)]); name == "PostToolUse" || name == "PostToolUseFailure" {
			return errors.New(unread + ", so the call it reports is not receipted")
		}
		return errHookDeny{"aertun: " + unread + ", so the kill switch cannot read it and the call is refused"}
	}
	switch ev.Event {
	case "PreToolUse":
		if err := hookGate(root, *agent); err != nil {
			return err
		}
		return guardBefore(root, *agent, ev)
	case "PostToolUse", "PostToolUseFailure":
		if *keyAt == "" || *issuer == "" {
			return errors.New("receipts need --key and --issuer\n" + hookUsage)
		}
		servers := map[string]string{}
		for _, m := range mcp {
			name, url, ok := strings.Cut(m, "=")
			if !ok || name == "" || url == "" {
				return fmt.Errorf("--mcp is SERVER=URL, not %q", m)
			}
			servers[name] = url
		}
		outcome := "ok"
		if ev.Event == "PostToolUseFailure" {
			outcome = "error"
		}
		err := hookReceipt(root, *agent, *keyAt, *issuer, *target, servers, ev, outcome, time.Now())
		// The snapshot store is pruned after a call, never before one: no
		// decision waits on it.
		if st, serr := guardStore(root); serr == nil {
			st.PruneDaily()
		}
		return err
	}
	return nil // an event this hook has nothing to say about
}

// hookGate refuses a registered agent's call unless it is active: the
// same kill switch the agent interface obeys.
func hookGate(root, name string) error {
	if why := agentRefusal(root, name, false); why != "" {
		return errHookDeny{why}
	}
	return nil
}

// agentRefusal is why a call by the agent named may not go ahead, or ""
// when it may: the kill switch. A disabled agent is refused always; one
// the registry does not hold, unless the caller lets unregistered callers
// through.
func agentRefusal(root, name string, allowUnregistered bool) string {
	a, found, err := agentStore(root).Get(name)
	switch {
	case err != nil:
		return fmt.Sprintf("aertun: the agent registry could not be read, so nothing %s does is "+
			"authorised: %v", name, err)
	case !found && allowUnregistered:
		return ""
	case !found:
		return fmt.Sprintf("aertun: no agent %q is registered here, so it may not act "+
			"(aertun agent add %s --owner WHO)", name, name)
	case a.Status != agentreg.Active:
		why := a.DisabledWhy
		if why == "" {
			why = "no reason was given"
		}
		return fmt.Sprintf("aertun: agent %q is disabled (%s), so every tool call is refused "+
			"until somebody enables it", name, why)
	}
	return ""
}

// toolTarget is the resource and tool name a call is receipted under.
func toolTarget(tool, builtin string, servers map[string]string) (string, string) {
	rest, ok := strings.CutPrefix(tool, "mcp__")
	if !ok {
		return builtin, tool
	}
	server, name, ok := strings.Cut(rest, "__")
	if !ok || name == "" {
		return builtin, tool
	}
	if url, mapped := servers[server]; mapped {
		return url, name
	}
	return builtin, tool
}

func hookReceipt(root, agent, keyAt, issuer, builtin string, servers map[string]string, ev hookEvent,
	outcome string, now time.Time) error {

	dir := filepath.Join(root, "receipts")
	if !receiptlog.Exists(dir) {
		return errors.New("there is no receipt log here: aertun receipt init --log-name URI sets one up")
	}
	if ev.Tool == "" {
		return errors.New("the hook's event names no tool")
	}
	args, err := aep.ArgsDigest(ev.Input)
	if err != nil {
		return err
	}
	k, err := loadSigningKey(keyAt)
	if err != nil {
		return err
	}
	signer, _, err := receiptlog.Signers(k)
	if err != nil {
		return err
	}
	resource, tool := toolTarget(ev.Tool, builtin, servers)
	l, err := receiptlog.Open(dir, "")
	if err != nil {
		return err
	}
	return issueReceipt(dir, l, signer, issuer, aep.Receipt{
		Action:  aep.Action{Target: resource, Tool: tool, Args: args},
		Vantage: "agent", At: now, Actor: agent, Grant: sessionGrant(agent, ev.SessionID), Outcome: outcome}, now)
}

// sessionGrant is the authority a session's calls ran under, as the lineage
// index keys it: agent/session, as a run token's id is agent/run. None when
// the session is not named.
func sessionGrant(agent, session string) string {
	if session == "" {
		return ""
	}
	return agent + "/" + session
}

// issueReceipt numbers r as the issuer's next receipt, signs it, and
// appends it to the receipt log in dir: a party's own account, admitted
// because this deployment made it.
func issueReceipt(dir string, l *receiptlog.Log, signer cose.Signer, issuer string, r aep.Receipt,
	now time.Time) error {
	seq, err := nextSeq(dir, issuer)
	if err != nil {
		return err
	}
	r.Seq, r.HasSeq = seq, true
	b, err := aep.Emit(signer, issuer, r, now)
	if err != nil {
		return err
	}
	_, err = l.Append(b, func(*scitt.Signed) error { return nil })
	return err
}

// nextSeq hands out an issuer's next sequence number. Hooks for parallel
// tool calls run at once, so the counter is taken under a lock; a number
// taken and never used shows as a gap, which is what a gap is for.
func nextSeq(dir, issuer string) (uint64, error) {
	sum := sha256.Sum256([]byte(issuer))
	path := filepath.Join(dir, "seq", hex.EncodeToString(sum[:8])+".json")
	var n uint64
	err := atomicfile.Update(path, func(c *struct {
		Issuer string `json:"issuer"`
		Next   uint64 `json:"next"`
	}) error {
		if c.Issuer != "" && c.Issuer != issuer {
			return fmt.Errorf("the sequence file %s belongs to %s", path, c.Issuer)
		}
		c.Issuer, n = issuer, c.Next
		c.Next++
		return nil
	})
	return n, err
}

// firstEventName is the value of the first "hook_event_name" member in an
// event too large or too broken to parse, or "". Claude Code writes it
// before the tool's input, so a later one in the input does not count.
func firstEventName(b []byte) string {
	i := bytes.Index(b, []byte(`"hook_event_name"`))
	if i < 0 {
		return ""
	}
	rest := bytes.TrimLeft(b[i+len(`"hook_event_name"`):], " \t\r\n")
	if len(rest) == 0 || rest[0] != ':' {
		return ""
	}
	rest = bytes.TrimLeft(rest[1:], " \t\r\n")
	if len(rest) == 0 || rest[0] != '"' {
		return ""
	}
	end := bytes.IndexByte(rest[1:], '"')
	if end < 0 {
		return ""
	}
	return string(rest[1 : 1+end])
}
