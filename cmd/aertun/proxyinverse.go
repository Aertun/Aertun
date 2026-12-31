// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

// The proxy's part in undoing MCP calls (internal/inverse). Given a spec
// for its server (--inverses), before it forwards a call to a tool the
// spec names it makes the spec's captures: tool calls of its own to the
// same server, under request ids no agent can use, whose answers it keeps
// rather than passing on. When the call answers it resolves the undo and
// writes the journal entry, 0600 in the store, never exported, with its
// digest in the audit log (proxy.inverse) as a snapshot's is.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aertun/aertun/internal/aep"
	"github.com/aertun/aertun/internal/atomicfile"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/inverse"
)

// captureWait bounds how long a capture waits for its answer: a server
// that asks the agent something first could otherwise hold the call.
var captureWait = 10 * time.Second

// journalDir is where the journal entries are kept.
func journalDir(root string) string { return filepath.Join(root, "inverse", "journal") }

type proxyInverses struct {
	spec   *inverse.Spec
	prefix string // the proxy's own request ids begin with it
	dir    string

	mu      sync.Mutex
	seq     int
	waiters map[string]chan []byte
	pending map[string]*pendingInverse
}

// pendingInverse is a call whose captures are made, waiting for its answer.
type pendingInverse struct {
	name    string
	tool    inverse.Tool
	values  inverse.Values
	failed  []string
	receipt aep.Receipt
	since   time.Time
}

func newProxyInverses(spec *inverse.Spec, root string) *proxyInverses {
	var b [6]byte
	rand.Read(b[:])
	return &proxyInverses{spec: spec, prefix: "aertun-" + hex.EncodeToString(b[:]) + "-", dir: journalDir(root),
		waiters: map[string]chan []byte{}, pending: map[string]*pendingInverse{}}
}

// own reports whether a request key is one of the proxy's own ids, which
// no agent request may take.
func (v *proxyInverses) own(key string) bool {
	return v != nil && strings.HasPrefix(key, `"`+v.prefix)
}

// posture is how completely a call to the tool can be undone, as the spec
// declares it: unknown when nothing does, so a policy can hold what no
// spec vouches for.
func (p *mcpProxy) posture(tool string) string {
	if p.inverses != nil {
		if t, ok := p.inverses.spec.Tools[tool]; ok {
			return string(t.Posture)
		}
	}
	return string(inverse.Unknown)
}

// captureBefore makes the captures for a call to a tool the spec names, and
// keeps what they read for when the call answers.
func (p *mcpProxy) captureBefore(server io.Writer, key, tool string, args map[string]any, r aep.Receipt) {
	v := p.inverses
	if v == nil {
		return
	}
	spec, ok := v.spec.Tools[tool]
	if !ok {
		return
	}
	pi := &pendingInverse{name: tool, tool: spec, values: inverse.Values{Call: args, Captures: map[string]any{}},
		receipt: r, since: p.rec.now()}
	for _, c := range spec.Capture {
		cargs, missing := pi.values.Args(c.Args)
		if len(missing) > 0 {
			pi.failed = append(pi.failed, fmt.Sprintf("capture %s: %s", c.As, strings.Join(missing, "; ")))
			continue
		}
		val, err := p.capture(server, c.Tool, cargs)
		if err != nil {
			pi.failed = append(pi.failed, fmt.Sprintf("capture %s (%s): %v", c.As, c.Tool, err))
			continue
		}
		pi.values.Captures[c.As] = val
	}
	v.mu.Lock()
	if len(v.pending) < proxyMaxWaiting {
		v.pending[key] = pi
	}
	v.mu.Unlock()
}

// capture calls one tool on the server under an id of the proxy's own and
// waits for its answer, which fromServer hands here rather than to the
// agent.
func (p *mcpProxy) capture(server io.Writer, tool string, args map[string]any) (any, error) {
	v := p.inverses
	v.mu.Lock()
	v.seq++
	id := v.prefix + strconv.Itoa(v.seq)
	ch := make(chan []byte, 1)
	key := strconv.Quote(id)
	v.waiters[key] = ch
	v.mu.Unlock()
	defer func() {
		v.mu.Lock()
		delete(v.waiters, key)
		v.mu.Unlock()
	}()
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args}})
	if err != nil {
		return nil, err
	}
	if err := p.send(server, b); err != nil {
		return nil, err
	}
	t := time.NewTimer(captureWait)
	defer t.Stop()
	select {
	case line := <-ch:
		f, ok := exactFields(bytes.TrimSpace(line))
		switch {
		case !ok:
			return nil, errors.New("the answer is not a JSON-RPC response")
		case f["error"] != nil && string(f["error"]) != "null":
			return nil, fmt.Errorf("answered with an error: %s", clip(string(f["error"]), 200))
		}
		return inverse.ResultValue(f["result"])
	case <-t.C:
		return nil, fmt.Errorf("no answer in %s", captureWait)
	}
}

// routeCapture hands a server's response to a capture waiting for it, and
// reports whether it did: such a line is the proxy's, not the agent's.
func (p *mcpProxy) routeCapture(line []byte) bool {
	v := p.inverses
	if v == nil {
		return false
	}
	f, ok := exactFields(bytes.TrimSpace(line))
	if !ok || f["method"] != nil {
		return false
	}
	key, ok := requestKey(f["id"])
	if !ok || !v.own(key) {
		return false
	}
	v.mu.Lock()
	ch := v.waiters[key]
	v.mu.Unlock()
	if ch != nil {
		select {
		case ch <- line:
		default:
		}
	}
	return true // a late answer to a capture that gave up is the proxy's too
}

// inverseAnswered resolves a call's undo once it has answered, and writes
// its journal entry.
func (p *mcpProxy) inverseAnswered(key, outcome string, result json.RawMessage) {
	v := p.inverses
	if v == nil {
		return
	}
	v.mu.Lock()
	pi := v.pending[key]
	delete(v.pending, key)
	v.mu.Unlock()
	if pi == nil {
		return
	}
	e := inverse.Entry{ID: newJournalID(), Target: p.target, Tool: pi.name, Agent: p.agent, Grant: pi.receipt.Grant,
		At: pi.receipt.At.UTC(), Args: hex.EncodeToString(pi.receipt.Args[:]), Outcome: outcome,
		Declared: pi.tool.Posture, Spec: pi.tool.Digest(), Residue: pi.tool.Residue, OneShot: pi.tool.OneShot,
		Why: pi.failed}
	unresolved := false
	if outcome == "ok" && pi.tool.Posture.Undoable() {
		if val, err := inverse.ResultValue(result); err == nil {
			pi.values.Result = val
		}
		steps, missing := pi.tool.Plan(pi.values)
		e.Undo = steps
		if len(missing) > 0 {
			unresolved = true
			e.Why = append(e.Why, missing...)
		}
	}
	e.Posture = pi.tool.Effective(len(pi.failed) > 0, unresolved)
	if !e.Posture.Undoable() {
		e.Undo = nil
	}
	b, err := json.MarshalIndent(e, "", "  ")
	if err == nil {
		err = os.MkdirAll(v.dir, 0o700)
	}
	if err == nil {
		err = atomicfile.Write(filepath.Join(v.dir, e.ID+".json"), append(b, '\n'), 0o600)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "aertun proxy: the undo of a %s call could not be kept: %v\n", pi.name, err)
		return
	}
	sum := sha256.Sum256(append(b, '\n'))
	if err := p.audit(audit.Record{Action: "proxy.inverse", Resource: p.target, Outcome: audit.Success,
		Principal: "aertun-proxy", Kind: audit.KindAI, Model: p.agent, Detail: map[string]string{
			"journal": e.ID, "journal_sha256": hex.EncodeToString(sum[:]), "tool": pi.name, "agent": p.agent,
			"grant": e.Grant, "declared": string(e.Declared), "posture": string(e.Posture), "args_sha256": e.Args}}); err != nil {
		fmt.Fprintf(os.Stderr, "aertun proxy: the undo of a %s call could not be recorded: %v\n", pi.name, err)
	}
}

// sweepInverses forgets calls that never answered.
func (p *mcpProxy) sweepInverses(now time.Time) {
	v := p.inverses
	if v == nil {
		return
	}
	v.mu.Lock()
	for k, pi := range v.pending {
		if now.Sub(pi.since) >= p.rec.deadline {
			delete(v.pending, k)
		}
	}
	v.mu.Unlock()
}

func newJournalID() string {
	var b [8]byte
	rand.Read(b[:])
	return time.Now().UTC().Format("20060102T150405") + "-" + hex.EncodeToString(b[:])
}
