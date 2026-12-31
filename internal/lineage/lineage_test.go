// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package lineage

import (
	"strings"
	"testing"
	"time"
)

func records() Records {
	t0 := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	return Records{
		Agents: []AgentRecord{{Name: "watcher", Owner: "dana@acme.example"}, {Name: "ap-bot", Owner: "cfo@acme.example", Disabled: true}},
		Runs:   []RunRecord{{Agent: "watcher", Run: "nightly-1", At: t0, Tools: "aertun_read"}},
		Tokens: []TokenRecord{
			{ID: "tok_a", Name: "laptop", Principal: "dana@acme.example"},
			{ID: "tok_b", Name: "session", Principal: "dana@acme.example", Parent: "tok_a"},
			{ID: "tok_c", Name: "claude-desktop", Principal: "dana@acme.example", Consent: "con_1"},
			{ID: "tok_d", Name: "agent:watcher", Principal: "agent:watcher"},
			{ID: "tok_e", Name: "agent:watcher/nightly-1", Principal: "agent:watcher", Revoked: true},
		},
		Consents: []ConsentRecord{{ID: "con_1", Principal: "dana@acme.example", Agent: "claude-desktop"}},
		Actions: []Action{
			{At: t0.Add(1 * time.Minute), Issuer: "https://aertun.test/mcp", Vantage: "target", Tool: "aertun_read", Actor: "watcher", Grant: "watcher/nightly-1", Index: 0},
			{At: t0.Add(2 * time.Minute), Issuer: "https://dev.test/cc", Vantage: "agent", Tool: "Edit", Actor: "watcher", Grant: "watcher/sess-9", Index: 1},
			{At: t0.Add(3 * time.Minute), Issuer: "https://aertun.test/mcp", Vantage: "target", Tool: "aertun_read", Actor: "claude-desktop", Grant: "tok_c", Index: 2},
			{At: t0.Add(4 * time.Minute), Issuer: "https://gw.test", Vantage: "gateway", Tool: "wire", Actor: "ap-bot", Index: 3},
			{At: t0.Add(5 * time.Minute), Issuer: "https://elsewhere.test", Vantage: "agent", Tool: "x", Actor: "someone", Grant: "theirs", Index: 4},
		},
		Guarded: []Guarded{
			{At: t0.Add(90 * time.Second), Agent: "watcher", Session: "sess-9", Tool: "Edit", Reach: "local", Decision: "defer", Snapshot: "s1", Kind: "files"},
			{At: t0.Add(150 * time.Second), Agent: "watcher", Session: "sess-9", Tool: "Bash", Reach: "local", Decision: "defer", Snapshot: "s2", Kind: "tree"},
		},
	}
}

func TestTheTreeIsTheStoresOwn(t *testing.T) {
	f := Build(records())
	var roots []string
	for _, r := range f.Roots() {
		roots = append(roots, r.ID)
	}
	if strings.Join(roots, " ") != "agent:ap-bot agent:watcher person:dana@acme.example" {
		t.Fatalf("roots: %v", roots)
	}
	var lines []string
	n, _ := f.Node("agent:watcher")
	Walk(n, func(m *Node, d int) {
		lines = append(lines, strings.Repeat("  ", d)+m.ID)
	})
	want := "agent:watcher\n  run:watcher/nightly-1\n    token:tok_e\n  session:watcher/sess-9\n  token:tok_d"
	if strings.Join(lines, "\n") != want {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), want)
	}
	dana, _ := f.Node("person:dana@acme.example")
	lines = nil
	Walk(dana, func(m *Node, d int) { lines = append(lines, strings.Repeat("  ", d)+m.ID) })
	want = "person:dana@acme.example\n  consent:con_1\n    token:tok_c\n  token:tok_a\n    token:tok_b"
	if strings.Join(lines, "\n") != want {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), want)
	}
}

func TestActionsLandUnderTheirGrant(t *testing.T) {
	f := Build(records())
	run, _ := f.Node("run:watcher/nightly-1")
	sess, _ := f.Node("session:watcher/sess-9")
	con, _ := f.Node("token:tok_c")
	bot, _ := f.Node("agent:ap-bot")
	if len(run.Actions) != 1 || len(sess.Actions) != 1 || len(con.Actions) != 1 || len(bot.Actions) != 1 {
		t.Fatalf("run %d, session %d, consent token %d, bot %d", len(run.Actions), len(sess.Actions), len(con.Actions), len(bot.Actions))
	}
	if !bot.Revoked {
		t.Fatal("a disabled agent is not shown so")
	}
	if len(sess.Guarded) != 2 || sess.Guarded[0].Snapshot != "s1" {
		t.Fatalf("guarded: %+v", sess.Guarded)
	}
	watcher, _ := f.Node("agent:watcher")
	as, gs := Under(watcher)
	if len(as) != 2 || len(gs) != 2 || !as[0].At.After(as[1].At) || gs[0].Snapshot != "s2" {
		t.Fatalf("under the agent, newest first: %+v %+v", as, gs)
	}
	// An action under nothing this store granted is in no subtree.
	for _, r := range f.Roots() {
		a, _ := Under(r)
		for _, x := range a {
			if x.Grant == "theirs" {
				t.Fatal("an outside party's action was placed under a grant here")
			}
		}
	}
}

func TestResolve(t *testing.T) {
	f := Build(records())
	for arg, want := range map[string]string{
		"watcher": "agent:watcher", "watcher/nightly-1": "run:watcher/nightly-1", "watcher/sess-9": "session:watcher/sess-9",
		"tok_b": "token:tok_b", "con_1": "consent:con_1", "person:dana@acme.example": "person:dana@acme.example",
	} {
		if n, err := f.Resolve(arg); err != nil || n.ID != want {
			t.Errorf("%s: %v %v", arg, n, err)
		}
	}
	if _, err := f.Resolve("nobody"); err == nil {
		t.Error("an unknown name resolved")
	}
}
