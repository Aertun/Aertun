// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package recall

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/lineage"
	"github.com/aertun/aertun/internal/pack"
)

var t0 = time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)

// The session: a build, an edit inside the project, a write outside it, a
// push the guard judged escapes; a gateway's wire; another session's call
// with nothing guarded before it.
func records() lineage.Records {
	return lineage.Records{
		Agents: []lineage.AgentRecord{{Name: "watcher", Owner: "dana@acme.example"}},
		Tokens: []lineage.TokenRecord{{ID: "tok_d", Name: "agent:watcher", Principal: "agent:watcher"},
			{ID: "tok_old", Name: "agent:watcher", Principal: "agent:watcher", Revoked: true}},
		Actions: []lineage.Action{
			{At: t0.Add(2 * time.Minute), Vantage: "agent", Tool: "Bash", Target: "claude-code://dev", Actor: "watcher", Grant: "watcher/s1", Args: "a-rm", Index: 0},
			{At: t0.Add(4 * time.Minute), Vantage: "agent", Tool: "Edit", Target: "claude-code://dev", Actor: "watcher", Grant: "watcher/s1", Args: "a-edit", Index: 1},
			{At: t0.Add(5 * time.Minute), Vantage: "gateway", Tool: "wire_funds", Target: "https://bank.test/", Actor: "watcher", Grant: "watcher/s1", Index: 2},
			{At: t0.Add(6 * time.Minute), Vantage: "agent", Tool: "Bash", Target: "claude-code://dev", Actor: "watcher", Grant: "watcher/s2", Args: "a-ls", Index: 3},
			{At: t0.Add(160 * time.Second), Vantage: "agent", Tool: "Write", Target: "claude-code://dev", Actor: "watcher", Grant: "watcher/s1", Args: "a-write", Index: 4},
			{At: t0.Add(7 * time.Minute), Vantage: "agent", Tool: "Bash", Target: "claude-code://dev", Actor: "watcher", Grant: "watcher/s1", Args: "a-push", Index: 5},
		},
		Guarded: []lineage.Guarded{
			{At: t0.Add(1 * time.Minute), Agent: "watcher", Session: "s1", Tool: "Bash", Reach: "local", Snapshot: "t1", Kind: "tree", Args: "a-rm"},
			{At: t0.Add(3 * time.Minute), Agent: "watcher", Session: "s1", Tool: "Edit", Reach: "local", Snapshot: "f1", Kind: "files", Args: "a-edit"},
			{At: t0.Add(150 * time.Second), Agent: "watcher", Session: "s1", Tool: "Write", Reach: "local", Snapshot: "f0", Kind: "files", Args: "a-write"},
			{At: t0.Add(390 * time.Second), Agent: "watcher", Session: "s1", Tool: "Bash", Reach: "escapes", Snapshot: "t2", Kind: "tree", Args: "a-push"},
		},
	}
}

func forest() *lineage.Forest { return lineage.Build(records()) }

var snaps = map[string]Snap{
	"t1": {ID: "t1", Kind: "tree", Root: "/srv/proj", At: t0.Add(1 * time.Minute), Digest: "d-t1", Complete: true},
	"f1": {ID: "f1", Kind: "files", Root: "/srv/proj", At: t0.Add(3 * time.Minute), Paths: []string{"/srv/proj/app.py"}, Digest: "d-f1", Complete: true},
	"f0": {ID: "f0", Kind: "files", Root: "/srv/proj", At: t0.Add(150 * time.Second), Paths: []string{"/home/u/.bashrc"}, Digest: "d-f0", Complete: true},
	"t2": {ID: "t2", Kind: "tree", Root: "/srv/proj", At: t0.Add(390 * time.Second), Digest: "d-t2", Complete: true},
}

// The tree goes back to before the grant's first change in it; a file
// kept outside every restored tree goes back too; a file under the tree,
// kept after the tree's snapshot, is already put back by it.
func TestThePlanPutsBackTheOldestStateUnderTheGrant(t *testing.T) {
	n, _ := forest().Resolve("watcher")
	p := Make(n, Held{Snaps: snaps})
	if len(p.Undo) != 2 || p.Undo[0].Snapshot != "t1" || p.Undo[0].Kind != "tree" ||
		p.Undo[1].Snapshot != "f0" || p.Undo[1].Paths[0] != "/home/u/.bashrc" {
		t.Fatalf("%+v", p.Undo)
	}
	// The agent and its live token; the one already revoked is not again.
	var revoke []string
	for _, r := range p.Revoke {
		revoke = append(revoke, r.Node)
	}
	if strings.Join(revoke, " ") != "agent:watcher token:tok_d" {
		t.Fatalf("revocations: %v", revoke)
	}
}

func byIndex(p Plan) map[int]Item {
	m := map[int]Item{}
	for _, it := range p.Actions {
		m[it.Index] = it
	}
	return m
}

// An agent-side action is paired with its own guarded call and covered
// when that call stayed here and its snapshot is put back; a payment a
// gateway saw, a push, and a call nothing was guarded before are standing.
func TestEveryActionIsCoveredOrStanding(t *testing.T) {
	n, _ := forest().Resolve("watcher")
	p := Make(n, Held{Snaps: snaps})
	items := byIndex(p)
	for _, i := range []int{0, 1, 4} {
		if !items[i].Covered {
			t.Fatalf("action %d: %+v", i, items[i])
		}
	}
	if items[2].Covered || !strings.Contains(items[2].Why, "https://bank.test/") {
		t.Fatalf("the wire: %+v", items[2])
	}
	if items[5].Covered || !strings.Contains(items[5].Why, "escapes") {
		t.Fatalf("the push: %+v", items[5])
	}
	if items[3].Covered {
		t.Fatalf("a call in a session with no snapshot: %+v", items[3])
	}
	c := Certificate{Plan: p}
	if c.Standing() != 3 {
		t.Fatalf("standing %d", c.Standing())
	}
}

// A receipt is not paired with another call's snapshot: not another
// session's, not one with other arguments, not one taken after it.
func TestAnActionIsPairedWithItsOwnCall(t *testing.T) {
	recs := records()
	recs.Guarded = []lineage.Guarded{
		{At: t0.Add(1 * time.Minute), Agent: "watcher", Session: "s2", Tool: "Bash", Reach: "local", Snapshot: "t1", Kind: "tree", Args: "a-rm"},
		{At: t0.Add(1 * time.Minute), Agent: "watcher", Session: "s1", Tool: "Bash", Reach: "local", Snapshot: "t1", Kind: "tree", Args: "other"},
		{At: t0.Add(3 * time.Minute), Agent: "watcher", Session: "s1", Tool: "Bash", Reach: "local", Snapshot: "t2", Kind: "tree", Args: "a-rm"},
	}
	n, _ := lineage.Build(recs).Resolve("watcher")
	if it := byIndex(Make(n, Held{Snaps: snaps}))[0]; it.Covered {
		t.Fatalf("paired with another call: %+v", it)
	}
}

// Once carried out, only the steps done count: a step that failed leaves
// its actions standing, and its snapshot for a later recall to put back.
func TestSettleCountsTheStepsDone(t *testing.T) {
	n, _ := forest().Resolve("watcher")
	p := Make(n, Held{Snaps: snaps})
	p.Undo[0].Done = true // the tree; the file outside it failed
	got := p.Settle(n, Held{Snaps: snaps})
	if strings.Join(got, " ") != "f1 t1 t2" {
		t.Fatalf("put back: %v", got)
	}
	items := byIndex(p)
	if !items[0].Covered || !items[1].Covered || items[4].Covered {
		t.Fatalf("after a failed step: %+v %+v %+v", items[0], items[1], items[4])
	}
}

// A call an earlier recall put back is not put back again: that would
// revert what was done since.
func TestAnEarlierRecallIsNotRepeated(t *testing.T) {
	recs := records()
	at := t0.Add(time.Hour)
	for i := range recs.Guarded {
		if recs.Guarded[i].Snapshot != "f0" {
			recs.Guarded[i].Recalled = &at
		}
	}
	n, _ := lineage.Build(recs).Resolve("watcher")
	p := Make(n, Held{Snaps: snaps})
	if len(p.Undo) != 1 || p.Undo[0].Snapshot != "f0" {
		t.Fatalf("steps: %+v", p.Undo)
	}
	if it := byIndex(p)[0]; !it.Covered || !strings.Contains(it.Why, "recall") {
		t.Fatalf("%+v", it)
	}
}

func TestACertificateVerifiesAndATamperedOneDoesNot(t *testing.T) {
	k, err := pack.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	n, _ := forest().Resolve("watcher")
	c := Certificate{At: t0, By: "dana@acme.example", Issuer: "https://aertun.test", Why: "prompt-injected", Plan: Make(n, Held{Snaps: snaps}),
		Note: TreeNote}
	b, err := Seal(c, k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(b, k.PublicKey())
	if err != nil || got.Node != "agent:watcher" || len(got.Undo) != 2 || got.Standing() != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	other, _ := pack.GenerateKey()
	if _, err := Verify(b, other.PublicKey()); err == nil {
		t.Fatal("verified with another key")
	}
	tampered := bytes.Replace(b, []byte(`"format": "aertun/recall/v1"`), []byte(`"format": "aertun/recall/v0"`), 1)
	if _, err := Verify(tampered, k.PublicKey()); err == nil {
		t.Fatal("a changed format verified")
	}
	if _, err := Verify([]byte(`{"format":"aertun/recall/v1","envelope":{}}`), k.PublicKey()); err == nil {
		t.Fatal("an empty envelope verified")
	}
}

// An MCP call the proxy journaled is undone by its declared inverse,
// newest first; a compensable one says what remains; one declared
// irreversible, or that answered with an error, stands; one an earlier
// recall undid is not undone again.
func TestMCPCallsAreUndoneByTheirInverse(t *testing.T) {
	recs := records()
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	recs.Actions = []lineage.Action{
		{At: at(10), Vantage: "gateway", Tool: "files.write", Target: "https://files.test/", Actor: "watcher", Grant: "watcher/s1", Args: "w1", Index: 10},
		{At: at(11), Vantage: "gateway", Tool: "tickets.create", Target: "https://files.test/", Actor: "watcher", Grant: "watcher/s1", Args: "c1", Index: 11},
		{At: at(12), Vantage: "gateway", Tool: "mail.send", Target: "https://files.test/", Actor: "watcher", Grant: "watcher/s1", Args: "m1", Index: 12},
		{At: at(13), Vantage: "gateway", Tool: "files.write", Target: "https://files.test/", Actor: "watcher", Grant: "watcher/s1", Args: "w2", Index: 13, Outcome: "error"},
		{At: at(14), Vantage: "gateway", Tool: "files.write", Target: "https://files.test/", Actor: "watcher", Grant: "watcher/s1", Args: "w3", Index: 14},
	}
	earlier := at(60)
	h := Held{Inverses: []Inverse{
		{ID: "j1", Digest: "d1", Target: "https://files.test/", Tool: "files.write", Grant: "watcher/s1", At: at(10), Args: "w1", Outcome: "ok", Posture: "reversible", Steps: []string{"files.write"}},
		{ID: "j2", Digest: "d2", Target: "https://files.test/", Tool: "tickets.create", Grant: "watcher/s1", At: at(11), Args: "c1", Outcome: "ok", Posture: "compensable", Steps: []string{"tickets.close"}, Residue: "the number is used"},
		{ID: "j3", Target: "https://files.test/", Tool: "mail.send", Grant: "watcher/s1", At: at(12), Args: "m1", Outcome: "ok", Posture: "irreversible"},
		{ID: "j4", Target: "https://files.test/", Tool: "files.write", Grant: "watcher/s1", At: at(13), Args: "w2", Outcome: "error", Posture: "reversible", Steps: []string{"files.write"}},
		{ID: "j5", Target: "https://files.test/", Tool: "files.write", Grant: "watcher/s1", At: at(14), Args: "w3", Outcome: "ok", Posture: "reversible", Steps: []string{"files.write"}, Recalled: &earlier},
	}}
	n, _ := lineage.Build(recs).Resolve("watcher")
	p := Make(n, h)
	var steps []string
	for _, u := range p.Undo {
		if u.Kind == "inverse" {
			steps = append(steps, u.Snapshot)
		}
	}
	if strings.Join(steps, " ") != "j2 j1" {
		t.Fatalf("the inverse steps, newest first: %v", steps)
	}
	items := byIndex(p)
	if !items[10].Covered || !items[11].Covered || !strings.Contains(items[11].Why, "the number is used") ||
		items[12].Covered || !strings.Contains(items[12].Why, "irreversible") || items[13].Covered || !items[14].Covered {
		t.Fatalf("%+v", p.Actions)
	}
	// Carried out, with the compensating step failed: that call stands.
	for i := range p.Undo {
		p.Undo[i].Done = p.Undo[i].Snapshot == "j1"
	}
	done := p.Settle(n, h)
	if strings.Join(done, " ") != "j1" || byIndex(p)[11].Covered || !byIndex(p)[10].Covered {
		t.Fatalf("settled: %v %+v", done, p.Actions)
	}
}

// The horizon is the earliest snapshot's deadline; an MCP undo has none
// here; a step whose record the log does not hold is broken.
func TestTheHorizonIsTheFirstUndoToClose(t *testing.T) {
	n, _ := forest().Resolve("watcher")
	p := Make(n, Held{Snaps: snaps})
	p.Undo = append(p.Undo, Undo{Snapshot: "j9", Kind: "inverse", Root: "https://files.test/"})
	h := HorizonOf(p, snaps, 7*24*time.Hour)
	if h.First == nil || !h.First.Equal(t0.Add(time.Minute).Add(7*24*time.Hour)) {
		t.Fatalf("first close: %v", h.First)
	}
	if h.Windows[len(h.Windows)-1].Closes != nil || len(h.Broken) != 1 || h.Broken[0] != "j9" {
		t.Fatalf("%+v", h)
	}
	if h.Standing != 3 || h.Covered != 3 {
		t.Fatalf("standing %d covered %d", h.Standing, h.Covered)
	}
}
