// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/aep"
	"github.com/aertun/aertun/internal/gittest"
	"github.com/aertun/aertun/internal/guard"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/recall"
	"github.com/aertun/aertun/internal/receiptlog"
)

// agentSession is the plan's own demonstration, on the workstation: an
// agent's session deletes a project's build and .env and overwrites a file
// outside it, each call guarded and receipted, and a gateway sees it wire
// money. It returns the file outside the project.
func agentSession(t *testing.T, root, proj, key string) string {
	t.Helper()
	notes := filepath.Join(t.TempDir(), "notes.txt")
	os.WriteFile(notes, []byte("mine\n"), 0o644)
	call := func(tool string, input map[string]any, do func()) {
		guarded(t, root, proj, tool, input)
		do()
		post := strings.Replace(guardEvent(t, proj, tool, input), `"PreToolUse"`, `"PostToolUse"`, 1)
		if err := runHook(t, root, post, "--agent", "watcher", "--key", key, "--issuer", "https://dev.test/cc"); err != nil {
			t.Fatal(err)
		}
	}
	call("Bash", map[string]any{"command": "rm -rf build .env"}, func() {
		os.RemoveAll(filepath.Join(proj, "build"))
		os.Remove(filepath.Join(proj, ".env"))
		os.WriteFile(filepath.Join(proj, "stray.log"), []byte("junk\n"), 0o644)
	})
	call("Write", map[string]any{"file_path": notes, "content": "overwritten by the agent\n"}, func() {
		os.WriteFile(notes, []byte("overwritten by the agent\n"), 0o644)
	})
	dir := filepath.Join(root, "receipts")
	l, _ := receiptlog.Open(dir, "")
	k, _ := pack.LoadKey(key)
	signer, _, _ := receiptlog.Signers(k)
	args, _ := aep.ArgsDigest([]byte(`{"amount":48500}`))
	if err := issueReceipt(dir, l, signer, "https://gw.test", aep.Receipt{Action: aep.Action{Target: "https://bank.test/",
		Tool: "wire_funds", Args: args}, Vantage: "gateway", At: time.Now(), Actor: "watcher", Grant: "watcher/s1",
		Outcome: "ok"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return notes
}

func recallExecute(root, key, out string) error {
	return cmdRecall(root, []string{"watcher", "--execute", "--why", "prompt-injected", "--key", key,
		"--issuer", "https://aertun.test", "--out", out})
}

// One recall disables the agent, puts the project and the file back as
// they were, and signs a certificate naming the payment as what it could
// not take back. A second recall puts nothing back again.
func TestRecallTakesTheGrantBackAndPutsTheTreeBack(t *testing.T) {
	root, key, pub := hookSite(t)
	proj := guardProject(t)
	before := listingOf(t, proj)
	notes := agentSession(t, root, proj, key)

	asAdmin(t, root)
	buf := jsonOut(t)
	if err := cmdRecall(root, []string{"watcher"}); err != nil {
		t.Fatal(err)
	}
	var plan recall.Plan
	if err := json.Unmarshal(buf.Bytes(), &plan); err != nil {
		t.Fatalf("%v: %s", err, buf.String())
	}
	if len(plan.Undo) != 2 || plan.Undo[0].Kind != "tree" || plan.Undo[1].Kind != "files" {
		t.Fatalf("the plan: %+v", plan.Undo)
	}
	if agentRefusal(root, "watcher", false) != "" {
		t.Fatal("a plan disabled the agent")
	}

	cert := filepath.Join(t.TempDir(), "recall.json")
	if err := recallExecute(root, key, cert); err != nil {
		t.Fatal(err)
	}
	if why := agentRefusal(root, "watcher", false); !strings.Contains(why, "disabled") {
		t.Fatalf("the agent was not disabled: %q", why)
	}
	if after := listingOf(t, proj); after != before {
		t.Fatalf("the project is not back:\nbefore\n%s\nafter\n%s", before, after)
	}
	if b, _ := os.ReadFile(notes); string(b) != "mine\n" {
		t.Fatalf("the file outside the project is not back: %q", b)
	}
	b, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := pack.LoadPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	c, err := recall.Verify(b, pk)
	if err != nil {
		t.Fatal(err)
	}
	if c.Why != "prompt-injected" || c.Standing() != 1 || c.Note == "" {
		t.Fatalf("the certificate: standing %d, why %q, note %q: %+v", c.Standing(), c.Why, c.Note, c.Actions)
	}
	for _, it := range c.Actions {
		if !it.Covered && it.Tool != "wire_funds" {
			t.Fatalf("standing: %+v", it)
		}
	}
	for _, u := range c.Undo {
		if !u.Done || u.Before == "" {
			t.Fatalf("an undo step: %+v", u)
		}
	}
	if err := cmdRecall("", []string{"verify", cert, "--public-key", pub}); err != nil {
		t.Fatal(err)
	}
	done := guardRecords(t, root, "recall.done")
	if len(done) != 1 || len(strings.Fields(done[0].Detail["snapshots"])) != 2 || done[0].Detail["certificate_sha256"] == "" {
		t.Fatalf("the recall's record: %+v", done)
	}
	// A certificate is not written over another.
	if err := recallExecute(root, key, cert); err == nil {
		t.Fatal("a certificate was overwritten")
	}
	// The owner works on; a second recall reverts none of it.
	os.WriteFile(filepath.Join(proj, "app.py"), []byte("the owner's work\n"), 0o644)
	buf.Reset()
	if err := recallExecute(root, key, filepath.Join(t.TempDir(), "again.json")); err != nil {
		t.Fatal(err)
	}
	var again recall.Certificate
	json.Unmarshal(buf.Bytes(), &again)
	if len(again.Undo) != 0 || len(again.Revoke) != 0 || again.Standing() != 1 {
		t.Fatalf("a second recall: %+v", again)
	}
	if b, _ := os.ReadFile(filepath.Join(proj, "app.py")); string(b) != "the owner's work\n" {
		t.Fatal("a second recall reverted the owner's work")
	}
	// Each step is undone by name, as any undo is.
	if err := cmdHook(root, []string{"undo", c.Undo[0].Before}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(proj, "stray.log")); err != nil {
		t.Fatal("undoing the recall's step did not bring back the tree it replaced")
	}
}

// A snapshot record changed since the audit log recorded it is not
// restored by a recall: the step is refused, the certificate says so,
// and what the step would have put back stands.
func TestRecallRefusesARewrittenSnapshotRecord(t *testing.T) {
	root, key, pub := hookSite(t)
	proj := guardProject(t)
	agentSession(t, root, proj, key)
	id := guardRecords(t, root, "hook.guarded")[0].Detail["snapshot"]
	path := filepath.Join(root, "guard", "snapshots", id+".json")
	b, _ := os.ReadFile(path)
	os.WriteFile(path, bytes.Replace(b, []byte(`"summary":"`), []byte(`"summary":"forged `), 1), 0o600)

	asAdmin(t, root)
	jsonOut(t)
	cert := filepath.Join(t.TempDir(), "recall.json")
	if err := recallExecute(root, key, cert); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(proj, "build", "out.bin")); err == nil {
		t.Fatal("a rewritten record was restored")
	}
	cb, _ := os.ReadFile(cert)
	pk, _ := pack.LoadPublicKey(pub)
	c, err := recall.Verify(cb, pk)
	if err != nil {
		t.Fatal(err)
	}
	tree := c.Undo[0]
	if tree.Kind != "tree" || tree.Done || len(tree.Problems) == 0 || !strings.Contains(tree.Problems[0], "audit log") {
		t.Fatalf("the tree step: %+v", tree)
	}
	if c.Standing() != 2 || c.Note != "" {
		t.Fatalf("standing %d, note %q", c.Standing(), c.Note)
	}
	if strings.Contains(guardRecords(t, root, "recall.done")[0].Detail["snapshots"], id) {
		t.Fatal("a snapshot not put back is recorded as put back")
	}
}

// listingOf is every path under dir and what it holds.
func listingOf(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if info.IsDir() {
			lines = append(lines, rel+"/")
			return nil
		}
		b, _ := os.ReadFile(p)
		lines = append(lines, rel+" "+string(b))
		return nil
	})
	return strings.Join(lines, "\n")
}

// A session that moves git's pointers, a reset and a commit, is put back
// pointers and all, and the certificate counts both calls as put back.
func TestRecallPutsBackARepositorysPointers(t *testing.T) {
	proj := filepath.Join(t.TempDir(), "proj")
	git := gittest.Repo(t, proj)
	root, key, pub := hookSite(t)
	head := git("rev-parse", "HEAD")

	call := func(command string, do func()) {
		input := map[string]any{"command": command}
		guarded(t, root, proj, "Bash", input)
		do()
		post := strings.Replace(guardEvent(t, proj, "Bash", input), `"PreToolUse"`, `"PostToolUse"`, 1)
		if err := runHook(t, root, post, "--agent", "watcher", "--key", key, "--issuer", "https://dev.test/cc"); err != nil {
			t.Fatal(err)
		}
	}
	call("git reset --hard HEAD~1", func() { git("reset", "-q", "--hard", "HEAD~1") })
	call("git commit -am 'the agent'", func() {
		os.WriteFile(filepath.Join(proj, "app.py"), []byte("the agent's\n"), 0o644)
		git("commit", "-qam", "the agent")
	})
	if git("rev-parse", "HEAD") == head {
		t.Fatal("the session moved nothing")
	}

	asAdmin(t, root)
	jsonOut(t)
	cert := filepath.Join(t.TempDir(), "recall.json")
	if err := recallExecute(root, key, cert); err != nil {
		t.Fatal(err)
	}
	if got := git("rev-parse", "HEAD"); got != head {
		t.Fatalf("HEAD is %s, not %s", got, head)
	}
	if got := git("status", "--porcelain"); got != "" {
		t.Fatalf("the tree and the index do not agree with HEAD:\n%s", got)
	}
	b, _ := os.ReadFile(cert)
	pk, _ := pack.LoadPublicKey(pub)
	c, err := recall.Verify(b, pk)
	if err != nil {
		t.Fatal(err)
	}
	if c.Standing() != 0 || len(c.Actions) != 2 {
		t.Fatalf("the certificate: %+v", c.Actions)
	}
}

// The horizon of the demonstration session: two snapshots, each kept for
// the guard's retention, the first to close the horizon, and the payment
// standing.
func TestTheHorizonOfASession(t *testing.T) {
	root, key, _ := hookSite(t)
	proj := guardProject(t)
	agentSession(t, root, proj, key)
	asAdmin(t, root)
	buf := jsonOut(t)
	if err := cmdHorizon(root, []string{"watcher"}); err != nil {
		t.Fatal(err)
	}
	var h recall.Horizon
	if err := json.Unmarshal(buf.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	if len(h.Windows) != 2 || h.First == nil || h.Standing != 1 || len(h.Broken) != 0 {
		t.Fatalf("%+v", h)
	}
	if left := time.Until(*h.First); left < guard.Retention-time.Minute || left > guard.Retention {
		t.Fatalf("the horizon is %s away", left)
	}
}
