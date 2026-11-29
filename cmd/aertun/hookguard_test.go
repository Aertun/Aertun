// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/out"
)

// guardEvent is a PreToolUse event as Claude Code sends it.
func guardEvent(t *testing.T, cwd, tool string, input map[string]any) string {
	t.Helper()
	in, _ := json.Marshal(input)
	b, _ := json.Marshal(map[string]any{"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": tool,
		"tool_input": json.RawMessage(in), "tool_use_id": "toolu_" + tool, "cwd": cwd})
	return string(b)
}

// guarded runs the hook on one call and returns what it told Claude Code.
func guarded(t *testing.T, root, cwd, tool string, input map[string]any) string {
	t.Helper()
	var out bytes.Buffer
	old := hookStdout
	hookStdout = &out
	defer func() { hookStdout = old }()
	if err := runHook(t, root, guardEvent(t, cwd, tool, input), "--agent", "watcher"); err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	return out.String()
}

func guardRecords(t *testing.T, root, action string) []audit.Event {
	t.Helper()
	events, err := audit.Read(auditPath(root))
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, e := range events {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func guardProject(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "proj")
	for name, content := range map[string]string{"app.py": "original\n", "build/out.bin": "built\n", ".env": "TOKEN=abc\n"} {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o755)
		os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644)
	}
	return dir
}

// The hook never grants: for every kind of call it says nothing, or it
// asks. Reading costs nothing and is not recorded.
func TestTheGuardNeverGrants(t *testing.T) {
	root, _, _ := hookSite(t)
	proj := guardProject(t)
	for _, c := range []struct {
		tool  string
		input map[string]any
		ask   bool
	}{
		{"Read", map[string]any{"file_path": "app.py"}, false},
		{"Write", map[string]any{"file_path": filepath.Join(proj, "app.py")}, false},
		{"Edit", map[string]any{"file_path": filepath.Join(proj, "app.py")}, false},
		{"Bash", map[string]any{"command": "ls"}, false},
		{"Bash", map[string]any{"command": "rm -rf build"}, false},
		{"Bash", map[string]any{"command": "git push --force origin main"}, true},
		{"Bash", map[string]any{"command": "curl -X POST https://x.test -d a=1"}, true},
		{"mcp__unknown__do_thing", map[string]any{"arbitrary": "payload"}, false},
	} {
		out := guarded(t, root, proj, c.tool, c.input)
		if strings.Contains(out, "allow") {
			t.Fatalf("%s granted: %s", c.tool, out)
		}
		if (out != "") != c.ask {
			t.Errorf("%s %v: %q", c.tool, c.input, out)
		}
	}
	recs := guardRecords(t, root, "hook.guarded")
	if len(recs) != 6 {
		t.Fatalf("%d calls recorded; reads are not, everything else is", len(recs))
	}
	for _, r := range recs {
		if r.Detail["agent"] != "watcher" || r.Detail["snapshot"] == "" || r.Kind != audit.KindAI {
			t.Errorf("%+v", r)
		}
	}
}

// A one-way door asks, says what cannot be taken back, and how to put
// back everything before it.
func TestAOneWayDoorAsksWithAReasonAndAnUndo(t *testing.T) {
	root, _, _ := hookSite(t)
	proj := guardProject(t)
	out := guarded(t, root, proj, "Bash", map[string]any{"command": "git push --force origin main"})
	var d struct {
		H struct {
			Event, Decision, Reason string
		} `json:"hookSpecificOutput"`
	}
	var raw map[string]map[string]string
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatal(err)
	}
	h := raw["hookSpecificOutput"]
	d.H.Event, d.H.Decision, d.H.Reason = h["hookEventName"], h["permissionDecision"], h["permissionDecisionReason"]
	if d.H.Event != "PreToolUse" || d.H.Decision != "ask" || !strings.Contains(d.H.Reason, "force-pushes") ||
		!strings.Contains(d.H.Reason, "aertun hook undo ") {
		t.Fatalf("%+v", d.H)
	}
	if rec := guardRecords(t, root, "hook.guarded")[0]; rec.Detail["decision"] != "ask" || rec.Detail["reach"] != "escapes" {
		t.Fatalf("%+v", rec.Detail)
	}
}

// What the agent changed is put back: an edited file by its copy, a
// deleted directory by the tree's snapshot, each recorded, and the log
// says which were.
func TestUndoPutsBackWhatTheAgentChanged(t *testing.T) {
	root, _, _ := hookSite(t)
	proj := guardProject(t)
	app := filepath.Join(proj, "app.py")

	t.Chdir(proj) // undo with no snapshot named acts on the project here
	guarded(t, root, proj, "Edit", map[string]any{"file_path": app})
	os.WriteFile(app, []byte("clobbered\n"), 0o644)
	if err := cmdHook(root, []string{"undo"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(app); string(b) != "original\n" {
		t.Fatalf("the edit was not undone: %q", b)
	}

	guarded(t, root, proj, "Bash", map[string]any{"command": "rm -rf build .env"})
	os.RemoveAll(filepath.Join(proj, "build"))
	os.Remove(filepath.Join(proj, ".env"))
	os.WriteFile(filepath.Join(proj, "stray.log"), []byte("junk\n"), 0o644)
	if err := cmdHook(root, []string{"undo", "--dry-run"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(proj, "build")); err == nil {
		t.Fatal("a dry run put something back")
	}
	if err := cmdHook(root, []string{"undo"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(proj, "build", "out.bin")); string(b) != "built\n" {
		t.Fatal("the deleted directory is not back")
	}
	if b, _ := os.ReadFile(filepath.Join(proj, ".env")); string(b) != "TOKEN=abc\n" {
		t.Fatal("the ignored-by-git file is not back")
	}
	if _, err := os.Stat(filepath.Join(proj, "stray.log")); err == nil {
		t.Fatal("a file made since is still there")
	}
	if undone := guardRecords(t, root, "hook.undone"); len(undone) != 2 {
		t.Fatalf("%d undos recorded", len(undone))
	}
	st, _ := guardStore(root)
	calls, _, err := guardedCalls(root, st)
	if err != nil || len(calls) != 2 || !calls[0].Undone || !calls[1].Undone || calls[0].Summary != "Bash: rm -rf build .env" {
		t.Fatalf("%+v %v", calls, err)
	}
	if err := cmdHook(root, []string{"undo"}); err == nil || !strings.Contains(err.Error(), "nothing recorded") {
		t.Fatalf("with everything undone: %v", err)
	}
	// The undo can itself be undone: the tree as it was before it.
	last := guardRecords(t, root, "hook.undone")[1].Detail["before"]
	if err := cmdHook(root, []string{"undo", last}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(proj, "build")); err == nil {
		t.Fatal("undoing the undo did not take build/ away again")
	}
	if b, _ := os.ReadFile(filepath.Join(proj, "stray.log")); string(b) != "junk\n" {
		t.Fatal("undoing the undo did not bring the stray file back")
	}
}

// A snapshot record changed since the audit log recorded it is not
// restored: a forged record could otherwise empty any directory.
func TestARewrittenSnapshotRecordIsNotRestored(t *testing.T) {
	root, _, _ := hookSite(t)
	proj := guardProject(t)
	guarded(t, root, proj, "Bash", map[string]any{"command": "rm -rf build"})
	id := guardRecords(t, root, "hook.guarded")[0].Detail["snapshot"]
	path := filepath.Join(root, "guard", "snapshots", id+".json")
	b, _ := os.ReadFile(path)
	os.WriteFile(path, bytes.Replace(b, []byte(`"summary":"`), []byte(`"summary":"forged `), 1), 0o600)
	err := cmdHook(root, []string{"undo", id})
	if err == nil || !strings.Contains(err.Error(), "changed since") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(proj, "build", "out.bin")); err != nil {
		t.Fatal("the tree was touched")
	}
}

// A call that needed a snapshot and got none is asked about: going ahead
// unasked would be going ahead with no undo.
func TestNoSnapshotMeansAQuestion(t *testing.T) {
	root, _, _ := hookSite(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	out := guarded(t, root, home, "Bash", map[string]any{"command": "rm -rf projects"})
	if !strings.Contains(out, `"permissionDecision":"ask"`) || !strings.Contains(out, "Nothing could be snapshotted") {
		t.Fatalf("%s", out)
	}
	if strings.Contains(out, "allow") {
		t.Fatal("granted")
	}
}

// git runs what its hooks and configuration name: writing them is asked
// about even with the file kept.
func TestWritingGitsHooksIsAsked(t *testing.T) {
	root, _, _ := hookSite(t)
	proj := guardProject(t)
	os.MkdirAll(filepath.Join(proj, ".git", "hooks"), 0o755)
	for _, f := range []string{".git/hooks/pre-commit", ".git/config"} {
		out := guarded(t, root, proj, "Write", map[string]any{"file_path": filepath.Join(proj, f)})
		if !strings.Contains(out, "hooks or configuration") {
			t.Errorf("%s: %q", f, out)
		}
	}
}

// An event the kill switch cannot read does not let a call run past it,
// unless it says it comes after a call that already ran.
func TestAnUnreadableEventIsRefused(t *testing.T) {
	root, _, _ := hookSite(t)
	var deny errHookDeny
	for _, ev := range []string{`{not json`, `{"hook_event_name":"PreToolUse","tool_input":` + strings.Repeat(" ", MaxHookInput) + `{}}`} {
		if err := runHook(t, root, ev, "--agent", "watcher"); !errors.As(err, &deny) {
			t.Errorf("%.40q: %v", ev, err)
		}
	}
	post := `{"hook_event_name":"PostToolUse","tool_name":"Read","tool_response":"` + strings.Repeat("x", MaxHookInput) + `"}`
	if err := runHook(t, root, post, "--agent", "watcher"); err == nil || errors.As(err, &deny) {
		t.Fatalf("a call that already ran: %v", err)
	}
}

// A command's text stays in the snapshot store, beside the store, and
// never reaches the audit log, which is exported.
func TestACommandsTextStaysOutOfTheAuditLog(t *testing.T) {
	root, _, _ := hookSite(t)
	proj := guardProject(t)
	guarded(t, root, proj, "Bash", map[string]any{"command": "make deploy TOKEN=hunter2-secret"})
	b, err := os.ReadFile(auditPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("hunter2")) {
		t.Fatal("the command's text is in the audit log")
	}
	st, _ := guardStore(root)
	calls, _, _ := guardedCalls(root, st)
	if len(calls) != 1 || !strings.Contains(calls[0].Summary, "hunter2") {
		t.Fatalf("%+v", calls)
	}
	info, err := os.Stat(filepath.Join(root, "guard"))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("the snapshot store: %v %v", info.Mode().Perm(), err)
	}
}

// The kill switch comes first: a disabled agent's call is refused, and
// nothing is snapshotted for a call that will not run.
func TestTheKillSwitchComesBeforeTheGuard(t *testing.T) {
	root, _, _ := hookSite(t)
	proj := guardProject(t)
	if err := agentStore(root).Disable("watcher", "stop", "dana@acme.example", time.Now()); err != nil {
		t.Fatal(err)
	}
	var deny errHookDeny
	err := runHook(t, root, guardEvent(t, proj, "Bash", map[string]any{"command": "rm -rf build"}), "--agent", "watcher")
	if !errors.As(err, &deny) {
		t.Fatalf("%v", err)
	}
	if len(guardRecords(t, root, "hook.guarded")) != 0 {
		t.Fatal("a refused call was snapshotted")
	}
}

func TestHookInstallEditsOnlyItsOwnEntries(t *testing.T) {
	root, key, _ := hookSite(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	settings := filepath.Join(home, ".claude", "settings.json")
	os.MkdirAll(filepath.Dir(settings), 0o700)
	dotfiles := filepath.Join(t.TempDir(), "settings.json")
	os.WriteFile(dotfiles, []byte(`{"model": "opus", "env": {"X": "a&b<c>"}, "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other-tool check"}]}]}}`), 0o644)
	if err := os.Symlink(dotfiles, settings); err != nil {
		t.Skip(err)
	}
	args := []string{"install", "--agent", "watcher", "--key", key, "--issuer", "https://dev.test/claude-code"}
	for i := 0; i < 2; i++ {
		if err := cmdHook(root, args); err != nil {
			t.Fatal(err)
		}
	}
	var got map[string]any
	b, _ := os.ReadFile(settings)
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got["model"] != "opus" {
		t.Fatal("another setting was lost")
	}
	hooks := got["hooks"].(map[string]any)
	pre := hooks["PreToolUse"].([]any)
	if len(pre) != 2 || !strings.Contains(string(b), "other-tool check") {
		t.Fatalf("installing twice: %s", b)
	}
	for _, ev := range []string{"PreToolUse", "PostToolUse", "PostToolUseFailure"} {
		list := hooks[ev].([]any)
		cmd := list[len(list)-1].(map[string]any)["hooks"].([]any)[0].(map[string]any)["command"].(string)
		if !strings.Contains(cmd, " hook claude-code --agent watcher --key ") || !strings.Contains(cmd, "--root") {
			t.Fatalf("%s: %s", ev, cmd)
		}
	}
	if info, _ := os.Stat(settings); info.Mode().Perm() != 0o644 {
		t.Fatalf("the settings' mode changed to %v", info.Mode().Perm())
	}
	if info, _ := os.Lstat(settings); info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link to the dotfiles copy was replaced by a file")
	}
	if !strings.Contains(string(b), `"a&b<c>"`) {
		t.Fatalf("a value was re-escaped: %s", b)
	}
	if _, err := os.Stat(settings + ".aertun-backup"); err != nil {
		t.Fatal("no backup of the settings as they were, beside the link")
	}
	if _, err := os.Stat(dotfiles + ".aertun-backup"); err == nil {
		t.Fatal("the backup went into the dotfiles repository")
	}
	// An entry with another tool's hook beside this one keeps the other.
	var mixed map[string]any
	json.Unmarshal(b, &mixed)
	pre[0].(map[string]any)["hooks"] = append(pre[0].(map[string]any)["hooks"].([]any),
		hooks["PreToolUse"].([]any)[1].(map[string]any)["hooks"].([]any)[0])
	mixed["hooks"].(map[string]any)["PreToolUse"] = []any{pre[0]}
	mb, _ := json.Marshal(mixed)
	os.WriteFile(dotfiles, mb, 0o644)
	if err := cmdHook(root, []string{"install", "--remove"}); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(settings)
	if strings.Contains(string(b), "claude-code") || !strings.Contains(string(b), "other-tool check") {
		t.Fatalf("removing: %s", b)
	}
	// From the home directory, a project's settings are the user's own.
	wd, _ := os.Getwd()
	os.Chdir(home)
	err := cmdHook(root, append(args, "--scope", "project"))
	os.Chdir(wd)
	if err == nil || !strings.Contains(err.Error(), "the user's own") {
		t.Fatalf("project scope from home: %v", err)
	}
	os.Remove(settings)
	os.WriteFile(settings, []byte(`{"hooks": ["not", "an", "object"]}`), 0o644)
	if err := cmdHook(root, args); err == nil || !strings.Contains(err.Error(), "not an object") {
		t.Fatalf("hooks that are not an object: %v", err)
	}
	os.WriteFile(settings, []byte(`{not json`), 0o644)
	if err := cmdHook(root, args); err == nil {
		t.Fatal("settings that are not JSON were rewritten")
	}
	if b, _ := os.ReadFile(settings); string(b) != `{not json` {
		t.Fatal("settings that are not JSON were changed")
	}
}

func TestHookExplain(t *testing.T) {
	proj := guardProject(t)
	var buf bytes.Buffer
	old := w
	w = &out.Writer{Mode: out.JSON, Out: &buf, Err: os.Stderr}
	defer func() { w = old }()
	if err := cmdHook("", []string{"explain", "git push --force", "--cwd", proj}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"decision": "ask"`) {
		t.Fatalf("%s", buf.String())
	}
}

// Where no snapshot can be taken, only a call that removes or overwrites
// files is asked about; a build or an MCP call goes on, recorded.
func TestWithNoSnapshotOnlyRemovalsAreAsked(t *testing.T) {
	root, _, _ := hookSite(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	if out := guarded(t, root, home, "mcp__stripe__create_charge", map[string]any{"amount": 5}); out != "" {
		t.Fatalf("an MCP call: %s", out)
	}
	if out := guarded(t, root, home, "Bash", map[string]any{"command": "make test"}); out != "" {
		t.Fatalf("a build: %s", out)
	}
	if out := guarded(t, root, home, "Bash", map[string]any{"command": "rm -rf projects"}); !strings.Contains(out, "ask") {
		t.Fatalf("a removal: %q", out)
	}
	recs := guardRecords(t, root, "hook.guarded")
	if len(recs) != 3 || recs[0].Detail["kind"] != "none" {
		t.Fatalf("%+v", recs)
	}
}

// A linked worktree's hooks live in the repository's common directory,
// outside the tree: writing them is asked about too.
func TestAWorktreesHooksAreAsked(t *testing.T) {
	root, _, _ := hookSite(t)
	main := t.TempDir()
	os.MkdirAll(filepath.Join(main, ".git", "worktrees", "wt", "hooks"), 0o755)
	os.MkdirAll(filepath.Join(main, ".git", "hooks"), 0o755)
	os.WriteFile(filepath.Join(main, ".git", "worktrees", "wt", "commondir"), []byte("../..\n"), 0o644)
	wt := t.TempDir()
	os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+filepath.Join(main, ".git", "worktrees", "wt")+"\n"), 0o644)
	out := guarded(t, root, wt, "Write", map[string]any{"file_path": filepath.Join(main, ".git", "hooks", "pre-push")})
	if !strings.Contains(out, "hooks or configuration") {
		t.Fatalf("%q", out)
	}
}

func TestFirstEventName(t *testing.T) {
	for b, want := range map[string]string{
		`{"session_id":"s","hook_event_name" : "PreToolUse","tool_input":{"x":"\"hook_event_name\":\"PostToolUse\""}}`: "PreToolUse",
		`{"hook_event_name":"PostToolUse"`: "PostToolUse",
		`{"tool_input":"no name"}`:         "",
	} {
		if got := firstEventName([]byte(b)); got != want {
			t.Errorf("%s: %q", b, got)
		}
	}
}
