// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

// The guard in the Claude Code hook (internal/guard): before a tool call
// runs, and once the kill switch has let it go ahead, a snapshot of what it
// may change, and a question to the person only when nothing local can
// take the call back. The hook never answers allow: installing it can only
// add a question, never remove one the person's own settings would ask.
//
// Each guarded call is recorded in the audit log (hook.guarded), with the
// snapshot that undoes it; `aertun hook undo` restores one and records
// that too (hook.undone). The command's text stays in the snapshot store,
// 0700 beside the store, and not in the audit log: it can carry a
// credential, and the audit log is exported.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/aertun/aertun/internal/aep"
	"github.com/aertun/aertun/internal/atomicfile"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/guard"
)

// hookStdout is where the hook's decision goes, for Claude Code to read.
var hookStdout io.Writer = os.Stdout

// guardStore opens the snapshot store, which keeps the deployment's own
// directory out of every snapshot and every restore.
func guardStore(root string) (*guard.Store, error) {
	return guard.OpenStore(filepath.Join(root, "guard"), root)
}

// guardBefore snapshots before a call and, for a one-way door, asks. It
// asks too when a call needed a snapshot and none could be taken: going
// ahead unasked would be going ahead with no undo. A failure here is
// reported and never blocks the call, a panic included: a guard that
// breaks the agent on an unfamiliar call is switched off, and protects
// nothing.
func guardBefore(root, agent string, ev hookEvent) (err error) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "aertun hook: the guard failed (%v), and the call goes on unguarded\n", r)
			err = nil
		}
	}()
	if ev.Cwd == "" || !filepath.IsAbs(ev.Cwd) {
		fmt.Fprintln(os.Stderr, "aertun hook: the event names no working directory, so nothing was snapshotted")
		return nil
	}
	var input map[string]any
	if len(ev.Input) > 0 && json.Unmarshal(ev.Input, &input) != nil {
		fmt.Fprintln(os.Stderr, "aertun hook: the tool's input is not a JSON object, so nothing was snapshotted")
		return nil
	}
	proj := guard.ProjectRoot(ev.Cwd)
	a := guard.Assess(ev.Tool, input, ev.Cwd, proj)
	if !a.Snapshot && !a.Ask {
		return nil // read-only: the commonest call, and it costs nothing
	}
	snap, why := takeGuardSnapshot(root, a, proj)
	if snap != nil {
		why = snap.Covers
	}
	// With no snapshot to undo it by, a call that removes or overwrites
	// files is asked about. One that does not (a build, an MCP call in a
	// tree too large to snapshot) goes on recorded as unsnapshotted:
	// asking about every one is how a guard gets switched off.
	noUndo := a.Snapshot && (snap == nil || !snap.Complete()) && (a.Removes || a.Files != nil)
	decision := "defer"
	if a.Ask || noUndo {
		decision = "ask"
	}
	detail := map[string]string{"agent": agent, "tool": ev.Tool, "tool_use": ev.ToolUseID, "session": ev.SessionID,
		"reach": a.Reach.String(), "decision": decision, "why": a.Why, "snapshot": "", "kind": "none", "covers": why}
	// The arguments' digest, as the call's receipt holds it: what ties the
	// receipt to this record, and so to the snapshot that undoes it. A
	// digest, not the text: a secret in a command stays with the snapshot.
	if args, err := aep.ArgsDigest(ev.Input); err == nil {
		detail["args_sha256"] = hex.EncodeToString(args[:])
	}
	if snap != nil {
		// The record's digest, so an undo can tell a record rewritten since.
		detail["snapshot"], detail["kind"], detail["snapshot_sha256"] = snap.ID, snap.Kind, snap.Digest
	}
	if err := recordE(root, audit.Record{Action: "hook.guarded", Resource: proj, Outcome: audit.Success,
		Principal: "claude-code-hook", Kind: audit.KindAI, Model: "claude-code", Detail: detail}); err != nil {
		fmt.Fprintf(os.Stderr, "aertun hook: the guarded call could not be recorded in the audit log: %v\n", err)
	}
	if decision != "ask" {
		return nil
	}
	var reason string
	switch {
	case !a.Ask:
		reason = fmt.Sprintf("Nothing could be snapshotted before this (%s), so it could not be undone.", why)
	case snap != nil && snap.Complete():
		reason = fmt.Sprintf("One-way door: %s. Everything before it can be put back: aertun hook undo %s.", a.Why, snap.ID)
	default:
		reason = fmt.Sprintf("One-way door: %s. No snapshot was taken (%s).", a.Why, why)
	}
	return json.NewEncoder(hookStdout).Encode(map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": reason}})
}

// takeGuardSnapshot takes the snapshot a call needs, or records why none
// was taken.
func takeGuardSnapshot(root string, a guard.Assessment, proj string) (*guard.Snapshot, string) {
	st, err := guardStore(root)
	if err != nil {
		return nil, "the snapshot store could not be opened: " + err.Error()
	}
	var snap *guard.Snapshot
	switch {
	case a.Files != nil:
		snap, err = st.TakeFiles(a.Files, proj, a.Summary)
	case a.Git:
		snap, err = st.TakeTreeForGit(proj, a.Summary)
	default:
		snap, err = st.TakeTree(proj, a.Summary)
	}
	if err != nil {
		why := "the snapshot failed: " + err.Error()
		if s, nerr := st.None(proj, why, a.Summary); nerr == nil {
			return s, why
		}
		return nil, why
	}
	return snap, snap.Covers
}

// hookExplain classifies a command without running it.
func hookExplain(args []string) error {
	fs := flag.NewFlagSet("hook explain", flag.ContinueOnError)
	cwd := fs.String("cwd", "", "the directory it would run in (default: here)")
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) != 1 {
		return errors.New(`usage: aertun hook explain "COMMAND" [--cwd DIR]`)
	}
	dir := *cwd
	if dir == "" {
		var err error
		if dir, err = os.Getwd(); err != nil {
			return err
		}
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	proj := guard.ProjectRoot(dir)
	v := guard.ClassifyIn(pos[0], dir, proj)
	decision := "defer"
	if v.Reach == guard.Escapes {
		decision = "ask"
	}
	if !w.JSON(map[string]any{"reach": v.Reach.String(), "snapshot": v.Snapshot, "decision": decision,
		"why": v.Why, "root": proj}) {
		w.Human("reach      %s\nsnapshot   %v\ndecision   %s\n", v.Reach, v.Snapshot, decision)
		if v.Why != "" {
			w.Human("why        %s\n", v.Why)
		}
		w.Human("%sroot       %s%s\n", dim, proj, reset)
	}
	return nil
}

// hookRules lists every one-way door the guard knows.
func hookRules() error {
	rules := guard.Rules()
	if w.JSON(rules) {
		return nil
	}
	for _, r := range rules {
		w.Human("%s%s%s\n  %s%s%s\n", bold, r.Why, reset, dim, r.Pattern, reset)
	}
	return nil
}

// guardedCall is one hook.guarded record, with its snapshot if kept.
type guardedCall struct {
	At       string `json:"at"`
	Root     string `json:"root"`
	Tool     string `json:"tool"`
	Reach    string `json:"reach"`
	Decision string `json:"decision"`
	Why      string `json:"why,omitempty"`
	Snapshot string `json:"snapshot,omitempty"`
	Kind     string `json:"kind"`
	Covers   string `json:"covers"`
	Summary  string `json:"summary,omitempty"`
	Undone   bool   `json:"undone"`
}

// guardedCalls reads the guarded calls from the audit log, newest first,
// and the digest the log holds for each snapshot it names: each guarded
// call's, and the one each undo took first.
func guardedCalls(root string, st *guard.Store) ([]guardedCall, map[string]string, error) {
	events, err := audit.Read(auditPath(root))
	if err != nil {
		return nil, nil, err
	}
	undone := map[string]bool{}
	digests := map[string]string{}
	for _, e := range events {
		switch e.Action {
		case "hook.undone":
			undone[e.Detail["snapshot"]] = true
			if id := e.Detail["before"]; id != "" {
				digests[id] = e.Detail["before_sha256"]
			}
		case "hook.guarded":
			if id := e.Detail["snapshot"]; id != "" {
				digests[id] = e.Detail["snapshot_sha256"]
			}
		}
	}
	var out []guardedCall
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if e.Action != "hook.guarded" {
			continue
		}
		c := guardedCall{At: e.At, Root: e.Resource, Tool: e.Detail["tool"], Reach: e.Detail["reach"],
			Decision: e.Detail["decision"], Why: e.Detail["why"], Snapshot: e.Detail["snapshot"], Kind: e.Detail["kind"],
			Covers: e.Detail["covers"], Undone: undone[e.Detail["snapshot"]]}
		if c.Snapshot != "" {
			if s, err := st.Load(c.Snapshot); err == nil {
				c.Summary = s.Summary
			}
		}
		out = append(out, c)
	}
	return out, digests, nil
}

// hookLog shows what the agent did, and what can still be put back.
func hookLog(root string, args []string) error {
	fs := flag.NewFlagSet("hook log", flag.ContinueOnError)
	n := fs.Int("n", 20, "how many, newest first")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := guardStore(root)
	if err != nil {
		return err
	}
	calls, _, err := guardedCalls(root, st)
	if err != nil {
		return err
	}
	if len(calls) > *n {
		calls = calls[:*n]
	}
	if w.JSON(calls) {
		return nil
	}
	if len(calls) == 0 {
		w.Human("no guarded calls recorded yet\n")
		return nil
	}
	for _, c := range calls {
		mark := ""
		switch {
		case c.Undone:
			mark = yellow + " (undone)" + reset
		case c.Kind == "none":
			mark = dim + " (nothing to put back: " + c.Covers + ")" + reset
		}
		summary := c.Summary
		if summary == "" {
			summary = c.Tool
		}
		w.Human("%s  %-5s %-9s %s%s\n", c.At, c.Decision, c.Reach, summary, mark)
		if c.Kind != "none" && !c.Undone {
			w.Human("  %saertun hook undo %s%s\n", dim, c.Snapshot, reset)
		}
	}
	return nil
}

// hookUndo puts back what a snapshot holds: the one named, or the newest
// for the project here that has not been put back and was not a call the
// person was asked about. The snapshot's record must be the one the audit
// log recorded; the tree as it is is snapshotted first, so the undo can
// itself be undone.
func hookUndo(root string, args []string) error {
	fs := flag.NewFlagSet("hook undo", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "say what would be put back and removed, and change nothing")
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) > 1 {
		return errors.New("usage: aertun hook undo [SNAPSHOT] [--dry-run]")
	}
	st, err := guardStore(root)
	if err != nil {
		return err
	}
	// One hold for the check, the snapshot of the tree as it is, and the
	// restore: no prune comes between them.
	release, err := st.Hold()
	if err != nil {
		return err
	}
	defer release()
	calls, digests, err := guardedCalls(root, st)
	if err != nil {
		return err
	}
	var snap *guard.Snapshot
	if len(pos) == 1 {
		if snap, err = st.Load(pos[0]); err != nil {
			return err
		}
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		here := resolvedPath(guard.ProjectRoot(wd))
		for _, c := range calls {
			if c.Kind != "none" && !c.Undone && c.Snapshot != "" && c.Decision != "ask" && resolvedPath(c.Root) == here {
				if snap, err = st.Load(c.Snapshot); err == nil {
					break
				}
			}
		}
		if snap == nil {
			return fmt.Errorf("there is nothing recorded to put back in %s (name a snapshot to undo one elsewhere)", here)
		}
	}
	switch want, ok := digests[snap.ID]; {
	case !ok || want == "":
		return fmt.Errorf("the audit log holds no record of snapshot %s, so it is not restored", snap.ID)
	case want != snap.Digest:
		return fmt.Errorf("snapshot %s is not the record the audit log holds for it: it was changed since, and is not restored", snap.ID)
	}
	if *dryRun {
		res, err := st.Restore(snap, true)
		if err != nil {
			return err
		}
		return undoReport(snap, res, nil, true)
	}
	// The tree as it is now, so that this undo can be undone too.
	var before *guard.Snapshot
	if snap.Kind == "files" {
		var paths []string
		for _, f := range snap.Files {
			paths = append(paths, f.Path)
		}
		before, err = st.TakeFiles(paths, snap.Root, "before undoing "+snap.ID)
	} else {
		before, err = st.TakeTree(snap.Root, "before undoing "+snap.ID)
	}
	if err != nil {
		return err
	}
	if !before.Restorable() {
		return fmt.Errorf("the tree as it is now could not be snapshotted first (%s), so the undo is refused: "+
			"it could not be undone itself", before.Covers)
	}
	res, err := st.Restore(snap, false)
	caller := resolveCaller(root, flagToken)
	if rerr := recordE(root, caller.auditRecord("hook.undone", snap.Root, audit.Success, map[string]string{
		"snapshot": snap.ID, "kind": snap.Kind, "restored": fmt.Sprint(res.Restored), "removed": fmt.Sprint(res.Removed),
		"problems": fmt.Sprint(len(res.Problems)), "before": before.ID, "before_sha256": before.Digest})); rerr != nil {
		return errors.Join(err, fmt.Errorf("the undo could not be recorded: %w", rerr))
	}
	if err != nil {
		return err
	}
	return undoReport(snap, res, before, false)
}

func undoReport(snap *guard.Snapshot, res guard.Result, before *guard.Snapshot, dryRun bool) error {
	out := map[string]any{"snapshot": snap.ID, "dry_run": dryRun, "restored": res.Restored,
		"removed": res.Removed, "problems": res.Problems}
	if before != nil {
		out["before"] = before.ID
	}
	if !w.JSON(out) {
		verb := "put back"
		if dryRun {
			verb = "would put back"
		}
		w.Human("%s %d file(s) and remove %d made since, in %s, to before: %s\n", verb, res.Restored, res.Removed,
			snap.Root, snap.Summary)
		for _, p := range res.Problems {
			w.Human("  %s%s%s\n", yellow, p, reset)
		}
		if before != nil {
			w.Human("  %sto undo this undo: aertun hook undo %s%s\n", dim, before.ID, reset)
		}
	}
	if len(res.Problems) > 0 {
		return fmt.Errorf("%d thing(s) could not be put back", len(res.Problems))
	}
	return nil
}

func resolvedPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// hookInstall adds the hook to Claude Code's settings, for the three events
// it answers, or removes it. Only entries running this hook are touched.
func hookInstall(root string, args []string) error {
	fs := flag.NewFlagSet("hook install", flag.ContinueOnError)
	scope := fs.String("scope", "user", "user (~/.claude/settings.json) or project (./.claude/settings.json)")
	remove := fs.Bool("remove", false, "remove the hook instead")
	agent := fs.String("agent", "", "the agent as registered here")
	keyAt := fs.String("key", "", "the agent's dual signing key file")
	issuer := fs.String("issuer", "", "who the receipts are from: the agent's identifier, a URI")
	var mcp multiFlag
	fs.Var(&mcp, "mcp", "SERVER=URL: an MCP server's name in the agent's settings, and its resource")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := settingsPath(*scope)
	if err != nil {
		return err
	}
	// A settings file that is a link (to a dotfiles repository, say) is
	// written where it points, and stays a link; the backup goes beside the
	// link, not into the repository it points into.
	backup := path + ".aertun-backup"
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if path, err = filepath.EvalSymlinks(path); err != nil {
			return err
		}
	}
	var command string
	if !*remove {
		if *agent == "" || *keyAt == "" || *issuer == "" {
			return errors.New("hook install needs --agent, --key and --issuer, as the hook does")
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		if strings.Contains(self, "go-build") {
			fmt.Fprintf(os.Stderr, "aertun hook install: %s is a temporary build (go run), and the hook would stop "+
				"working when it is removed; install from a built binary\n", self)
		}
		absRoot, err := filepath.Abs(root)
		if err != nil {
			return err
		}
		absKey, err := filepath.Abs(*keyAt)
		if err != nil {
			return err
		}
		parts := []string{self, "--root", absRoot, "hook", "claude-code", "--agent", *agent, "--key", absKey,
			"--issuer", *issuer}
		for _, m := range mcp {
			parts = append(parts, "--mcp", m)
		}
		quoted := make([]string, len(parts))
		for i, p := range parts {
			quoted[i] = shellQuote(p)
		}
		command = strings.Join(quoted, " ")
	}
	settings := map[string]any{}
	mode := os.FileMode(0o600)
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if info, err := os.Stat(path); err == nil {
			mode = info.Mode().Perm()
		}
		d := json.NewDecoder(strings.NewReader(string(b)))
		d.UseNumber()
		if err := d.Decode(&settings); err != nil {
			return fmt.Errorf("%s is not JSON this can edit safely, so it is left as it is: %w", path, err)
		}
		if _, err := os.Stat(backup); errors.Is(err, os.ErrNotExist) {
			if err := atomicfile.Write(backup, b, mode); err != nil {
				return err
			}
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	hooks, ok := settings["hooks"].(map[string]any)
	switch {
	case settings["hooks"] == nil:
		hooks = map[string]any{}
	case !ok:
		return fmt.Errorf("%s has hooks that are not an object, so it is left as it is", path)
	}
	for _, event := range []string{"PreToolUse", "PostToolUse", "PostToolUseFailure"} {
		list, ok := hooks[event].([]any)
		if hooks[event] != nil && !ok {
			return fmt.Errorf("%s has %s hooks that are not a list, so it is left as it is", path, event)
		}
		var kept []any
		for _, entry := range list {
			if e := withoutThisHook(entry); e != nil {
				kept = append(kept, e)
			}
		}
		if !*remove {
			kept = append(kept, map[string]any{"matcher": "*",
				"hooks": []any{map[string]any{"type": "command", "command": command}}})
		}
		if len(kept) == 0 {
			delete(hooks, event)
		} else {
			hooks[event] = kept
		}
	}
	if len(hooks) == 0 {
		delete(settings, "hooks")
	} else {
		settings["hooks"] = hooks
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // a command's & < > stay as they were written
	enc.SetIndent("", "  ")
	if err := enc.Encode(settings); err != nil {
		return err
	}
	out := []byte(strings.TrimSuffix(buf.String(), "\n"))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(path, append(out, '\n'), mode); err != nil {
		return err
	}
	if !w.JSON(map[string]any{"settings": path, "removed": *remove}) {
		if *remove {
			w.Human("removed the aertun hook from %s\n", path)
		} else {
			w.Human("%sthe aertun hook is installed%s in %s: the kill switch and a snapshot before each tool call, "+
				"a question only for a one-way door, and a receipt after\n", bold, reset, path)
			if *scope == "project" {
				w.Human("  %sthe hook names this machine's key and store by their paths: a project's settings are "+
					"often committed, and the hook works only where those paths do%s\n", yellow, reset)
			}
		}
	}
	return nil
}

// settingsPath is the settings file for a scope. A project's file that is
// the user's own (run from the home directory) is refused: installing for a
// project must not change every project.
func settingsPath(scope string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	user := filepath.Join(home, ".claude", "settings.json")
	switch scope {
	case "user":
		return user, nil
	case "project":
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		p := filepath.Join(wd, ".claude", "settings.json")
		if resolvePathOf(p) == resolvePathOf(user) {
			return "", errors.New("here, the project's settings are the user's own; run it in the project, or use --scope user")
		}
		return p, nil
	}
	return "", fmt.Errorf("--scope is user or project, not %q", scope)
}

func resolvePathOf(p string) string {
	if r, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		return filepath.Join(r, filepath.Base(p))
	}
	return filepath.Clean(p)
}

// withoutThisHook is a settings entry without the hooks in it that run
// `aertun hook claude-code`, or nil when nothing else is left in it.
// Another tool's hook beside this one in the same entry is kept.
func withoutThisHook(entry any) any {
	m, ok := entry.(map[string]any)
	if !ok {
		return entry
	}
	hs, ok := m["hooks"].([]any)
	if !ok {
		return entry
	}
	var others []any
	for _, h := range hs {
		hm, _ := h.(map[string]any)
		if c, _ := hm["command"].(string); strings.Contains(c, " hook ") && strings.Contains(c, "claude-code") &&
			strings.Contains(c, "aertun") {
			continue
		}
		others = append(others, h)
	}
	if len(others) == len(hs) {
		return entry
	}
	if len(others) == 0 {
		return nil
	}
	e := make(map[string]any, len(m))
	for k, v := range m {
		e[k] = v
	}
	e["hooks"] = others
	return e
}

// shellQuote quotes s for a POSIX shell, when it needs it.
func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r == '/' || r == '-' || r == '_' || r == '.' || r == ':' || r == '=' || r == '@' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
