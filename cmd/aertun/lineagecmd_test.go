// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/lineage"
	"github.com/aertun/aertun/internal/out"
)

// An agent's lineage holds its sessions, what each did by the receipts,
// and each guarded call with the snapshot that undoes it.
func TestLineageShowsWhatAnAgentDidAndWhatPutsItBack(t *testing.T) {
	root, key, _ := hookSite(t)
	proj := guardProject(t)
	guarded(t, root, proj, "Bash", map[string]any{"command": "make build"})
	post := `{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"make build"}}`
	if err := runHook(t, root, post, "--agent", "watcher", "--key", key, "--issuer", "https://dev.test/cc"); err != nil {
		t.Fatal(err)
	}
	ts, err := loadTokens(root)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := ts.IssueScoped("cli", "dana@acme.example", auth.RoleAdmin, "/", time.Hour, auth.RoleAdmin, auth.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if err := saveTokens(root, ts); err != nil {
		t.Fatal(err)
	}
	oldToken := flagToken
	flagToken = secret
	defer func() { flagToken = oldToken }()
	var buf bytes.Buffer
	old := w
	w = &out.Writer{Mode: out.JSON, Out: &buf, Err: os.Stderr}
	defer func() { w = old }()
	if err := cmdLineage(root, []string{"watcher"}); err != nil {
		t.Fatal(err)
	}
	var n lineage.Node
	if err := json.Unmarshal(buf.Bytes(), &n); err != nil {
		t.Fatalf("%v: %s", err, buf.String())
	}
	if n.ID != "agent:watcher" || len(n.Children) != 1 || n.Children[0].ID != "session:watcher/s1" {
		t.Fatalf("%+v", n)
	}
	s := n.Children[0]
	if len(s.Actions) != 1 || s.Actions[0].Tool != "Bash" || s.Actions[0].Vantage != "agent" {
		t.Fatalf("actions: %+v", s.Actions)
	}
	if len(s.Guarded) != 1 || s.Guarded[0].Snapshot == "" || s.Guarded[0].Kind != "tree" {
		t.Fatalf("guarded: %+v", s.Guarded)
	}
	buf.Reset()
	if err := cmdLineage(root, []string{"nobody"}); err == nil {
		t.Fatal("an unknown node")
	}
}
