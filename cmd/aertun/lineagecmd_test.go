// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"testing"

	"github.com/aertun/aertun/internal/lineage"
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
	asAdmin(t, root)
	buf := jsonOut(t)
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
