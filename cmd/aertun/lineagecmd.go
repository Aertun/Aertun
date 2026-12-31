// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

// `aertun lineage [NODE]`: the effect-lineage index (internal/lineage).
// Name a grant — an agent, one of its runs or sessions, a token, a consent,
// a person — and see every grant delegated from it and every action taken
// under any of them, newest first, each guarded call with the snapshot that
// undoes it. With no node, the people and agents the store has granted
// authority to.

import (
	"encoding/hex"
	"errors"
	"flag"
	"path/filepath"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/aep"
	"github.com/aertun/aertun/internal/agentreg"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/lineage"
	"github.com/aertun/aertun/internal/receiptlog"
)

const lineageUsage = `usage: aertun lineage [NODE] [--limit 20]
  NODE is an agent, agent/run, agent/session, a token id, a consent id or person:WHO`

func cmdLineage(root string, args []string) error {
	fs := flag.NewFlagSet("lineage", flag.ContinueOnError)
	limit := fs.Int("limit", 20, "how many actions and guarded calls to show under the node, newest first")
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) > 1 || *limit < 1 {
		return errors.New(lineageUsage)
	}
	caller := resolveCaller(root, flagToken)
	// The index reads who holds what, and what each did: the audit log, the
	// receipt log and the token store.
	if err := authorise(root, caller, auth.ActView, auth.AreaSecurity); err != nil {
		return err
	}
	recs, err := lineageRecords(root)
	if err != nil {
		return err
	}
	f := lineage.Build(recs)
	if len(pos) == 0 {
		if w.JSON(f.Roots()) {
			return nil
		}
		for _, r := range f.Roots() {
			as, gs := lineage.Under(r)
			w.Human("%s%s%s%s  %d action(s), %d guarded call(s)\n", bold, r.ID, reset, revokedMark(r), len(as), len(gs))
		}
		if len(f.Roots()) == 0 {
			w.Human("no authority has been granted here yet\n")
		}
		return nil
	}
	n, err := f.Resolve(pos[0])
	if err != nil {
		return err
	}
	if w.JSON(n) {
		return nil
	}
	lineage.Walk(n, func(m *lineage.Node, d int) {
		label := ""
		if m.Label != "" {
			label = dim + "  " + m.Label + reset
		}
		w.Human("%s%s%s%s%s%s\n", strings.Repeat("  ", d), bold, m.ID, reset, revokedMark(m), label)
	})
	as, gs := lineage.Under(n)
	w.Human("\n%d action(s) under it, %d guarded call(s); newest first:\n", len(as), len(gs))
	shown := 0
	for _, a := range as {
		if shown == *limit {
			break
		}
		w.Human("  %s  %-7s %-24s %s on %s  %s%s%s\n", a.At.UTC().Format(time.RFC3339), a.Vantage, clip(a.Issuer, 24),
			a.Tool, a.Target, dim, a.Outcome, reset)
		shown++
	}
	shown = 0
	for _, g := range gs {
		if shown == *limit {
			break
		}
		undo := dim + "nothing to put back" + reset
		switch {
		case g.Undone:
			undo = yellow + "undone" + reset
		case g.Recalled != nil:
			undo = yellow + "put back by the recall at " + g.Recalled.UTC().Format(time.RFC3339) + reset
		case g.Kind != "none" && g.Snapshot != "":
			undo = dim + "aertun hook undo " + g.Snapshot + reset
		}
		w.Human("  %s  %s %-6s %-9s %s\n", g.At.UTC().Format(time.RFC3339), g.Tool, g.Decision, g.Reach, undo)
		shown++
	}
	return nil
}

func revokedMark(n *lineage.Node) string {
	if n.Revoked {
		return yellow + " (revoked)" + reset
	}
	return ""
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// lineageRecords reads what the index is built from.
func lineageRecords(root string) (lineage.Records, error) {
	var r lineage.Records
	agents, err := agentStore(root).Load()
	if err != nil {
		return r, err
	}
	for _, a := range agents {
		r.Agents = append(r.Agents, lineage.AgentRecord{Name: a.Name, Owner: a.Owner, Disabled: a.Status != agentreg.Active})
	}
	ts, err := loadTokens(root)
	if err != nil {
		return r, err
	}
	for _, t := range ts.Tokens {
		r.Tokens = append(r.Tokens, lineage.TokenRecord{ID: t.ID, Name: t.Name, Principal: t.Principal,
			Parent: t.Parent, Consent: t.Grant, Revoked: t.Revoked})
	}
	consents, err := consentStore(root).Load()
	if err != nil {
		return r, err
	}
	for _, c := range consents {
		r.Consents = append(r.Consents, lineage.ConsentRecord{ID: c.ID, Principal: c.Principal, Agent: c.Agent,
			Revoked: c.Revoked})
	}
	events, err := audit.Read(auditPath(root))
	if err != nil {
		return r, err
	}
	undone := map[string]bool{}
	recalled := map[string]*time.Time{} // a snapshot to the recall that put back what its call changed
	for _, e := range events {
		switch e.Action {
		case "hook.undone":
			undone[e.Detail["snapshot"]] = true
		case "recall.done":
			at, err := time.Parse(time.RFC3339Nano, e.At)
			if err != nil {
				continue
			}
			for _, id := range strings.Fields(e.Detail["snapshots"]) {
				recalled[id] = &at
			}
		}
	}
	for _, e := range events {
		at, _ := time.Parse(time.RFC3339Nano, e.At)
		switch e.Action {
		case "agent.token":
			if e.Outcome == audit.Success && e.Detail["run"] != "" {
				r.Runs = append(r.Runs, lineage.RunRecord{Agent: e.Detail["agent"], Run: e.Detail["run"], At: at,
					Tools: e.Detail["tools"]})
			}
		case "hook.guarded":
			r.Guarded = append(r.Guarded, lineage.Guarded{At: at, Agent: e.Detail["agent"], Session: e.Detail["session"],
				Tool: e.Detail["tool"], Reach: e.Detail["reach"], Decision: e.Detail["decision"],
				Snapshot: e.Detail["snapshot"], Kind: e.Detail["kind"], Args: e.Detail["args_sha256"],
				Undone: undone[e.Detail["snapshot"]], Recalled: recalled[e.Detail["snapshot"]], Seq: e.Seq})
		}
	}
	dir := filepath.Join(root, "receipts")
	if !receiptlog.Exists(dir) {
		return r, nil
	}
	l, err := receiptlog.Open(dir, "")
	if err != nil {
		return r, err
	}
	err = l.Each(func(i int, entry []byte) error {
		s, rc, err := aep.ReadReceipt(entry)
		if err != nil {
			return nil // a reconciliation, or another statement: not an action
		}
		r.Actions = append(r.Actions, lineage.Action{At: rc.At, Issuer: s.Issuer, Vantage: rc.Vantage, Tool: rc.Tool,
			Target: rc.Target, Outcome: rc.Outcome, Actor: rc.Actor, Grant: rc.Grant, Args: hex.EncodeToString(rc.Args[:]),
			Index: i})
		return nil
	})
	return r, err
}
