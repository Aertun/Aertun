// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

// `aertun horizon NODE`: how long what was done under a grant stays
// recoverable. Each undo a recall would run has a window: a snapshot is
// kept for the guard's retention and its undo goes with it; an MCP call's
// undo has no deadline here. The horizon is the first to close, said with
// what already stands and what is broken, so a responder knows how long
// they have before a recall can put back less than it can now.

import (
	"errors"
	"flag"
	"time"

	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/guard"
	"github.com/aertun/aertun/internal/recall"
)

const horizonUsage = `usage: aertun horizon NODE`

func cmdHorizon(root string, args []string) error {
	fs := flag.NewFlagSet("horizon", flag.ContinueOnError)
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) != 1 {
		return errors.New(horizonUsage)
	}
	caller := resolveCaller(root, flagToken)
	// It reads what lineage reads, and the snapshots: viewing, in the
	// security area.
	if err := authorise(root, caller, auth.ActView, auth.AreaSecurity); err != nil {
		return err
	}
	_, held, plan, _, _, err := recallPlan(root, pos[0])
	if err != nil {
		return err
	}
	h := recall.HorizonOf(plan, held.Snaps, guard.Retention)
	if w.JSON(h) {
		return nil
	}
	now := time.Now()
	switch {
	case len(h.Windows) == 0 && h.Standing == 0:
		w.Human("%s%s%s: nothing was done under it that needs putting back\n", bold, h.Node, reset)
	case h.First == nil:
		w.Human("%s%s%s: recoverable with no deadline here\n", bold, h.Node, reset)
	case h.First.Before(now):
		w.Human("%s%s%s: %sa window has closed%s: a recall now puts back less than it once could\n",
			bold, h.Node, reset, yellow, reset)
	default:
		w.Human("%s%s%s: recoverable for %s, until %s\n", bold, h.Node, reset,
			h.First.Sub(now).Round(time.Minute), h.First.Format(time.RFC3339))
	}
	for _, win := range h.Windows {
		closes := "no deadline here"
		if win.Closes != nil {
			closes = win.Closes.Format(time.RFC3339)
		}
		w.Human("  %-7s %-24s %s  %s(%s)%s\n", win.Kind, clip(win.Snapshot, 24), closes, dim, win.Why, reset)
	}
	w.Human("  %d action(s) put back by these, %d standing exposure\n", h.Covered, h.Standing)
	for _, b := range h.Broken {
		w.Human("  %sbroken%s: %s, whose record the audit log does not hold\n", yellow, reset, b)
	}
	return nil
}
