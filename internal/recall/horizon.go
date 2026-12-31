// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package recall

import (
	"sort"
	"time"
)

// Window is how long one undo step stays possible.
type Window struct {
	Snapshot string     `json:"snapshot"`
	Kind     string     `json:"kind"`
	Root     string     `json:"root"`
	Closes   *time.Time `json:"closes,omitempty"` // nil: nothing here closes it
	Why      string     `json:"why"`
}

// Horizon is how long a grant's effects stay recoverable: each undo
// step's window, the earliest that closes, and what already stands.
type Horizon struct {
	Node     string     `json:"node"`
	Windows  []Window   `json:"windows"`
	First    *time.Time `json:"first_close,omitempty"` // the earliest window to close
	Standing int        `json:"standing"`              // actions nothing here puts back
	Covered  int        `json:"covered"`
	Broken   []string   `json:"broken,omitempty"` // steps whose record the audit log does not hold
}

// HorizonOf reads a plan for its windows. A snapshot is kept for
// retention after it was taken, and its undo goes with it; an MCP call's
// undo has no deadline here, though the server's own state may close it
// (a period closed, a payroll run).
func HorizonOf(p Plan, snaps map[string]Snap, retention time.Duration) Horizon {
	h := Horizon{Node: p.Node}
	for _, u := range p.Undo {
		w := Window{Snapshot: u.Snapshot, Kind: u.Kind, Root: u.Root}
		switch u.Kind {
		case "inverse":
			w.Why = "the journal keeps its undo; the server's own state may still close it"
		default:
			at := u.At
			if s, ok := snaps[u.Snapshot]; ok {
				at = s.At
			}
			closes := at.Add(retention).UTC()
			w.Closes, w.Why = &closes, "the snapshot is kept until then"
		}
		if u.Digest == "" {
			h.Broken = append(h.Broken, u.Snapshot)
		}
		if w.Closes != nil && (h.First == nil || w.Closes.Before(*h.First)) {
			h.First = w.Closes
		}
		h.Windows = append(h.Windows, w)
	}
	sort.SliceStable(h.Windows, func(i, j int) bool {
		a, b := h.Windows[i].Closes, h.Windows[j].Closes
		return a != nil && (b == nil || a.Before(*b))
	})
	for _, it := range p.Actions {
		if it.Covered {
			h.Covered++
		} else {
			h.Standing++
		}
	}
	return h
}
