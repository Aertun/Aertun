// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package inverse

import "time"

// Entry is the journal's record of one call a spec names, made through the
// proxy: how it ended up undoable, and its undo with the arguments
// resolved. The arguments can hold data (a file's prior content, an
// account), so an entry is kept in the store and never exported; the
// audit log holds its digest, and an undo runs only from an entry the log
// holds unchanged.
type Entry struct {
	ID       string    `json:"id"`
	Target   string    `json:"target"`
	Tool     string    `json:"tool"`
	Agent    string    `json:"agent"`
	Grant    string    `json:"grant,omitempty"`
	At       time.Time `json:"at"`          // the call's receipt's
	Args     string    `json:"args_sha256"` // the receipt's digest of the arguments, hex
	Outcome  string    `json:"outcome"`     // ok or error, as the receipt says
	Declared Posture   `json:"declared"`    // the spec's posture
	Spec     string    `json:"spec_sha256"` // the tool's spec, as Tool.Digest names it
	Posture  Posture   `json:"posture"`     // what this call ended with
	Undo     []Planned `json:"undo,omitempty"`
	Why      []string  `json:"why,omitempty"` // why it ended less undoable than declared
	Residue  string    `json:"residue,omitempty"`
	OneShot  bool      `json:"one_shot,omitempty"`
}

// Undoable is whether the entry carries an undo to run: a call that
// answered, with an undo resolved.
func (e *Entry) Undoable() bool { return e.Outcome == "ok" && e.Posture.Undoable() && len(e.Undo) > 0 }
