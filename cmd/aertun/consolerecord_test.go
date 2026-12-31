// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"testing"

	"github.com/aertun/aertun/internal/audit"
)

// What the console refused to somebody who had not shown who they are is in
// the log, under where they came from. The log takes no record without a
// principal, so these were once dropped, and the log was then reported as one
// that could not be written.
func TestWhatTheConsoleRefusedToAStrangerIsRecorded(t *testing.T) {
	root := registrySite(t, "watcher", "viewer")
	for _, c := range []struct {
		action string
		detail map[string]string
		who    string
		kind   audit.Kind
		out    audit.Outcome
	}{
		{"account.locked", map[string]string{"for": "dana", "source": "203.0.113.9"}, "203.0.113.9", audit.KindUnknown, audit.Denied},
		{"enrol.refused", map[string]string{"source": "203.0.113.9"}, "203.0.113.9", audit.KindUnknown, audit.Denied},
		{"signin.saml.refused", map[string]string{"provider": "corp", "why": "expired"}, "unknown", audit.KindUnknown, audit.Denied},
		{"access.grant", map[string]string{"by": "dana"}, "dana", audit.KindHuman, audit.Success},
	} {
		r := consoleRecord(c.action, "/", c.detail)
		if r.Principal != c.who || r.Kind != c.kind || r.Outcome != c.out || r.Verified != (c.kind == audit.KindHuman) {
			t.Errorf("%s: %+v", c.action, r)
		}
		if err := recordE(root, r); err != nil {
			t.Errorf("%s was not recorded: %v", c.action, err)
		}
	}
	for _, a := range []string{"account.locked", "enrol.refused", "signin.saml.refused", "access.grant"} {
		if n := len(auditActions(root)[a]); n != 1 {
			t.Errorf("%d record(s) of %s", n, a)
		}
	}
}
