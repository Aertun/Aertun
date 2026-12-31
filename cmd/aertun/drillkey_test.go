// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import "testing"

// A drill is found by its server's address as the audit log writes it. The
// log hides an address's query, so a server named with one would otherwise
// have no drills on record, and an undo whose drill failed would be run.
func TestADrillIsFoundByTheAddressTheLogWrites(t *testing.T) {
	logged := drillKey("https://mcp.test/?…", "files.write", "abc")
	if got := drillKey("https://mcp.test/?tenant=a", "files.write", "abc"); got != logged {
		t.Errorf("%q is not looked up as %q", got, logged)
	}
	if drillKey("https://mcp.test/", "files.write", "abc") == drillKey("https://other.test/", "files.write", "abc") {
		t.Error("two servers share their drills")
	}
}
