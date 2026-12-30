// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"strings"
	"testing"
)

// Setting an address writes where it is and nothing else that was typed.
//
// The log held the password of an address whose user was followed by digits
// and a slash, and what came after a space in a token.
func TestSettingAnAddressLogsOnlyWhereItIs(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root := connectStore(t)
	set := 0
	for _, v := range []string{"https://dana:12345/SECRET@siem.example/in", "https://siem.example/in?token=ab SECRET",
		"https://dana:SECRET@siem.example/in", "https://siem.example/services/SECRET", "https://siem.example/in"} {
		if err := cmdConfig(root, []string{"set", "siem.stream.url", v}); err == nil {
			set++
		}
	}
	if err := cmdConfig(root, []string{"unset", "siem.stream.url"}); err != nil {
		t.Fatal(err)
	}
	log, err := os.ReadFile(auditPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if set == 0 || strings.Contains(string(log), "SECRET") || !strings.Contains(string(log), "https://siem.example/…") {
		t.Errorf("%d were set, and the log is\n%s", set, log)
	}
}
