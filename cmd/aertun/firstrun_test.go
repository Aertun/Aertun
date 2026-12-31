// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"strings"
	"testing"
)

// What the sign-in screen tells somebody has to be both commands.
//
// This screen is the only instruction most people will ever read.
func TestTheSignInScreenNamesBothCommands(t *testing.T) {
	body, err := os.ReadFile("../../internal/admin/assets/signin.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(body)

	if !strings.Contains(page, "aertun token issue") {
		t.Error("the sign-in screen does not say how to issue a token")
	}
	if !strings.Contains(page, "aertun auth grant") {
		t.Error("the sign-in screen names no grant, so somebody following it " +
			"signs in\n  and is refused by every screen")
	}
}
