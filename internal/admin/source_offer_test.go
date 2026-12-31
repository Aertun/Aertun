// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"io/fs"
	"strings"
	"testing"
	"time"
)

// Section 13 of the licence: everybody who uses a changed Aertun over a
// network is offered its source, and somebody who is not signed in is using
// it. So every page has the offer, by the shared footer or by itself.
func TestEveryPageOffersTheSource(t *testing.T) {
	pages, err := fs.Glob(assets, "assets/*.html")
	if err != nil || len(pages) < 30 {
		t.Fatalf("%d pages, %v", len(pages), err)
	}
	for _, name := range pages {
		b, err := fs.ReadFile(assets, name)
		if err != nil {
			t.Fatal(err)
		}
		page := string(b)
		whole := strings.Contains(page, "<!doctype html>") || strings.Contains(page, `{{template "head" .}}`)
		if whole && !strings.Contains(page, `{{template "source" .}}`) && !strings.Contains(page, `{{template "foot" .}}`) {
			t.Errorf("%s offers no source", name)
		}
	}

	old := SourceURL
	SourceURL = "https://git.example/our-aertun"
	t.Cleanup(func() { SourceURL = old })
	srv := enrolling(t)
	secret, _, err := srv.Enrol.Issue("dana", "editor", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"/signin", "/signin/passkey", "/enrol/" + secret, "/enrol/aetenrol_made-up"} {
		if body := get(t, srv, at, "").Body.String(); !strings.Contains(body, `href="https://git.example/our-aertun"`) {
			t.Errorf("%s does not link to the source this build names", at)
		}
	}
}
