// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/inbound"
	"github.com/aertun/aertun/internal/spool"
	"github.com/aertun/aertun/internal/telemetry"
)

// A GitHub feed is added with its name and nothing else, and what GitHub
// then sends is stored under who did it. A feed added when the audit log's
// mapping was the one to name read nothing, and now reads the same.
func TestAGitHubFeedNeedsNothingButItsName(t *testing.T) {
	for _, mapping := range []string{"", "github/audit"} {
		t.Setenv("HOME", t.TempDir())
		root := connectStore(t)
		opts := map[string]string{}
		if mapping != "" {
			opts["mapping"] = mapping
		}
		f, shown, err := makeFeed(root, "github", "github", opts, "boss")
		if err != nil {
			t.Fatal(err)
		}
		if f.Mapping != githubSource {
			t.Fatalf("the feed's mapping is %q", f.Mapping)
		}
		if mapping != "" {
			// As a feed made before this one's reading existed was saved.
			if err := changeFeed(root, "github", func(x *inbound.Feed) error { x.Mapping = mapping; return nil }); err != nil {
				t.Fatal(err)
			}
		}
		secret := shownSecret(t, shown, "signing secret: ")
		inb := newInboundServer(root)
		body := `{"action":"created","sender":{"login":"triage[bot]","type":"Bot"},"organization":{"login":"Acme"},` +
			`"repository":{"full_name":"Acme/shop"},"comment":{"body":"see https://x.example/?token=abc"}}`
		post := func(id, sig string) int {
			r := httptest.NewRequest(http.MethodPost, "/feeds/github", strings.NewReader(body))
			r.Header.Set("X-GitHub-Event", "issue_comment")
			r.Header.Set("X-GitHub-Delivery", id)
			r.Header.Set("X-Hub-Signature-256", "sha256="+sig)
			w := httptest.NewRecorder()
			inb.ServeHTTP(w, r)
			return w.Code
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(body))
		sig := hex.EncodeToString(mac.Sum(nil))
		if got := post("d-1", strings.Repeat("0", 64)); got != http.StatusUnauthorized {
			t.Errorf("a forgery was answered %d", got)
		}
		if got := post("d-1", sig); got != http.StatusNoContent {
			t.Fatalf("a delivery was answered %d", got)
		}
		if got := post("d-1", sig); got != http.StatusOK {
			t.Errorf("the same delivery again was answered %d", got)
		}
		inb.process()

		sp, err := openSpool(root, spool.Options{})
		if err != nil {
			t.Fatal(err)
		}
		var got []telemetry.Event
		err = sp.Range(time.Now().Add(-time.Hour), time.Now().Add(time.Hour), func(e telemetry.Event) error {
			if e.Source == githubSource {
				got = append(got, e)
			}
			return nil
		})
		sp.Close()
		if err != nil || len(got) != 1 {
			t.Fatalf("mapping %q: %d events stored, want 1 (%v)", mapping, len(got), err)
		}
		e := got[0]
		if e.Actor != (telemetry.ID{Issuer: "github", Value: "triage[bot]"}) || e.Message != "issue_comment.created" ||
			e.Raw["account"] != "Acme" || strings.Contains(strings.Join(values(e.Raw), " "), "token=abc") {
			t.Errorf("stored as %+v", e)
		}
	}
}

func values(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
