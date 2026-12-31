// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package inbound

import (
	"net/http"
	"testing"
	"time"
)

// Who a GitHub delivery says acted. A finished workflow is not its author at
// work, a check is its app's and not the committer's, and a run the clock
// asked for is the job somebody left behind.
func TestWhoAGitHubDeliverySaysActed(t *testing.T) {
	const from = `,"sender":{"login":"Dana","type":"User"},"organization":{"login":"Acme"},"repository":{"full_name":"Acme/shop","owner":{"login":"Acme"}}}`
	for _, c := range []struct{ event, body, actor, follows string }{
		{"push", `{"ref":"refs/heads/main","head_commit":{"timestamp":"2001-01-01T00:00:00Z"}` + from, "Dana", ""},
		{"issues", `{"action":"opened","issue":{"title":"my secret plan"}` + from, "Dana", ""},
		{"workflow_run", `{"action":"requested","workflow_run":{"event":"schedule"}` + from, "Dana", ""},
		{"workflow_run", `{"action":"completed","workflow_run":{"event":"push"}` + from, "", "Dana"},
		{"workflow_job", `{"action":"queued"` + from, "", "Dana"},
		{"check_suite", `{"action":"completed"` + from, "", "Dana"},
		{"check_suite", `{"action":"rerequested"` + from, "Dana", ""},
		{"check_run", `{"action":"completed","check_run":{"app":{"slug":"triage"}}` + from, "triage[bot]", "Dana"},
		{"check_run", `{"action":"completed","check_run":{"app":null}` + from, "Dana", ""},
		{"check_run", `{"action":"rerequested","check_run":{"app":{"slug":"triage"}}` + from, "Dana", ""},
		{"deployment_status", `{"action":"created","workflow_run":null` + from, "Dana", ""},
		{"deployment_status", `{"action":"created","workflow_run":{"event":"push"}` + from, "", "Dana"},
		{"security_advisory", `{"action":"published"}`, "", ""},
	} {
		h := http.Header{}
		h.Set("X-GitHub-Event", c.event)
		h.Set("X-GitHub-Delivery", "d-1")
		at := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
		r, err := GitHubRecord(h, []byte(c.body), at)
		if err != nil {
			t.Fatalf("%s: %v", c.event, err)
		}
		actor, _ := r["actor"].(string)
		follows, _ := r["follows"].(string)
		if actor != c.actor || follows != c.follows || r["arrived"] != "2026-12-30T09:00:00Z" {
			t.Errorf("%s %s\n acted %q following %q, want %q and %q (%v)", c.event, c.body, actor, follows,
				c.actor, c.follows, r["arrived"])
		}
		for k, v := range r {
			if v == "my secret plan" {
				t.Errorf("what a person wrote was kept as %s", k)
			}
		}
	}
	h := http.Header{}
	h.Set("X-GitHub-Event", "deploy_key")
	r, err := GitHubRecord(h, []byte(`{"action":"created","key":{"id":100},"sender":{"login":"dana","id":7}}`), time.Now())
	if err != nil || r["deploy_key"] != "100" || r["actor_id"] != "7" {
		t.Errorf("a deploy key was read as %v (%v)", r, err)
	}
	h.Set("X-GitHub-Event", "something_new")
	if r, err = GitHubRecord(h, []byte(`{"key":"a name","sender":{"login":"dana","id":7}}`), time.Now()); err != nil || r["actor"] != "dana" {
		t.Errorf("an event with a key of another shape was read as %v (%v)", r, err)
	}
	h.Set("X-GitHub-Event", "push\nevil")
	if _, err := GitHubRecord(h, []byte(`{}`), time.Now()); err == nil {
		t.Error("a header that names no event was taken")
	}
}
