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
		{"workflow_job", `{"action":"queued","workflow_job":{}` + from, "", "Dana"},
		{"check_suite", `{"action":"completed","check_suite":{}` + from, "", "Dana"},
		{"check_suite", `{"action":"rerequested","check_suite":{}` + from, "Dana", ""},
		{"check_run", `{"action":"completed","check_run":{"app":{"slug":"triage"}}` + from, "triage[bot]", "Dana"},
		{"check_run", `{"action":"completed","check_run":{"app":null}` + from, "Dana", ""},
		{"check_run", `{"action":"rerequested","check_run":{"app":{"slug":"triage"}}` + from, "Dana", ""},
		{"deployment_status", `{"action":"created","deployment_status":{},"workflow_run":null` + from, "Dana", ""},
		{"deployment_status", `{"action":"created","deployment_status":{},"workflow_run":{"event":"push"}` + from, "", "Dana"},
		{"deployment", `{"action":"created","deployment":{},"workflow_run":null` + from, "Dana", ""},
		{"deployment", `{"action":"created","deployment":{"performed_via_github_app":{"slug":"github-actions"}},"workflow_run":{"event":"push"}` + from, "", "Dana"},
		{"deployment", `{"action":"created","deployment":{},"workflow_run":{"event":"push"}` + from, "Dana", ""},
		{"deployment_status", `{"action":"created","deployment_status":{},"workflow_run":{"event":"push","actor":{"login":"Eve"}}` + from, "Dana", ""},
		{"deployment_status", `{"action":"created","deployment_status":{},"workflow_run":{"event":"push","actor":{"login":"dana"}}` + from, "", "Dana"},
		{"deployment_review", `{"action":"requested","reviewers":[],"workflow_run":{"event":"push"}` + from, "", "Dana"},
		{"deployment", `{"action":"created","deployment":{"performed_via_github_app":{"slug":"github-pages"}},"workflow_run":{"id":9,"run_started_at":"2026-12-30T08:00:00Z","triggering_actor":{"login":"Eve","id":8}}` + from, "Eve", ""},
		{"deployment_review", `{"action":"approved","reviewers":[],"workflow_run":{"event":"push"}` + from, "Dana", ""},
		{"security_advisory", `{"action":"published"}`, "", ""},
		// A header changed on the way: what was signed is not a job.
		{"workflow_job", `{"ref":"refs/heads/main"` + from, "Dana", ""},
		{"check_suite", `{"ref":"refs/heads/main"` + from, "Dana", ""},
		{"page_build", `{"ref":"refs/heads/main"` + from, "Dana", ""},
		{"deployment", `{"ref":"refs/heads/main"` + from, "Dana", ""},
		{"deployment_review", `{"action":"requested","workflow_run":{"event":"push"}` + from, "Dana", ""},
		{"deployment_status", `{"ref":"refs/heads/main"` + from, "Dana", ""},
		{"workflow_run", `{"ref":"refs/heads/main"` + from, "Dana", ""},
		// A run started again is whoever asked's, to its end.
		{"workflow_run", `{"action":"completed","workflow_run":{"id":9,"run_attempt":2,"run_started_at":"2026-12-30T08:00:00Z","triggering_actor":{"login":"Eve","id":8}}` + from, "Eve", ""},
		{"workflow_run", `{"action":"completed","workflow_run":{"id":9,"run_attempt":1,"triggering_actor":{"login":"Dana"}}` + from, "", "Dana"},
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
	for _, c := range []struct {
		event, body, target string
		want                map[string]any
	}{
		{"workflow_run", `{"action":"in_progress","workflow_run":{"id":9,"run_attempt":2,"run_started_at":"2026-12-30T08:00:00Z","triggering_actor":{"login":"Eve","id":8}}` + from, "organization",
			map[string]any{"same_act": "run 9 attempt 2", "acted_at": "2026-12-30T08:00:00Z", "actor_id": "8", "hook_repo": nil}},
		{"workflow_run", `{"action":"in_progress","workflow_run":{"id":9,"run_attempt":2,"run_started_at":"2026-12-31T08:00:00Z","triggering_actor":{"login":"Eve","id":8}}` + from, "",
			map[string]any{"same_act": "run 9 attempt 2", "acted_at": nil}},
		{"issue_comment", `{"action":"created","comment":{"performed_via_github_app":{"slug":"triage"}}` + from, "repository",
			map[string]any{"via": "triage[bot]", "actor": "Dana", "hook_repo": "Acme/shop"}},
		{"issue_comment", `{"action":"deleted","comment":{"performed_via_github_app":{"slug":"triage"}}` + from, "",
			map[string]any{"via": nil, "actor": "Dana", "hook_repo": nil}},
		{"pull_request", `{"action":"closed","pull_request":{"performed_via_github_app":{"slug":"triage"}}` + from, "",
			map[string]any{"via": nil}},
		{"check_run", `{"action":"completed","check_run":{"app":{"id":5,"slug":"triage"}}` + from, "", map[string]any{"app_id": "5"}},
		{"push", `{"repository":{"full_name":"Acme/shop","pushed_at":1798617600}}`, "", map[string]any{"said_at": "2026-12-30T08:00:00Z"}},
		{"push", `{"repository":{"full_name":"Acme/shop","pushed_at":"2026-12-30T08:00:00Z"}}`, "", map[string]any{"said_at": nil}},
	} {
		h := http.Header{}
		h.Set("X-GitHub-Event", c.event)
		h.Set("X-GitHub-Hook-Installation-Target-Type", c.target)
		r, err := GitHubRecord(h, []byte(c.body), time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("%s: %v", c.body, err)
		}
		for k, want := range c.want {
			if r[k] != want {
				t.Errorf("%s %s: %s is %v, want %v", c.event, c.body, k, r[k], want)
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
