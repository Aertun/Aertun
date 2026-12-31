// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package inbound

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// What a GitHub webhook says, as one record.
//
// A payload is the thing that changed, in a shape of its own for each of some
// seventy events. What no payload has is what every other source writes: when
// it happened, and who did it under one name. Both have to be worked out, and
// both can be got wrong in the direction that matters.
//
// The time is when the delivery arrived. The times inside a payload are not
// when the event happened: a comment that was deleted carries when it was
// written, and a commit carries whatever its author's clock, or its author,
// put there. A delivery can only arrive after what it reports, so its
// arrival never puts an act before a stop it came after. When something just
// written says it was written is kept beside that, and can put an act in
// doubt and not before a stop.
//
// Who did it is the sender, except in the events that report what followed
// from somebody's act. GitHub names the person whose push started a workflow
// as the sender of every message about it, to its end, and an agent stopped
// in between did not finish the job. Those name no actor, and say whose act
// they follow from instead, when the body is the kind the header says: the
// header is outside the signature, and one changed on the way would turn a
// push into a job nobody did.
//
// A run is the act of whoever asked for it, which GitHub names beside the
// first run's author when it was started again, and it was asked for when that
// attempt began. An app acting with a person's token is named beside the person.

var gitHubEvent = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// GitHubRecord reads one verified delivery into the flat record the
// github/webhook mapping maps. Nothing a person wrote is carried: no title,
// no message, no address.
func GitHubRecord(h http.Header, body []byte, at time.Time) (map[string]any, error) {
	event := h.Get("X-GitHub-Event")
	if !gitHubEvent.MatchString(event) {
		return nil, fmt.Errorf("the X-GitHub-Event header does not name an event")
	}
	var p struct {
		Action       string `json:"action"`
		Sender       login  `json:"sender"`
		Organization login  `json:"organization"`
		Enterprise   slug   `json:"enterprise"`
		CheckRun     appRun `json:"check_run"`
		CheckSuite   *any   `json:"check_suite"`
		Build        *any   `json:"build"`
		Deployment   *any   `json:"deployment_status"`
		Deployed     viaApp `json:"deployment"`
		Reviewers    *any   `json:"reviewers"`
		WorkflowJob  *struct {
			RunID   json.Number `json:"run_id"`
			Attempt int         `json:"run_attempt"`
		} `json:"workflow_job"`
		WorkflowRun *struct {
			ID         json.Number `json:"id"`
			Event      string      `json:"event"`
			Attempt    int         `json:"run_attempt"`
			Started    string      `json:"run_started_at"`
			Triggering login       `json:"triggering_actor"`
			Actor      login       `json:"actor"`
		} `json:"workflow_run"`
		Comment      viaApp `json:"comment"`
		Issue        viaApp `json:"issue"`
		PullRequest  viaApp `json:"pull_request"`
		Review       viaApp `json:"review"`
		Installation struct {
			Account login `json:"account"`
		} `json:"installation"`
		Repository struct {
			FullName string          `json:"full_name"`
			Owner    login           `json:"owner"`
			PushedAt json.RawMessage `json:"pushed_at"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("the body is not a GitHub payload: %w", err)
	}
	sum := sha256.Sum256(body)
	r := map[string]any{
		"event": event, "arrived": at.UTC().Format(time.RFC3339Nano),
		"delivery": h.Get("X-GitHub-Delivery"), "sha256": hex.EncodeToString(sum[:]),
	}
	set := func(k, v string) {
		if v != "" {
			r[k] = v
		}
	}
	set("action", p.Action)
	set("repo", p.Repository.FullName)
	set("account", first(p.Organization.Login, p.Repository.Owner.Login, p.Installation.Account.Login, p.Enterprise.Slug))
	set("sender_type", p.Sender.Type)
	if h.Get("X-GitHub-Hook-Installation-Target-Type") == "repository" {
		// A repository's own hook says nothing of the others'.
		set("hook_repo", p.Repository.FullName)
	}
	// Only of the thing being made: a person closing what an app opened is
	// the person.
	made := map[string]viaApp{"created": p.Comment, "submitted": p.Review, "opened": p.Issue}[p.Action]
	if event == "pull_request" && p.Action == "opened" {
		made = p.PullRequest
	}
	if s := made.Via.Slug; s != "" {
		set("via", s+"[bot]")
	}
	if t, err := time.Parse(time.RFC3339, first(made.Submitted, made.Created)); err == nil {
		// When it was written, which one delivered long after still says.
		set("said_at", t.UTC().Format(time.RFC3339))
	}
	if sec, err := strconv.ParseInt(string(p.Repository.PushedAt), 10, 64); err == nil && event == "push" {
		// When GitHub took the push, which a delivery that failed and was
		// sent again long after still says.
		set("said_at", time.Unix(sec, 0).UTC().Format(time.RFC3339))
	}
	what := event
	if p.Action != "" {
		what += "." + p.Action
	}
	set("what", what)

	actor, follows := p.Sender.Login, false
	run := p.WorkflowRun
	ofRun := false
	switch event {
	case "check_run":
		// Only an app writes a check, whoever's commit it is about; asking
		// for one again is a person's act.
		if s := p.CheckRun.App.Slug; s != "" && (p.Action == "created" || p.Action == "completed") {
			set("follows", p.Sender.Login)
			set("app_id", p.CheckRun.App.ID.String())
			actor = s + "[bot]"
		}
	case "check_suite":
		follows = p.Action != "rerequested" && p.CheckSuite != nil
	case "workflow_run":
		// A run being asked for is the act, and one asked for by the clock
		// is the job somebody left running in their name.
		ofRun = run != nil
		follows = ofRun && p.Action != "requested"
	case "workflow_job":
		follows = p.WorkflowJob != nil
		if j := p.WorkflowJob; j != nil && j.Attempt > 1 {
			// Somebody started it again, and this does not say who: the
			// run's own message does.
			set("rerun", fmt.Sprintf("run %s attempt %d", j.RunID, j.Attempt))
		}
	case "page_build":
		follows = p.Build != nil
	case "deployment":
		// One a run makes is in the name of whoever asked for the run, and
		// says that GitHub made it. One made by hand says nothing.
		ofRun = run != nil && strings.HasPrefix(p.Deployed.Via.Slug, "github-")
		follows = ofRun
	case "deployment_status":
		// A status does not say which it was, so only one by somebody the
		// run is not of was surely set by hand.
		ofRun = run != nil && p.Deployment != nil && (run.Actor.Login == "" || strings.HasSuffix(p.Sender.Login, "[bot]") ||
			strings.EqualFold(p.Sender.Login, run.Actor.Login) || strings.EqualFold(p.Sender.Login, run.Triggering.Login))
		follows = ofRun
	case "deployment_review":
		// A run asks for one on its way. Giving it is a person's act.
		ofRun = run != nil && p.Reviewers != nil && p.Action == "requested"
		follows = ofRun
	}
	if ofRun {
		set("trigger", run.Event)
		began, err := time.Parse(time.RFC3339, run.Started)
		if run.Triggering.Login != "" && (run.Attempt > 1 || err == nil) {
			// Every message about the attempt says the same one act, so one
			// that is lost is made up for by the next.
			follows, actor, p.Sender = false, run.Triggering.Login, run.Triggering
			set("same_act", fmt.Sprintf("run %s attempt %d", run.ID, max(run.Attempt, 1)))
			if err == nil && began.Before(at) {
				set("acted_at", began.UTC().Format(time.RFC3339))
			}
		}
	}
	if follows {
		set("follows", actor)
		actor = ""
	}
	set("actor", actor)
	if actor != "" && actor == p.Sender.Login {
		// A login can be changed, and the number behind it cannot.
		set("actor_id", p.Sender.ID.String())
	}
	if event == "deploy_key" {
		var made struct {
			Key struct {
				ID json.Number `json:"id"`
			} `json:"key"`
		}
		if err := json.Unmarshal(body, &made); err != nil {
			return nil, fmt.Errorf("the body does not name the deploy key: %w", err)
		}
		set("deploy_key", made.Key.ID.String())
	}
	return r, nil
}

type login struct {
	Login string      `json:"login"`
	Type  string      `json:"type"`
	ID    json.Number `json:"id"`
}

type slug struct {
	Slug string `json:"slug"`
}

type appRun struct {
	App struct {
		slug
		ID json.Number `json:"id"`
	} `json:"app"`
}

// viaApp is a thing somebody wrote, that says when, and which app made it
// with their token.
type viaApp struct {
	Via       slug   `json:"performed_via_github_app"`
	Created   string `json:"created_at"`
	Submitted string `json:"submitted_at"`
}

func first(in ...string) string {
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}
