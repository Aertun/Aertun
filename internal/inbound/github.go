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
// arrival never puts an act before a stop it came after.
//
// Who did it is the sender, except in the events that report what followed
// from somebody's act. GitHub names the person whose push started a workflow
// as the sender of every message about it, to its end, and an agent stopped
// in between did not finish the job. Those name no actor, and say whose act
// they follow from instead.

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
		WorkflowRun  *struct {
			Event string `json:"event"`
		} `json:"workflow_run"`
		Installation struct {
			Account login `json:"account"`
		} `json:"installation"`
		Repository struct {
			FullName string `json:"full_name"`
			Owner    login  `json:"owner"`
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
	what := event
	if p.Action != "" {
		what += "." + p.Action
	}
	set("what", what)

	actor, follows := p.Sender.Login, false
	switch event {
	case "check_run":
		// Only an app writes a check, whoever's commit it is about; asking
		// for one again is a person's act.
		if s := p.CheckRun.App.Slug; s != "" && (p.Action == "created" || p.Action == "completed") {
			set("follows", p.Sender.Login)
			actor = s + "[bot]"
		}
	case "check_suite":
		follows = p.Action != "rerequested"
	case "workflow_run":
		// A run being asked for is the act, and one asked for by the clock
		// is the job somebody left running in their name.
		follows = p.Action != "requested"
		if p.WorkflowRun != nil {
			set("trigger", p.WorkflowRun.Event)
		}
	case "workflow_job", "page_build":
		follows = true
	case "deployment_status":
		follows = p.WorkflowRun != nil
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
	App slug `json:"app"`
}

func first(in ...string) string {
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}
