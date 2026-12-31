// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/mcp"
	"github.com/aertun/aertun/internal/proof"
	"github.com/aertun/aertun/internal/proofstore"
	"github.com/aertun/aertun/internal/revoke"
	"github.com/aertun/aertun/internal/source"
	"github.com/aertun/aertun/internal/telemetry"
)

func revocationProof(t *testing.T, root string, args ...string) (*proof.Statement, error) {
	t.Helper()
	key, pub := signingFiles(t)
	at := filepath.Join(t.TempDir(), "revocation.json")
	err := cmdProof(root, append([]string{"revocation", "--key", key, "--public-key", pub,
		"--out", at}, args...))
	if _, serr := os.Stat(at); serr != nil {
		t.Fatalf("no proof was written: %v", err)
	}
	return readStatement(t, at, pub), err
}

// oktaAct is the identity provider's record of somebody acting; heard is any
// other event it delivered, which shows it was listening.
func oktaAct(at time.Time, who string, d telemetry.Disposition) telemetry.Event {
	return telemetry.Event{Time: at, Received: at, Source: "okta/system-log",
		Class: telemetry.ClassAuthentication, Disposition: d,
		Actor: telemetry.ID{Issuer: "okta", Value: who}}
}

func heard(from, to time.Time, every time.Duration) []telemetry.Event {
	var evs []telemetry.Event
	for at := from; at.Before(to); at = at.Add(every) {
		evs = append(evs, oktaAct(at, "00u-somebody-else", telemetry.DispositionAllowed))
	}
	return evs
}

// An identity revoked in another system, seen acting there before and not
// after, by a source that kept delivering throughout: proven, and kept.
func TestAnIdentityThatStoppedIsProvenRevoked(t *testing.T) {
	root := reconcileSite(t)
	now := time.Now().UTC().Truncate(time.Second)
	revoked := now.Add(-3 * time.Hour)
	// Somebody still has the credential, and the provider refuses it.
	turned := oktaAct(revoked.Add(time.Hour), "00u1", telemetry.DispositionFailed)
	turned.Class, turned.Raw = telemetry.ClassAPIActivity, map[string]string{"code": "401"}
	evs := append(heard(revoked, now, 20*time.Minute),
		oktaAct(revoked.Add(-26*time.Hour), "00u1", telemetry.DispositionAllowed),
		oktaAct(revoked.Add(-time.Hour), "00u1", telemetry.DispositionAllowed), turned)
	appendAgentEvents(t, root, evs...)
	st, err := revocationProof(t, root, "--identity", "okta:00u1", "--at", revoked.Format(time.RFC3339))
	ev := st.Predicate.Revocation
	if err != nil || st.Predicate.Verdict != proof.Proven || ev.Uses != 0 || ev.Refused != 1 ||
		len(ev.Sources) != 1 || ev.Sources[0].Before != 2 || ev.Sources[0].Quiet != 0 ||
		st.Subject[0].Name != "identity/okta:00u1" {
		t.Fatalf("%v: %s %+v %+v", err, st.Predicate.Verdict, ev, st.Predicate.Checks)
	}
	kept, _ := proofstore.List(root)
	if len(kept) != 1 || kept[0].Statement == nil || kept[0].Statement.Predicate.Revocation == nil {
		t.Errorf("the proof was not kept: %+v", kept)
	}
}

// One use after the grace refutes, by name, from whichever identity the
// revoked principal acted as.
func TestAUseAfterTheGraceRefutesTheRevocation(t *testing.T) {
	root := reconcileSite(t)
	now := time.Now().UTC().Truncate(time.Second)
	revoked := now.Add(-3 * time.Hour)
	use := revoked.Add(2 * time.Hour)
	evs := append(heard(revoked, now, 20*time.Minute),
		oktaAct(revoked.Add(-time.Hour), "00u1", telemetry.DispositionAllowed),
		oktaAct(revoked.Add(2*time.Minute), "00u1", telemetry.DispositionAllowed), // in the grace
		telemetry.Event{Time: use, Received: use, Source: "github/audit", Class: telemetry.ClassAPIActivity,
			Actor: telemetry.ID{Issuer: "github", Value: "dana-ops"}})
	appendAgentEvents(t, root, evs...)
	st, err := revocationProof(t, root, "--identity", "okta:00u1", "--identity", "github:dana-ops",
		"--at", revoked.Format(time.RFC3339))
	if err == nil || st.Predicate.Verdict != proof.Refuted || st.Predicate.Revocation.Uses != 1 {
		t.Fatalf("%v: %s %+v", err, st.Predicate.Verdict, st.Predicate.Revocation)
	}
	want := "use after revocation: github/audit as github:dana-ops at " + use.Format(time.RFC3339Nano)
	if f := st.Predicate.Checks[1].Failures; len(f) != 1 || f[0] != want {
		t.Errorf("named %q, want %q", f, want)
	}
}

// A source that saw the identity before and then went silent cannot show
// that nothing happened while it was silent.
func TestASourceThatWentSilentLeavesItInconclusive(t *testing.T) {
	root := reconcileSite(t)
	now := time.Now().UTC().Truncate(time.Second)
	revoked := now.Add(-5 * time.Hour)
	evs := append(heard(revoked, revoked.Add(2*time.Hour), 20*time.Minute),
		oktaAct(revoked.Add(-time.Hour), "00u1", telemetry.DispositionAllowed))
	appendAgentEvents(t, root, evs...)
	st, err := revocationProof(t, root, "--identity", "okta:00u1", "--at", revoked.Format(time.RFC3339))
	if err == nil || st.Predicate.Verdict != proof.Inconclusive || st.Predicate.Revocation.Sources[0].Quiet == 0 ||
		!strings.Contains(st.Predicate.Checks[2].Detail, "went quiet") {
		t.Errorf("%v: %s %+v", err, st.Predicate.Verdict, st.Predicate.Checks)
	}
}

// An agent disabled with the kill switch: a call the agent interface still
// answered for it afterwards refutes, from this program's own log; a call
// it refused is an attempt, not a use; and the agent's own telemetry saying
// it carried on refutes too.
func TestAKilledAgentThatStillActsIsRefuted(t *testing.T) {
	root := reconcileSite(t)
	for range 3 {
		auditMCPCall(root, agentCalling("triage-bot"), "aertun_read", "list_findings", nil)
	}
	if err := cmdAgent(root, []string{"disable", "triage-bot", "--why", "drill"}); err != nil {
		t.Fatal(err)
	}
	auditMCPCall(root, agentCalling("triage-bot"), "aertun_read", "list_findings",
		&mcp.Error{Code: mcp.CodeRefused, Message: "disabled"})
	st, err := revocationProof(t, root, "--agent", "triage-bot", "--grace", "0s")
	ev := st.Predicate.Revocation
	if err == nil || st.Predicate.Verdict != proof.Inconclusive || ev.Refused != 1 || ev.Uses != 0 ||
		ev.RevokedEntry == 0 || st.Subject[0].Name != "agent/triage-bot" {
		t.Fatalf("a refused call: %v: %s %+v", err, st.Predicate.Verdict, ev)
	}

	auditMCPCall(root, agentCalling("triage-bot"), "aertun_read", "list_findings", nil)
	appendAgentEvents(t, root, span(time.Now().UTC(), "shell"))
	st, err = revocationProof(t, root, "--agent", "triage-bot", "--grace", "0s")
	ev = st.Predicate.Revocation
	named := strings.Join(st.Predicate.Checks[1].Failures, "|")
	if err == nil || st.Predicate.Verdict != proof.Refuted || ev.Uses != 2 ||
		!strings.Contains(named, "aertun/audit as aertun:triage-bot at ") ||
		!strings.Contains(named, "otel/genai as otel:triage-bot at ") {
		t.Fatalf("calls answered after the kill: %v: %s %+v %s", err, st.Predicate.Verdict, ev, named)
	}
}

// What a revocation proof starts from has to have happened, and has to
// still hold.
func TestARevocationProofStartsFromARevocation(t *testing.T) {
	root := reconcileSite(t)
	key, _ := signingFiles(t)
	run := func(args ...string) error {
		return cmdProof(root, append([]string{"revocation", "--key", key}, args...))
	}
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--agent", "triage-bot"}, "no kill switch entry"},
		{[]string{"--agent", "stranger"}, "is registered"},
		{[]string{"--identity", "okta:00u1"}, "needs --at"},
		{[]string{"--identity", "aertun:triage-bot", "--at", "2026-11-01"}, "--agent"},
		{[]string{"--identity", "Dana Ops", "--at", "2026-11-01"}, "ISSUER:VALUE"},
		{[]string{"--identity", "okta:00u1", "--at", "2026-11-01", "--grace", "48h"}, "--grace"},
		{[]string{}, "takes --agent"},
	}
	for _, c := range cases {
		if err := run(c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	if err := cmdAgent(root, []string{"disable", "triage-bot", "--why", "drill"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdAgent(root, []string{"enable", "triage-bot", "--why", "drill over"}); err != nil {
		t.Fatal(err)
	}
	if err := run("--agent", "triage-bot", "--grace", "0s"); err == nil ||
		!strings.Contains(err.Error(), "enabled again") {
		t.Errorf("an agent enabled again: %v", err)
	}
}

// A use seen by a source a proof cannot name stops the proof rather than
// being left out of it.
func TestAUseASourceCannotNameStopsTheProof(t *testing.T) {
	root := reconcileSite(t)
	now := time.Now().UTC().Truncate(time.Second)
	revoked := now.Add(-3 * time.Hour)
	odd := oktaAct(revoked.Add(time.Hour), "00u1", telemetry.DispositionAllowed)
	odd.Source = "Okta Imported"
	appendAgentEvents(t, root, odd)
	key, _ := signingFiles(t)
	err := cmdProof(root, []string{"revocation", "--key", key, "--identity", "okta:00u1",
		"--at", revoked.Format(time.RFC3339)})
	if err == nil || !strings.Contains(err.Error(), "cannot name it") {
		t.Errorf("%v", err)
	}
}

// awsAct is CloudTrail's record of a principal acting, through the mapping a
// deployment uses.
func awsAct(t *testing.T, at time.Time, arn string) telemetry.Event {
	t.Helper()
	return awsActIn(t, at, arn, "us-east-1")
}

// awsActIn is one in a region other than the usual.
func awsActIn(t *testing.T, at time.Time, arn, region string) telemetry.Event {
	t.Helper()
	s, ok := source.Find("aws", "cloudtrail")
	if !ok {
		t.Fatal("there is no CloudTrail mapping")
	}
	e, missed := s.Map(map[string]any{"eventTime": at.Format(time.RFC3339), "eventName": "ListRoles",
		"eventSource": "iam.amazonaws.com", "awsRegion": region,
		"recipientAccountId": "111122223333", "userIdentity": map[string]any{"arn": arn}})
	if len(missed) > 0 {
		t.Fatal(missed)
	}
	e.Received = at
	return e
}

// A stopped AWS role that comes back does so under another session name.
// It is the same role, and the stop did not hold.
func TestARoleBackUnderAnotherSessionRefutesTheStop(t *testing.T) {
	root := reconcileSite(t)
	now := time.Now().UTC().Truncate(time.Second)
	revoked := now.Add(-3 * time.Hour)
	const (
		role    = "aws:arn:aws:iam::111122223333:role/agents/triage"
		session = "arn:aws:sts::111122223333:assumed-role/triage/"
	)
	var evs []telemetry.Event
	for at := revoked; at.Before(now); at = at.Add(20 * time.Minute) {
		evs = append(evs, awsAct(t, at, "arn:aws:iam::111122223333:user/somebody-else"))
	}
	evs = append(evs, awsAct(t, revoked.Add(-time.Hour), session+"run-1"))
	appendAgentEvents(t, root, evs...)
	st, err := revocationProof(t, root, "--identity", role, "--at", revoked.Format(time.RFC3339))
	if err != nil || st.Predicate.Verdict != proof.Proven || st.Predicate.Revocation.Sources[0].Before != 1 {
		t.Fatalf("a role that stopped: %v: %s %+v", err, st.Predicate.Verdict, st.Predicate.Revocation)
	}

	appendAgentEvents(t, root, awsAct(t, revoked.Add(2*time.Hour), session+"run-2"))
	st, err = revocationProof(t, root, "--identity", role, "--at", revoked.Format(time.RFC3339))
	if err == nil || st.Predicate.Verdict != proof.Refuted || st.Predicate.Revocation.Uses != 1 {
		t.Fatalf("a role that came back: %v: %s %+v", err, st.Predicate.Verdict, st.Predicate.Revocation)
	}

	// One session is not something to prove stopped, and the refusal says
	// what is.
	key, _ := signingFiles(t)
	err = cmdProof(root, []string{"revocation", "--key", key, "--identity", "aws:" + session + "run-1",
		"--at", revoked.Format(time.RFC3339)})
	if err == nil || !strings.Contains(err.Error(), "--identity aws:arn:aws:iam::111122223333:role/triage") {
		t.Errorf("a session was watched alone: %v", err)
	}
}

// A proof never covers the minutes whose records are still on their way.
func TestAProofEndsBeforeWhatHasNotArrived(t *testing.T) {
	root := reconcileSite(t)
	now := time.Now().UTC().Truncate(time.Second)
	revoked := now.Add(-3 * time.Hour)
	const user = "arn:aws:iam::111122223333:user/triage"
	evs := []telemetry.Event{awsAct(t, revoked.Add(-time.Hour), user)}
	for at := revoked; at.Before(now); at = at.Add(20 * time.Minute) {
		evs = append(evs, awsAct(t, at, "arn:aws:iam::111122223333:user/somebody-else"))
	}
	appendAgentEvents(t, root, evs...)
	args := []string{"--identity", "aws:" + user, "--at", revoked.Format(time.RFC3339)}
	st, err := revocationProof(t, root, args...)
	if err != nil {
		t.Fatal(err)
	}
	until, err := time.Parse(time.RFC3339Nano, st.Predicate.Revocation.Until)
	if err != nil || time.Since(until) < 15*time.Minute {
		t.Errorf("the period ends at %v, inside the quarter of an hour CloudTrail may take (%v)", until, err)
	}
	key, _ := signingFiles(t)
	err = cmdProof(root, append([]string{"revocation", "--key", key, "--until",
		now.Add(-time.Minute).Format(time.RFC3339)}, args...))
	if err == nil || !strings.Contains(err.Error(), "may not be here yet") {
		t.Errorf("a period ending a minute ago was taken: %v", err)
	}
}

// A region that went silent is not vouched for by one that was busy: AWS
// keeps each region's record apart, and one of them can stop arriving alone.
func TestABusyRegionDoesNotSpeakForASilentOne(t *testing.T) {
	root := reconcileSite(t)
	now := time.Now().UTC().Truncate(time.Second)
	revoked := now.Add(-3 * time.Hour)
	in := func(at time.Time, who, region string) telemetry.Event {
		return awsActIn(t, at, "arn:aws:iam::111122223333:user/"+who, region)
	}
	evs := []telemetry.Event{in(revoked.Add(-time.Hour), "triage", "eu-west-1")}
	for at := revoked; at.Before(now); at = at.Add(20 * time.Minute) {
		evs = append(evs, in(at, "somebody-else", "us-east-1"))
	}
	appendAgentEvents(t, root, evs...)
	args := []string{"--identity", "aws:arn:aws:iam::111122223333:user/triage",
		"--at", revoked.Format(time.RFC3339)}
	st, err := revocationProof(t, root, args...)
	if err == nil || st.Predicate.Verdict != proof.Inconclusive {
		t.Fatalf("eu-west-1 was silent: %v: %s %+v", err, st.Predicate.Verdict, st.Predicate.Revocation)
	}
	if got := st.Predicate.Revocation.Sources[0].Source; got != "aws/cloudtrail/111122223333/eu-west-1" {
		t.Errorf("the silent source is named %q", got)
	}

	for at := revoked; at.Before(now); at = at.Add(20 * time.Minute) {
		appendAgentEvents(t, root, in(at, "somebody-else", "eu-west-1"))
	}
	if st, err = revocationProof(t, root, args...); err != nil || st.Predicate.Verdict != proof.Proven {
		t.Errorf("eu-west-1 was listening: %v: %s %+v", err, st.Predicate.Verdict, st.Predicate.Revocation)
	}
}

// Somebody stopped under one permission set and at work under another is
// said to be, though the one asked about is gone.
func TestTheSamePersonUnderAnotherRoleIsNoted(t *testing.T) {
	const at = "aws:arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_"
	g := &revokeEvidence{win: revoke.Window{Revoked: time.Now().Add(-time.Hour)}, watched: []string{at + "Dev_1a2b/dana@acme.example"}}
	for _, who := range []string{"Dev_1a2b/dana@acme.example", "Dev_1a2b/sam@acme.example", "Admin_3c4d/sam@acme.example"} {
		g.samePerson(telemetry.Event{Time: time.Now()}, at+who)
	}
	if len(g.notes) != 0 {
		t.Errorf("noted %q", g.notes)
	}
	g.samePerson(telemetry.Event{Time: time.Now()}, at+"Admin_3c4d/Dana@acme.example")
	if len(g.notes) != 1 || !strings.Contains(g.notes[0], "Admin_3c4d") {
		t.Errorf("noted %q", g.notes)
	}
}

// What an agent did past the coding-agent hook or the proxy since it was
// stopped refutes, and what it did there before is no witness: it can be
// started without them.
func TestAnAgentAtWorkPastTheHookIsRefuted(t *testing.T) {
	for name, c := range map[string]struct {
		before, after string
		outcome       audit.Outcome
		want          proof.Verdict
	}{
		"only before":        {"hook.guarded", "", audit.Success, proof.Inconclusive},
		"at work since":      {"proxy.call", "hook.guarded", audit.Success, proof.Refuted},
		"denied by a policy": {"proxy.call", "proxy.call", audit.Denied, proof.Inconclusive},
	} {
		root := reconcileSite(t)
		did := func(action string, outcome audit.Outcome) {
			if action == "" {
				return
			}
			if err := recordE(root, audit.Record{Action: action, Resource: "/work", Outcome: outcome, Principal: "aertun-guard",
				Kind: audit.KindAI, Model: "x", Detail: map[string]string{"agent": "triage-bot", "tool": "Bash"}}); err != nil {
				t.Fatal(err)
			}
		}
		did(c.before, audit.Success)
		if err := cmdAgent(root, []string{"disable", "triage-bot", "--why", "drill"}); err != nil {
			t.Fatal(err)
		}
		did(c.after, c.outcome)
		st, _ := revocationProof(t, root, "--agent", "triage-bot", "--grace", "0s")
		if ev := st.Predicate.Revocation; st.Predicate.Verdict != c.want || len(ev.Sources) == 0 ||
			!slices.ContainsFunc(ev.Sources, func(s proof.RevocationSource) bool { return s.Source == guardSource && s.Account }) {
			t.Errorf("%s: %s %+v", name, st.Predicate.Verdict, ev.Sources)
		}
	}
}
