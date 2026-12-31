// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package proof

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A revocation proof: after something was revoked — an agent disabled with
// the kill switch, or an identity an operator revoked in another system —
// did the access actually stop (internal/revoke)?
//
// # Why
//
// Revoking is the step every incident ends with and nothing checks. A token
// is revoked in one console while a copy keeps working somewhere else; an
// agent's credentials here are cancelled while it carries on with others;
// a vendor says every session was ended. When OAuth tokens were stolen
// from a SaaS integration in 2025, the advice was to treat every connected
// token as compromised, because nobody could show which were still in use.
// This program collects the systems those tokens and identities act in,
// so it can look.
//
// # The claim
//
// Between the end of a grace period after the revocation and the end of the
// period, no source this program collects saw the revoked identity act, and
// every source that had seen it act in the lookback before the revocation
// was delivering events throughout.
//
//   - refuted when anything acted as it after the grace, and the proof
//     names each use by source, identity and time. An attempt the source
//     says it refused or failed is counted beside, not against it: it shows
//     the revocation holding while somebody still holds the credential;
//   - proven when nothing did, at least one source had seen it act before,
//     and every such source delivered at least one event in every stretch
//     of the period — so silence in it means nothing happened, not that it
//     stopped listening. This program's own signed audit log is complete
//     by construction for what an agent does through it: every call passes
//     the gate that writes it, so its silence needs no stretches;
//   - inconclusive otherwise: nothing had seen the identity act, so nothing
//     could show it stopped; a source went quiet for a stretch; a record
//     naming it could not be read or told from a use; it had opened a
//     session or made a credential nothing here can follow; or the period
//     after the grace is shorter than MinRevocationPeriod.
//
// # What it does not cover
//
// Systems this program does not collect, and identities nobody declared: an
// agent's identity in another system is joined only on the issuer and value
// the operator declares for it, never guessed, because a guess puts one
// principal's actions on another's record. Nor what it started that runs as
// somebody else: a machine, a function or a job it left behind acts under its
// own identity, which is to be declared. An agent's own telemetry may
// refute a revocation — it is the agent saying it still acts — but never
// supports one, because an agent that stops reporting has not shown it
// stopped acting.

// RevocationVerifier and its version name this verifier.
const (
	RevocationVerifier        = "aertun/revoke"
	RevocationVerifierVersion = "2"
)

// PredicateRevocation is the predicate of a revocation proof, and
// PredicateRevocationV1 of one made before 0.2.2. Version 1 says less: not
// what could not be told, what was followed, what happened in the grace or
// what came after the period. It is still verified, by the words it was
// signed with, and no longer made.
const (
	PredicateRevocation   = "https://aertun.github.io/proof/revocation/v2"
	PredicateRevocationV1 = "https://aertun.github.io/proof/revocation/v1"
)

// MinRevocationPeriod is the shortest period after the grace a proven
// verdict may cover: a revocation shown to hold for a minute has not been
// shown to hold.
const MinRevocationPeriod = time.Hour

// The bounds a revocation proof's numbers are held to.
const (
	MaxRevocationGrace    = 24 * time.Hour
	MaxRevocationLookback = 30 * 24 * time.Hour
	// RevocationOpenedSince is how far back what an identity opened is
	// followed: a key is told to be replaced within ninety days, by the
	// benchmarks AWS accounts are measured with, and one it planted before
	// that is named by nothing.
	RevocationOpenedSince = 90 * 24 * time.Hour
	MaxRevocationPeriod   = 31 * 24 * time.Hour
	MinRevocationStretch  = time.Minute
	MaxRevocationStretch  = 24 * time.Hour
	// MaxRevocationSources bounds the sources one proof lists.
	MaxRevocationSources = 256
	// MaxRevocationIdentities bounds the identities one proof matches on.
	MaxRevocationIdentities = 16
)

// The kinds of revocation.
const (
	RevokedAgent    = "agent"
	RevokedIdentity = "identity"
)

var (
	issuerShape    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	valueShape     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/+\[\]-]{0,127}$`)
	leavesOutShape = regexp.MustCompile(`^[A-Za-z0-9 ,.'()-]{0,200}$`)
	connectorShape = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,63}$`)
)

// ValidIdentity reports whether an identity can be carried in a revocation
// proof: an issuer and a value, issuer:value, each in a strict shape. The
// value is an identifier — a user id, a login, an application id — not a
// display name, so a space is not in it.
func ValidIdentity(s string) bool {
	issuer, value, ok := strings.Cut(s, ":")
	return ok && issuerShape.MatchString(issuer) && valueShape.MatchString(value)
}

// ValidSource reports whether a source's name can be carried in a proof.
func ValidSource(s string) bool { return connectorShape.MatchString(s) }

// RevocationSource is what one source showed.
type RevocationSource struct {
	Source string `json:"source"`
	// Before is how many times it saw the identity act in the lookback.
	Before int `json:"seen_before"`
	// Grace is how many times it saw the identity act in the grace: not a
	// use, and enough to say the source would have seen one.
	Grace int `json:"seen_in_grace,omitempty"`
	// SignIns is how many of its sign-ins to a console, before it was
	// revoked, are recorded here and are no sign that it worked here: AWS
	// records one in the region that served the page. Silence here since is
	// not evidence, and is not asked for.
	SignIns int `json:"sign_ins,omitempty"`
	// Followed marks a source it had opened a session into, which has to
	// have been listening whether or not it was seen there.
	Followed bool `json:"followed,omitempty"`
	// Uses is how many times it saw the identity act after the grace, and
	// Refused how many attempts it says it refused or failed.
	Uses    int `json:"uses"`
	Refused int `json:"refused"`
	// Quiet is how many stretches of the period it delivered nothing in.
	Quiet int `json:"quiet_stretches"`
	// Unclear is how many records since the grace, to the moment the proof
	// was made, may be a use and cannot be told from one: they name the
	// identity and could not be read, or were not kept to ask, or do not say
	// whether the act was refused, or refused it something it had not done
	// before, as a credential that still works is refused, or were made with
	// a credential it had made for somebody else, or gave out the role it is.
	Unclear int `json:"unclear,omitempty"`
	// Unfollowed is how many sessions it opened, or credentials it made,
	// before it was revoked that nothing here can recognise in use.
	Unfollowed int `json:"unfollowed,omitempty"`
	// LeavesOut is what the identity can do there that the source does not
	// record, so that its silence says nothing of it.
	LeavesOut string `json:"leaves_out,omitempty"`
	// Complete marks this program's own audit log: every act it records
	// passes the gate that writes it, so its silence is evidence.
	Complete bool `json:"complete,omitempty"`
	// Account marks the subject's own account of itself — an agent's
	// telemetry — which may refute and never supports.
	Account bool `json:"own_account,omitempty"`
}

// UnmarshalJSON reads a source strictly: a count that is missing would be
// read as none, and none is what a proven verdict rests on.
func (s *RevocationSource) UnmarshalJSON(b []byte) error {
	type plain RevocationSource
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode((*plain)(s)); err != nil {
		return err
	}
	var said map[string]json.RawMessage
	if err := json.Unmarshal(b, &said); err != nil {
		return err
	}
	for _, field := range []string{"source", "seen_before", "uses", "refused", "quiet_stretches"} {
		if _, ok := said[field]; !ok {
			return fmt.Errorf("a source of a revocation proof does not say its %s", field)
		}
	}
	return nil
}

// watched reports whether a source's silence after the grace could count:
// it saw the identity act before the grace ended or would have, and it is
// not the subject's own account. covers adds that it was listening
// throughout.
func (s RevocationSource) watched() bool {
	return (s.Before+s.Grace > 0 || s.Followed) && !s.Account
}
func (s RevocationSource) covers() bool { return s.watched() && (s.Complete || s.Quiet == 0) }

// doubt reports whether a source, listening or not, holds something that
// may be a use and cannot be told from one.
func (s RevocationSource) doubt() bool { return s.Unclear+s.Unfollowed > 0 }

// RevocationEvidence is what a revocation proof rests on.
type RevocationEvidence struct {
	// Kind is agent, for one disabled with the kill switch, or identity,
	// for one revoked in another system.
	Kind string `json:"kind"`
	// Name is the revoked agent, or the identity revoked.
	Name string `json:"name"`
	// Identities are every issuer:value it was matched on.
	Identities []string `json:"identities"`
	// Revoked is when it was revoked, RFC 3339 to the nanosecond the
	// revocation was recorded at.
	Revoked string `json:"revoked"`
	// RevokedEntry is the audit entry that recorded the revocation, when
	// this program made it.
	RevokedEntry int `json:"revoked_entry,omitempty"`
	// Grace is how long after the revocation nothing is counted.
	Grace int `json:"grace_seconds"`
	// Until is the end of the period, not included.
	Until string `json:"until"`
	// Lookback is how far before the revocation a source's having seen it
	// act counts.
	Lookback int `json:"lookback_seconds"`
	// Stretch is how long a source may go without delivering an event and
	// still count as listening.
	Stretch int `json:"stretch_seconds"`
	// Stretches is how many stretches the period was divided into.
	Stretches int `json:"stretches"`
	// Sources are the sources that saw it, before or after, and this
	// program's own log for an agent.
	Sources []RevocationSource `json:"sources"`
	// Uses is how many acts there were after the grace.
	Uses int `json:"uses"`
	// Refused is how many attempts after the grace the sources say they
	// refused or failed: the revocation holding while somebody still holds
	// the credential.
	Refused int `json:"refused"`
	// MinPeriod is the shortest period after the grace a proven verdict may
	// cover.
	MinPeriod int `json:"min_period_seconds"`
	// InGrace is the last time it was seen acting in the grace.
	InGrace string `json:"last_in_grace,omitempty"`
	// Later is the first use after the period, when one is known: nothing is
	// proven of an identity that acted again.
	Later string `json:"later_use,omitempty"`
	// Opened is how far back the sessions and credentials it opened in AWS
	// were looked for: ninety days, or as far as what is here can say. Without
	// it they were not.
	Opened string `json:"opened_since,omitempty"`

	// old is that this is version 1's evidence, in version 1's words.
	old bool
}

// RevocationUse is one act after the grace, named by source, identity and
// time.
type RevocationUse struct {
	Source, Identity string
	// By is who the record names, when the act was done with a session the
	// identity had opened.
	By string
	At time.Time
}

// RevocationInput is what a revocation proof is made from.
type RevocationInput struct {
	Kind, Name   string
	Identities   []string
	Revoked      time.Time
	RevokedEntry int
	Grace        time.Duration
	Until        time.Time
	Lookback     time.Duration
	Stretch      time.Duration
	Stretches    int
	Sources      []RevocationSource
	Uses         []RevocationUse
	// InGrace is the last act in the grace, Later the first after the
	// period, and Opened how far back what it opened was looked for.
	InGrace, Later, Opened time.Time
	// Lines are the observations read, one JSON object per line: what the
	// subject's digest is over.
	Lines     []byte
	Materials []Material
	Program   string
	Now       time.Time
}

// Stretches is how many stretches a period divides into: whole stretches,
// the remainder joined to the last, and one when the period is shorter
// than a stretch.
func Stretches(period, stretch time.Duration) int {
	if stretch <= 0 || period <= 0 {
		return 0
	}
	return max(1, int(period/stretch))
}

func useFailure(u RevocationUse) string {
	s := "use after revocation: " + u.Source + " as " + u.Identity + " at " +
		u.At.UTC().Format(time.RFC3339Nano)
	if ValidIdentity(u.By) {
		s += " by " + u.By
	}
	return s
}

func validUseFailure(s string, identities []string, sources map[string]int, old bool) bool {
	rest, ok := strings.CutPrefix(s, "use after revocation: ")
	if !ok {
		return false
	}
	src, rest, ok := strings.Cut(rest, " as ")
	if !ok || sources[src] == 0 {
		return false
	}
	id, when, ok := strings.Cut(rest, " at ")
	if !ok || !containsString(identities, id) {
		return false
	}
	when, by, named := strings.Cut(when, " by ")
	if named && (old || !ValidIdentity(by)) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, when)
	return err == nil
}

// ProveRevocation builds the unsigned statement.
func ProveRevocation(in RevocationInput) (*Statement, error) {
	ev := &RevocationEvidence{Kind: in.Kind, Name: in.Name,
		Identities: append([]string{}, in.Identities...), Revoked: instant(in.Revoked),
		RevokedEntry: in.RevokedEntry, Grace: int(in.Grace / time.Second), Until: instant(in.Until),
		Lookback: int(in.Lookback / time.Second), Stretch: int(in.Stretch / time.Second),
		Stretches: in.Stretches, Sources: append([]RevocationSource{}, in.Sources...),
		Uses: len(in.Uses), MinPeriod: int(MinRevocationPeriod / time.Second)}
	for _, s := range in.Sources {
		ev.Refused += s.Refused
	}
	for at, to := range map[time.Time]*string{in.InGrace: &ev.InGrace, in.Later: &ev.Later, in.Opened: &ev.Opened} {
		if !at.IsZero() {
			*to = instant(at)
		}
	}
	if err := ev.wellFormed(); err != nil {
		return nil, err
	}
	if len(in.Lines) == 0 {
		return nil, fmt.Errorf("nothing was read, so there is nothing to sign")
	}
	var uses []string
	for _, u := range in.Uses {
		uses = append(uses, useFailure(u))
	}
	st := &Statement{
		Type:          StatementType,
		Subject:       []Subject{{Name: ev.subject(), Digest: SHA256(in.Lines)}},
		PredicateType: PredicateRevocation,
		Predicate: Predicate{
			Claim:   ev.claim(),
			Verdict: ev.verdict(),
			Verifier: VerifierID{ID: RevocationVerifier, Version: RevocationVerifierVersion,
				Program: in.Program},
			Materials:  append([]Material{}, in.Materials...),
			Checks:     ev.checks(uses),
			Revocation: ev, VerifiedAt: in.Now.UTC().Format(time.RFC3339),
		},
	}
	if err := st.Validate(); err != nil {
		return nil, err
	}
	return st, nil
}

func (ev *RevocationEvidence) subject() string { return ev.Kind + "/" + ev.Name }

// instant is a time as exactly as it was recorded: a revocation's moment is
// the audit entry's, to the nanosecond, and rounding it would move uses
// across it.
func instant(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func (ev *RevocationEvidence) times() (revoked, until time.Time) {
	revoked, _ = time.Parse(time.RFC3339Nano, ev.Revoked)
	until, _ = time.Parse(time.RFC3339Nano, ev.Until)
	return revoked, until
}

// period is how long the proof watched, after the grace.
func (ev *RevocationEvidence) period() time.Duration {
	revoked, until := ev.times()
	return until.Sub(revoked.Add(time.Duration(ev.Grace) * time.Second))
}

// ownLog is the one source that is complete: this program's own log.
const ownLog = "aertun/audit"

var errNotV1 = fmt.Errorf("a version 1 revocation proof does not say this")

// wellFormed refuses evidence whose shapes or numbers do not hold together,
// on either side of signing.
func (ev *RevocationEvidence) wellFormed() error {
	switch ev.Kind {
	case RevokedAgent:
		if !agentShape.MatchString(ev.Name) {
			return fmt.Errorf("a revoked agent is named as the registry names it")
		}
	case RevokedIdentity:
		if !ValidIdentity(ev.Name) || len(ev.Identities) == 0 || ev.Identities[0] != ev.Name {
			return fmt.Errorf("a revoked identity is named issuer:value, first among those matched")
		}
		if ev.RevokedEntry != 0 {
			return fmt.Errorf("an identity revoked elsewhere has no entry in this program's log")
		}
	default:
		return fmt.Errorf("a revocation is of an agent or an identity")
	}
	if len(ev.Identities) == 0 || len(ev.Identities) > MaxRevocationIdentities {
		return fmt.Errorf("a revocation is matched on between 1 and %d identities", MaxRevocationIdentities)
	}
	seen := map[string]bool{}
	for _, id := range ev.Identities {
		if !ValidIdentity(id) || seen[id] {
			return fmt.Errorf("each identity is issuer:value, once")
		}
		seen[id] = true
	}
	revoked, err1 := time.Parse(time.RFC3339Nano, ev.Revoked)
	until, err2 := time.Parse(time.RFC3339Nano, ev.Until)
	grace := time.Duration(ev.Grace) * time.Second
	stretch := time.Duration(ev.Stretch) * time.Second
	lookback := time.Duration(ev.Lookback) * time.Second
	if err1 != nil || err2 != nil || instant(revoked) != ev.Revoked || instant(until) != ev.Until || ev.Grace < 0 || grace > MaxRevocationGrace ||
		!revoked.Add(grace).Before(until) || until.Sub(revoked.Add(grace)) > MaxRevocationPeriod ||
		stretch < MinRevocationStretch || stretch > MaxRevocationStretch ||
		lookback < time.Hour || lookback > MaxRevocationLookback || ev.RevokedEntry < 0 {
		return fmt.Errorf("a revocation names when it happened, a grace of at most %s, a period "+
			"after it of at most %d days, a stretch between a minute and a day, and a lookback "+
			"between an hour and %d days", MaxRevocationGrace, int(MaxRevocationPeriod.Hours()/24),
			int(MaxRevocationLookback.Hours()/24))
	}
	if ev.Stretches != Stretches(ev.period(), stretch) {
		return fmt.Errorf("the period does not divide into the stretches the proof says")
	}
	if ev.MinPeriod != int(MinRevocationPeriod/time.Second) {
		return fmt.Errorf("the evidence's minimum period is not this version's")
	}
	if len(ev.Sources) > MaxRevocationSources {
		return fmt.Errorf("a revocation lists at most %d sources", MaxRevocationSources)
	}
	from := revoked.Add(grace)
	within := func(s string, from, to time.Time) bool {
		at, err := time.Parse(time.RFC3339Nano, s)
		return s == "" || err == nil && instant(at) == s && !at.Before(from) && at.Before(to)
	}
	if !within(ev.InGrace, revoked, from) || !within(ev.Later, until, until.Add(100*365*24*time.Hour)) ||
		!within(ev.Opened, revoked.Add(-RevocationOpenedSince), revoked) {
		return fmt.Errorf("an act in the grace, one after the period, or how far back what it opened was " +
			"looked for is dated outside where it belongs")
	}
	if ev.old && ev.InGrace+ev.Later+ev.Opened != "" {
		return errNotV1
	}
	names := map[string]bool{}
	uses, refused, inGrace := 0, 0, 0
	for _, s := range ev.Sources {
		if !ValidSource(s.Source) || names[s.Source] {
			return fmt.Errorf("each source is named once, in a source's shape")
		}
		names[s.Source] = true
		if s.Before < 0 || s.Uses < 0 || s.Refused < 0 || s.Quiet < 0 || s.Quiet > ev.Stretches ||
			s.Grace < 0 || s.Unclear < 0 || s.Unfollowed < 0 || s.SignIns < 0 || !leavesOutShape.MatchString(s.LeavesOut) ||
			(s.Complete && (s.Account || s.Quiet != 0 || ev.Kind != RevokedAgent || !ev.old && s.Source != ownLog)) {
			return fmt.Errorf("source %s's counts do not hold together", s.Source)
		}
		if ev.old && (s.Grace != 0 || s.Followed || s.doubt() || s.LeavesOut != "" || s.SignIns != 0) {
			return errNotV1
		}
		inGrace += s.Grace
		uses += s.Uses
		refused += s.Refused
	}
	if uses != ev.Uses || refused != ev.Refused {
		return fmt.Errorf("the uses and refusals are not the sum of the sources'")
	}
	if (inGrace > 0) != (ev.InGrace != "") {
		return fmt.Errorf("the last act in the grace is named when there was one, and only then")
	}
	return nil
}

func (ev *RevocationEvidence) verdict() Verdict {
	if ev.Uses > 0 {
		return Refuted
	}
	// Whatever the period says, an identity known to have acted after it had
	// not stopped, and a period can be chosen to end just before.
	if ev.period() < MinRevocationPeriod || ev.Later != "" {
		return Inconclusive
	}
	watched := 0
	for _, s := range ev.Sources {
		if s.doubt() {
			return Inconclusive
		}
		if !s.watched() {
			continue
		}
		watched++
		if !s.covers() {
			return Inconclusive
		}
	}
	if watched == 0 {
		return Inconclusive
	}
	return Proven
}

func (ev *RevocationEvidence) what() string {
	if ev.Kind == RevokedAgent {
		return "agent " + ev.Name
	}
	return ev.Name
}

func (ev *RevocationEvidence) claim() string {
	revoked, _ := ev.times()
	from := revoked.Add(time.Duration(ev.Grace) * time.Second)
	except := ""
	for _, s := range ev.Sources {
		if s.SignIns > 0 {
			except = ", but where all that was seen is a sign-in to the console"
		}
	}
	return fmt.Sprintf("Between %s and %s, after %s was revoked at %s, no source this program "+
		"collects saw it act as %s, and every source that had seen it act in the %s before "+
		"was delivering events throughout%s.", instant(from), ev.Until, ev.what(), ev.Revoked,
		strings.Join(ev.Identities, ", "), span(time.Duration(ev.Lookback)*time.Second), except)
}

// span says a duration in the largest whole unit it is.
func span(d time.Duration) string {
	plural := func(n int, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d%(24*time.Hour) == 0:
		return plural(int(d/(24*time.Hour)), "day")
	case d%time.Hour == 0:
		return plural(int(d/time.Hour), "hour")
	case d%time.Minute == 0:
		return plural(int(d/time.Minute), "minute")
	}
	return plural(int(d/time.Second), "second")
}

// checks are the proof's checks, from the evidence and the names of the
// uses after the grace.
func (ev *RevocationEvidence) checks(uses []string) []Check {
	revoked := Check{Name: "revoked", Passed: true}
	if ev.RevokedEntry > 0 {
		revoked.Detail = fmt.Sprintf("%s was disabled at %s, audit entry %d; every credential "+
			"bound to it was revoked with it", ev.what(), ev.Revoked, ev.RevokedEntry)
	} else {
		revoked.Detail = fmt.Sprintf("%s was revoked at %s, as the operator declared", ev.what(), ev.Revoked)
	}
	if ev.Grace > 0 {
		revoked.Detail += fmt.Sprintf("; what happened in the %s after it is not counted, for "+
			"revocations to reach every system and clocks to differ",
			span(time.Duration(ev.Grace)*time.Second))
	}

	noUse := Check{Name: "no-use-after", Passed: ev.Uses == 0,
		Detail: fmt.Sprintf("%d use(s) after the grace", ev.Uses)}
	inGrace := 0
	for _, s := range ev.Sources {
		inGrace += s.Grace
	}
	if inGrace > 0 {
		noUse.Detail += fmt.Sprintf("; %d act(s) in the grace, the last at %s", inGrace, ev.InGrace)
	}
	if ev.Later != "" {
		noUse.Detail += fmt.Sprintf("; it acted again at %s, after the period this covers, so it had not stopped", ev.Later)
	}
	switch {
	case ev.old:
	case ev.Opened != "":
		noUse.Detail += fmt.Sprintf("; what is done in an AWS session it opened since %s counts as it, "+
			"where the opening is recorded in a log collected here", ev.Opened)
	default:
		noUse.Detail += "; what is done under another name, with something it had opened or made before, is not counted"
	}
	if ev.Refused > 0 {
		noUse.Detail += fmt.Sprintf("; %d attempt(s) were refused or failed, which shows the "+
			"revocation holding and the credential still being tried", ev.Refused)
	}
	shown, more := capped(uses)
	noUse.Failures = shown
	if more > 0 {
		noUse.Detail += fmt.Sprintf("; %d more not listed", more)
	}

	watch := Check{Name: "sources-watching", Passed: true}
	var parts []string
	watched, quiet, unclear, unfollowed := 0, false, 0, 0
	for _, s := range ev.Sources {
		quiet = quiet || s.watched() && !s.covers()
		unclear, unfollowed = unclear+s.Unclear, unfollowed+s.Unfollowed
		switch {
		case s.Account:
			parts = append(parts, fmt.Sprintf("%s is its own account, which can refute and not support", s.Source))
		case !s.watched() && s.SignIns > 0:
			parts = append(parts, fmt.Sprintf("%s recorded %d sign-in(s) to the console, which AWS records where "+
				"the page was served from, and nothing else it did, so its silence is not counted", s.Source, s.SignIns))
		case !s.watched():
			parts = append(parts, fmt.Sprintf("%s had not seen it act before", s.Source))
		case s.Before == 0 && s.Grace == 0:
			watched++
			parts = append(parts, fmt.Sprintf("%s is where a session or a key it had made leads, and was quiet in "+
				"%d of %d stretch(es) of %s", s.Source, s.Quiet, ev.Stretches,
				span(time.Duration(ev.Stretch)*time.Second)))
		case s.Complete:
			watched++
			every := "call through its agent interface"
			if ev.old {
				every = "act through this program"
			}
			parts = append(parts, fmt.Sprintf("%s saw it act %d time(s) before and records every %s", s.Source, s.Before, every))
		default:
			watched++
			saw := fmt.Sprintf("saw it act %d time(s) before", s.Before)
			if s.Before == 0 {
				saw = "first saw it act in the grace"
			}
			parts = append(parts, fmt.Sprintf("%s %s and was quiet in "+
				"%d of %d stretch(es) of %s", s.Source, saw, s.Quiet, ev.Stretches,
				span(time.Duration(ev.Stretch)*time.Second)))
		}
	}
	watch.Detail = fmt.Sprintf("%d source(s) had seen it act in the %s before", watched,
		span(time.Duration(ev.Lookback)*time.Second))
	if !ev.old {
		watch.Detail = fmt.Sprintf("%d source(s) would have shown it acting, by what each had seen in the %s before",
			watched, span(time.Duration(ev.Lookback)*time.Second))
	}
	if len(parts) > 0 {
		watch.Detail += ": " + strings.Join(parts, "; ")
	}
	for i, s := range ev.Sources {
		same := func(o RevocationSource) bool { return o.watched() && o.LeavesOut == s.LeavesOut }
		if s.watched() && s.LeavesOut != "" && !slices.ContainsFunc(ev.Sources[:i], same) {
			watch.Detail += fmt.Sprintf("; %s does not record %s", s.Source, s.LeavesOut)
		}
	}
	if ev.verdict() == Inconclusive {
		switch {
		case ev.period() < MinRevocationPeriod:
			watch.Detail += fmt.Sprintf("; the period after the grace is shorter than the %s a "+
				"proven verdict needs", span(MinRevocationPeriod))
		case watched == 0:
			watch.Detail += "; nothing had seen it act, so nothing could show it stopped"
		case quiet:
			watch.Detail += "; a source that had seen it act went quiet, so its silence then " +
				"shows nothing"
		}
		if unclear > 0 {
			watch.Detail += fmt.Sprintf("; %d record(s) since leave open whether it was "+
				"stopped: they could not be read or kept, do not say whether it was refused, refused "+
				"it something it had not done before, were made with a credential it had made for "+
				"somebody else, gave out the role it is, or say it happened before", unclear)
		}
		if unfollowed > 0 {
			watch.Detail += fmt.Sprintf("; it had opened %d session(s) or credential(s) that "+
				"nothing here can recognise in use", unfollowed)
		}
	}
	return []Check{revoked, noUse, watch}
}

// validate refuses evidence whose numbers do not add up, do not support the
// verdict, or do not account for every word the statement says.
func (ev *RevocationEvidence) validate(s *Statement) error {
	ev.old = s.PredicateType == PredicateRevocationV1
	version := RevocationVerifierVersion
	if ev.old {
		version = "1"
	}
	if s.Predicate.Verifier.Version != version {
		return fmt.Errorf("a proof of this version is made by version %s of its verifier", version)
	}
	if err := ev.wellFormed(); err != nil {
		return err
	}
	if want := ev.verdict(); s.Predicate.Verdict != want {
		return fmt.Errorf("the counts make this %s, not %s", want, s.Predicate.Verdict)
	}
	if len(s.Predicate.Checks) != 3 {
		return fmt.Errorf("a revocation proof has three checks")
	}
	uses := map[string]int{}
	for _, src := range ev.Sources {
		uses[src.Source] = src.Uses
	}
	var listed []string
	for i, c := range s.Predicate.Checks {
		for _, f := range c.Failures {
			if i != 1 || !validUseFailure(f, ev.Identities, uses, ev.old) {
				return fmt.Errorf("a failure in a revocation proof names a use after the grace, " +
					"by a source that saw one and an identity it was matched on, and nothing else")
			}
			listed = append(listed, f)
		}
	}
	if len(listed) != min(ev.Uses, MaxFailures) {
		return fmt.Errorf("the uses listed are not the ones counted")
	}
	pad := append(listed, make([]string, ev.Uses-len(listed))...)
	return sameWords(s, ev.subject(), ev.claim(), ev.checks(pad))
}
