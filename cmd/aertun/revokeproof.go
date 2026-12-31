// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/atomicfile"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/proof"
	"github.com/aertun/aertun/internal/revoke"
)

// `aertun proof revocation`: after something was revoked, did the access
// stop? Signed as a revocation proof (internal/proof) and kept where the
// proving ground shows it.
//
// Two kinds of revocation. An agent disabled with the kill switch (--agent):
// the moment is the audit entry the switch wrote, and what acted as it is
// read from this program's own verified audit log — every call it answered
// for the agent and every token the agent exchanged — from the agent's own
// telemetry, and from the event store under any identity the operator
// declares the agent acts as elsewhere. Or an identity revoked in another
// system (--identity, with --at): a user, a token's client, an application,
// read from the event store under exactly the issuer and value the
// connectors write.

func proofRevocation(root string, args []string) error {
	fs := flag.NewFlagSet("proof revocation", flag.ContinueOnError)
	agentName := fs.String("agent", "", "a registered agent disabled with the kill switch")
	var identities []string
	fs.Func("identity", "an identity to watch, ISSUER:VALUE as the connectors write it "+
		"(repeat for several; with --agent, what the agent acts as in other systems)",
		func(s string) error { identities = append(identities, s); return nil })
	atAt := fs.String("at", "", "when it was revoked, as an RFC 3339 time (default for an "+
		"agent: when the kill switch disabled it)")
	untilAt := fs.String("until", "", "the end of the period, not included (default: now, less "+
		"how late the identities' own systems deliver)")
	grace := fs.Duration("grace", 5*time.Minute, "how long after the revocation is not counted, "+
		"for revocations to reach every system: at most 24h")
	lookback := fs.Duration("lookback", 7*24*time.Hour, "how far before the revocation to look "+
		"for sources that saw it act: between 1h and 720h")
	stretch := fs.Duration("stretch", time.Hour, "a source must deliver an event in every "+
		"stretch this long to count as listening: between 1m and 24h")
	telemetryID := fs.String("telemetry", "", "with --agent, the identity its GenAI spans name "+
		"it by (default: its registered name)")
	keyAt := fs.String("key", "", "the dual signing key file (aertun content keygen makes one)")
	pubAt := fs.String("public-key", "", "with --key, where to write the public key a verifier needs")
	outAt := fs.String("out", "", "where to write the proof (default: standard output)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *keyAt == "" || (*agentName == "" && len(identities) == 0) {
		return fmt.Errorf("proof revocation takes --agent NAME, or --identity ISSUER:VALUE --at " +
			"TIME, and --key FILE: an unsigned revocation proof is a claim about a claim")
	}
	for _, id := range identities {
		if !proof.ValidIdentity(id) {
			return fmt.Errorf("%q is not ISSUER:VALUE: the issuer a connector writes (okta, "+
				"github, aws) and the identifier, not a display name", id)
		}
		if strings.HasPrefix(id, "aertun:") {
			return fmt.Errorf("this program's own agents are named with --agent, whose log " +
				"is read directly; --identity is for other systems")
		}
		if revoke.Session(id) {
			return fmt.Errorf("%s is one session of a role, and the role's next session has "+
				"another name: watch the role, which every session of it counts as "+
				"(--identity %s)", id, revoke.Principal(id))
		}
	}
	if *grace < 0 || *grace > proof.MaxRevocationGrace ||
		*lookback < time.Hour || *lookback > proof.MaxRevocationLookback ||
		*stretch < proof.MinRevocationStretch || *stretch > proof.MaxRevocationStretch {
		return fmt.Errorf("--grace is at most 24h, --lookback between 1h and 720h, and " +
			"--stretch between 1m and 24h")
	}
	now := time.Now().UTC()
	// Up to now is only up to what has arrived: an act of a moment ago is
	// still on its way from a source that delivers late.
	late, err := lateness(root, identities)
	if err != nil {
		return err
	}
	until := now.Add(-late)
	if *untilAt != "" {
		t, err := parseDay(*untilAt)
		if err != nil {
			return err
		}
		until = t
	}
	if until.After(now) {
		return fmt.Errorf("--until is not in the future")
	}
	if until.After(now.Add(-late)) {
		return fmt.Errorf("records of these identities arrive up to %s after the act, so what was "+
			"done just before --until may not be here yet: end the period at %s or earlier, "+
			"or leave --until out", late, now.Add(-late).Format(time.RFC3339))
	}

	caller := resolveCaller(root, flagToken)
	// Tune, like the other proofs signed from the store: a signed statement
	// that a revocation held, in this organisation's name, is one somebody
	// closes an incident on.
	if err := authorise(root, caller, auth.ActTune, auth.AreaSecurity); err != nil {
		return err
	}
	k, err := loadSigningKey(*keyAt)
	if err != nil {
		return err
	}
	events, err := audit.Read(auditPath(root))
	if err != nil {
		return err
	}
	if ok, problems := audit.Verify(events); !ok {
		p := problems[0]
		return fmt.Errorf("the audit log does not verify, so nothing can be taken from it: "+
			"entry %d: %s", p.Seq, p.Reason)
	}

	in := proof.RevocationInput{Kind: proof.RevokedIdentity, Program: version, Now: now}
	var watched []string
	if *agentName != "" {
		name := *agentName
		if _, ok, err := agentStore(root).Get(name); err != nil {
			return err
		} else if !ok {
			return fmt.Errorf("no agent %q is registered (aertun agent list)", name)
		}
		var at time.Time
		if *atAt != "" {
			if at, err = parseDay(*atAt); err != nil {
				return err
			}
		}
		entry, revokedAt, err := agentDisabled(events, name, at)
		if err != nil {
			return err
		}
		last := until
		if *untilAt == "" {
			last = now
		}
		if back, ok := agentEnabledAfter(events, name, revokedAt); ok && back.Before(last) {
			return fmt.Errorf("%s was enabled again at %s, and what it did after that is not a "+
				"use of a revoked agent: end the period before then (--until)", name,
				back.Format(time.RFC3339))
		}
		tele := *telemetryID
		if tele == "" {
			tele = name
		}
		if !proof.ValidIdentity("otel:" + tele) {
			return fmt.Errorf("--telemetry %q is not an identifier its spans could carry", tele)
		}
		watched = append([]string{"aertun:" + name}, identities...)
		watched = append(watched, "otel:"+tele)
		in.Kind, in.Name, in.Revoked, in.RevokedEntry = proof.RevokedAgent, name, revokedAt, entry
	} else {
		if *atAt == "" {
			return fmt.Errorf("an identity revoked in another system needs --at: when it was " +
				"revoked there, which this program did not see happen")
		}
		at, err := parseDay(*atAt)
		if err != nil {
			return err
		}
		watched = identities
		in.Name, in.Revoked = identities[0], at
	}
	for i, a := range watched {
		for _, b := range watched[:i] {
			if revoke.Same(a, b) {
				return fmt.Errorf("%s and %s are one identity: name it once", b, a)
			}
		}
	}
	if len(watched) > proof.MaxRevocationIdentities {
		return fmt.Errorf("at most %d identities are watched", proof.MaxRevocationIdentities)
	}

	win := revoke.Window{Revoked: in.Revoked, Grace: *grace, Until: until, Lookback: *lookback,
		Stretch: *stretch}
	seen, err := gather(root, win, watched, events, now)
	if err != nil {
		return err
	}
	if in.Kind == proof.RevokedAgent {
		seen.ownLog(events, in.Name)
	}
	if err := seen.unseen(identities); err != nil {
		return err
	}
	if *untilAt == "" {
		win.Until = seen.end(until)
	}
	// A proof that ends before a use says so in what it signs.
	in.Later, _ = seen.after(win.Until)
	in.Opened = in.Revoked.Add(-proof.RevocationOpenedSince)
	if seen.oldest.After(in.Opened) {
		// The records here go back no further.
		in.Opened = seen.oldest
	}
	if !in.Opened.Before(in.Revoked) {
		in.Opened = time.Time{}
	}
	if !win.From().Before(win.Until) {
		return fmt.Errorf("it is too early to say: the grace ends at %s, and records of these "+
			"identities are here only up to %s. Ask again an hour or more after the grace",
			win.From().Format(time.RFC3339), win.Until.Format(time.RFC3339))
	}
	if win.Until.Sub(win.From()) > proof.MaxRevocationPeriod {
		return fmt.Errorf("the period after the grace is at most %d days",
			int(proof.MaxRevocationPeriod.Hours()/24))
	}
	in.Identities, in.Grace, in.Until, in.Lookback, in.Stretch = watched, *grace, win.Until, *lookback, *stretch
	in.Stretches = win.Stretches()

	var lines bytes.Buffer
	line := func(v any) {
		b, _ := json.Marshal(v)
		lines.Write(b)
		lines.WriteByte('\n')
	}
	line(map[string]any{"kind": in.Kind, "name": in.Name, "revoked": in.Revoked,
		"entry": in.RevokedEntry, "identities": watched})
	for _, a := range seen.acts {
		if a.at.Before(win.Until) {
			line(map[string]any{"source": a.source, "actor": a.id, "at": a.at, "refused": a.refused,
				"by": a.by, "unclear": a.unclear})
		}
	}
	in.Sources, in.Uses, in.InGrace, err = seen.weigh(root, win, events, in.Kind == proof.RevokedAgent)
	if err != nil {
		return err
	}
	if len(in.Sources) > proof.MaxRevocationSources {
		return fmt.Errorf("%d sources saw these identities; a proof lists at most %d — watch "+
			"fewer identities", len(in.Sources), proof.MaxRevocationSources)
	}
	for _, s := range in.Sources {
		line(map[string]any{"source": s.Source, "quiet": s.Quiet, "of": in.Stretches,
			"unclear": s.Unclear, "unfollowed": s.Unfollowed})
	}
	in.Lines = lines.Bytes()
	if len(events) > 0 {
		head := events[len(events)-1]
		in.Materials = append(in.Materials, proof.Material{Name: "audit-log",
			Digest: proof.Digest{"sha256": head.Hash}, Entries: len(events)})
	}
	if in.Kind == proof.RevokedAgent {
		if b, err := os.ReadFile(agentsPath(root)); err == nil {
			in.Materials = append(in.Materials, proof.Material{Name: "agent-register", Digest: proof.SHA256(b)})
		}
	}

	st, err := proof.ProveRevocation(in)
	if err != nil {
		return err
	}
	env, err := proof.Seal(st, k)
	if err != nil {
		return err
	}
	doc, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	doc = append(doc, '\n')
	if *pubAt != "" {
		if err := pack.WritePublicKey(*pubAt, k.PublicKey()); err != nil {
			return err
		}
	}
	if pubDoc, err := json.Marshal(k.PublicKey()); err == nil {
		keepMade(root, env, pubDoc, caller.Name)
	}
	ev := st.Predicate.Revocation
	if err := recordE(root, caller.auditRecord("revocation.proved", "/proofs", audit.Success,
		map[string]string{"kind": ev.Kind, "name": ev.Name, "verdict": string(st.Predicate.Verdict),
			"uses": fmt.Sprint(ev.Uses), "refused": fmt.Sprint(ev.Refused),
			"revoked": ev.Revoked, "until": ev.Until})); err != nil {
		return err
	}
	if *outAt == "" {
		if _, err := os.Stdout.Write(doc); err != nil {
			return err
		}
	} else {
		if err := atomicfile.Write(*outAt, doc, 0o600); err != nil {
			return err
		}
		if !w.JSON(summary(st)) {
			w.Human("%s\n", describe(st))
		}
	}
	for _, n := range seen.notes {
		fmt.Fprintf(os.Stderr, "  note: %s\n", n)
	}
	if st.Predicate.Verdict == proof.Inconclusive {
		if at, ok := seen.endingAt(root, win, events, in); ok && *untilAt == "" {
			seen.hint("every source was still being heard at %s: --until %s covers the time up to then",
				at.Format(time.RFC3339), at.Format(time.RFC3339))
		} else {
			for _, s := range ev.Sources {
				if s.Quiet > 0 && s.Before+s.Grace > 0 && !s.Complete && !s.Account {
					seen.hint("%s delivered nothing in %d of %d stretches of %s: look why, or, if it is often that "+
						"quiet, ask with a longer --stretch", s.Source, s.Quiet, ev.Stretches, *stretch)
				}
			}
		}
		for _, h := range seen.hints {
			fmt.Fprintf(os.Stderr, "  to settle it: %s\n", h)
		}
	}
	return notProven(st)
}

// endingAt is an earlier end that would be proven, when what is missing is
// only the last of a source's records.
func (g *revokeEvidence) endingAt(root string, win revoke.Window, events []audit.Event, in proof.RevocationInput) (time.Time, bool) {
	for _, s := range g.witnesses() {
		if at := g.last[s]; at.Before(win.Until) {
			win.Until = at
		}
	}
	if !win.Until.Before(in.Until) || !win.From().Before(win.Until) {
		return time.Time{}, false
	}
	win.Until = win.Until.Truncate(time.Second)
	in.Until, in.Stretches = win.Until, win.Stretches()
	var err error
	if in.Sources, in.Uses, in.InGrace, err = g.weigh(root, win, events, in.Kind == proof.RevokedAgent); err != nil {
		return time.Time{}, false
	}
	st, err := proof.ProveRevocation(in)
	return win.Until, err == nil && st.Predicate.Verdict == proof.Proven
}

// lateness is how long after an act the slowest of the identities' own
// systems may still deliver its record, as their mappings say.
func lateness(root string, identities []string) (time.Duration, error) {
	all, err := allSources(root)
	if err != nil {
		return 0, err
	}
	var most time.Duration
	for _, id := range identities {
		issuer, _, _ := strings.Cut(id, ":")
		for _, s := range all {
			if strings.EqualFold(s.Issuer, issuer) {
				most = max(most, s.Lateness)
			}
		}
	}
	return most, nil
}

// agentDisabled is the kill switch's entry for an agent: the last one at or
// before at, or the last of all when at is zero.
func agentDisabled(events []audit.Event, name string, at time.Time) (int, time.Time, error) {
	seq, when := 0, time.Time{}
	for _, e := range events {
		if e.Action != "agent.disable" || e.Resource != "/agents/"+name || e.Outcome != audit.Success {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, e.At)
		if err != nil || (!at.IsZero() && t.After(at)) {
			continue
		}
		seq, when = int(e.Seq), t
	}
	if seq == 0 {
		return 0, time.Time{}, fmt.Errorf("the audit log has no kill switch entry for %s%s: a "+
			"revocation proof starts from the revocation (aertun agent disable %s)", name,
			map[bool]string{true: "", false: " at or before --at"}[at.IsZero()], name)
	}
	return seq, when, nil
}

// agentEnabledAfter is when an agent was next enabled after a time.
func agentEnabledAfter(events []audit.Event, name string, after time.Time) (time.Time, bool) {
	for _, e := range events {
		if e.Action != "agent.enable" || e.Resource != "/agents/"+name || e.Outcome != audit.Success {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, e.At); err == nil && t.After(after) {
			return t, true
		}
	}
	return time.Time{}, false
}
