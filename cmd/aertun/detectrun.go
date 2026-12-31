// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/aertun/aertun/internal/admin"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/detect"
	"github.com/aertun/aertun/internal/finding"
	"github.com/aertun/aertun/internal/spool"
	"github.com/aertun/aertun/internal/telemetry"
)

// Running the detections over what the event store holds.
//
// The piece that was missing between two that existed. Events were stored by
// `spool add` and rules were tested by `detect test`, and nothing ran the one
// over the other: `triage` would, over events piped into it, and then printed
// twenty lines and kept nothing. So a rule could be written, proved and never
// once evaluated against the estate it was written for.
//
// This reads new arrivals since the last run, evaluates every rule, and folds
// matches into the finding register that the queue screen, the CLI and the
// machine interface all read.

// findingsPath is the finding register.
func findingsPath(root string) string { return filepath.Join(root, "findings.json") }

// detectCursor is the name this producer's position is kept under.
const detectCursor = "detect"

// ownCursor is the name of the place this program's own records are read
// from until the rules keep one for everything.
const ownCursor = "detect-own"

// notYetRead is what a producer still wants of the event store: what is past
// the place it kept, or, when all it has is the arrival time a version
// before 0.2.3 kept, what arrived after that.
func notYetRead(view *spool.View, reg *finding.Register, cursors map[string]time.Time, producer string) spool.Wanted {
	if to := reg.ReadTo(producer); to != nil {
		return spool.Wanted{Past: view.Trust(to)}
	}
	since := cursors[producer]
	if !since.IsZero() {
		// The event at exactly the cursor was counted last time.
		since = since.Add(time.Nanosecond)
	}
	return spool.Wanted{Since: since}
}

// later is the later of two times.
func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// detectRun evaluates the rules over events that arrived since the last run.
func detectRun(root string, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	rulesAt := fs.String("rules", "", "where the rules live")
	since := fs.Duration("since", 0,
		"on a first run, how far back to look (zero means everything held)")
	again := fs.Duration("again", 0,
		"also read once more what arrived in this long, for findings nobody has")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *again < 0 {
		return fmt.Errorf("--again takes how far back to read, such as 720h")
	}

	caller := resolveCaller(root, flagToken)
	if err := authorise(root, caller, auth.ActTriage, auth.AreaSecurity); err != nil {
		return err
	}
	if err := noEventsYet(root); err != nil {
		return err
	}
	sp, err := openSpool(root, spool.Options{})
	if err != nil {
		return err
	}
	defer sp.Close()
	sum, err := detectPass(root, *rulesAt, *since, *again, caller, sp)
	if sum == nil {
		return err
	}
	// What the run raised goes to the automations, as the estate's
	// findings do: a rule about a critical finding must not depend on
	// which part of the program found it. That includes a run that could
	// not store all of aertun's own records, whose error is returned last.
	automateFindings(root, sum.New)

	if w.JSON(map[string]any{
		"rules": sum.Rules, "events": sum.Events, "matches": sum.Matches,
		"opened": sum.Opened, "findings": sum.Findings, "through": sum.Through,
		"suppressed": sum.Suppressed, "off": sum.Off,
		"correlations": sum.Corr.Rules, "correlated": sum.Corr.Hits,
		"correlation_dropped": sum.Corr.Dropped,
		"correlation_late":    sum.Corr.Late,
		"indicators":          sum.Indicators, "indicator_hits": sum.IntelHit,
		"read_again": sum.Again, "opened_again": sum.OpenedAgain,
	}) {
		return err
	}
	w.Human("%s%d rule(s) over %d new event(s): %d match(es), %d new "+
		"finding(s)%s\n", bold, sum.Rules, sum.Events, sum.Matches, sum.Opened, reset)
	if sum.Suppressed > 0 || sum.Off > 0 {
		w.Human("  %s%d match(es) hidden by suppressions; %d rule(s) switched "+
			"off%s\n", dim, sum.Suppressed, sum.Off, reset)
	}
	if sum.Corr.Rules > 0 {
		w.Human("  %s%d correlation(s): %d window(s) met their condition%s\n",
			dim, sum.Corr.Rules, sum.Corr.Hits, reset)
		if sum.Corr.Dropped > 0 {
			w.Human("  %s%d event(s) could not be placed in a group, or were "+
				"past the cap on groups; that correlation has lost cover%s\n",
				yellow, sum.Corr.Dropped, reset)
		}
		if sum.Corr.Late > 0 {
			w.Human("  %s%d event(s) stored now happened over a week ago. The rules "+
				"read them; correlations no longer count them%s\n",
				yellow, sum.Corr.Late, reset)
		}
	}
	if sum.Indicators > 0 {
		w.Human("  %s%d indicator(s): %d event(s) carried one%s\n", dim,
			sum.Indicators, sum.IntelHit, reset)
	}
	if *again > 0 {
		w.Human("  %sread %d earlier event(s) again: %d finding(s) nobody had, "+
			"or that had happened again. No automation was started for them%s\n", dim, sum.Again,
			sum.OpenedAgain, reset)
	}
	if sum.Events == 0 {
		w.Human("  %snothing arrived since the last run%s\n", dim, reset)
	} else {
		w.Human("  %sthe register holds %d finding(s); read them with "+
			"aertun finding list%s\n", dim, sum.Findings, reset)
	}
	return err
}

// noEventsYet refuses a run against a site with nothing to read: a mistake
// worth saying, not an empty result worth recording. Its own audit log
// counts: since aertun watches itself, a site that has collected nothing from
// outside still has events, and the store is created to hold them.
func noEventsYet(root string) error {
	if _, serr := os.Stat(spoolDir(root)); serr != nil {
		if own, _ := audit.Read(auditPath(root)); len(own) == 0 {
			return fmt.Errorf("no events have been stored in this site yet; " +
				"add some with aertun spool add")
		}
	}
	return nil
}

// detectSummary is what one pass of the rules did.
type detectSummary struct {
	Rules, Events, Matches, Opened, Suppressed, Off int
	Corr                                            correlationRun
	Indicators, IntelHit, Findings                  int
	Through                                         time.Time
	// Again is how many events a pass that was asked to look back read once
	// more, and OpenedAgain the findings that opened or had happened again.
	Again, OpenedAgain int
	// New are the findings this pass opened, from any of its parts, but for
	// those of looking back: what they are about is over, and an automation
	// acts on what is happening.
	New []finding.Finding
}

// errNoRules is a pass with nothing to ask.
var errNoRules = errors.New("no rules to run")

// detectPass runs the rules over what arrived since the last pass: the
// command's body, and what the server runs the moment events are pushed to
// it or collected on a schedule.
//
// When aertun's own records could not all be stored, the pass still runs
// over the ones that were, and returns its summary with that error: what
// it raised is saved and goes to the automations like any other pass's.
//
// again, when it is not zero, has it also read what arrived in that long
// once more, for a finding that is not in the register: an earlier version
// passed events over. What was found then is not counted again.
func detectPass(root, rulesAt string, since, again time.Duration, caller *Caller, sp *spool.Spool) (*detectSummary, error) {
	loaded, err := rulesIn(rulesDir(root, rulesAt))
	if err != nil {
		return nil, err
	}
	rings, err := loadRings(root)
	if err != nil {
		return nil, err
	}
	sups, err := loadDetectSuppressions(root)
	if err != nil {
		return nil, err
	}
	hits, err := loadHits(root)
	if err != nil {
		return nil, err
	}
	var rules []detect.Rule
	off := 0
	for _, r := range loaded {
		if verr := r.Validate(); verr != nil {
			// Refused, not skipped. A run that silently dropped a rule looks
			// clean because nothing was asked.
			return nil, fmt.Errorf("%s cannot be run: %w", r.ID, verr)
		}
		if rings[r.ID].Ring == detect.Off {
			// Switched off on the record, with a reason. Counted, so the
			// run says how many rules it did not ask.
			off++
			continue
		}
		rules = append(rules, r)
	}
	if err := quietRulesAreCounted(rulesDir(root, rulesAt), rules); err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("%w in %s (%d switched off), so a "+
			"run would find nothing and report that as a quiet estate",
			errNoRules, rulesDir(root, rulesAt), off)
	}

	path := findingsPath(root)
	unlock, err := finding.Lock(path)
	if err != nil {
		return nil, err
	}
	defer unlock()

	reg, cursors, err := finding.Load(path)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	before := map[string]bool{}
	for _, f := range reg.All(now) {
		before[f.ID] = true
	}
	// A run that has kept no place for the rules yet has to tell which of
	// this program's own records they have read: an earlier version read
	// them as it stored them, whatever their arrival. So where the store
	// ends before any is added is kept first, and a run that then fails
	// leaves the next one knowing which are new.
	var own spool.Mark
	if reg.ReadTo(detectCursor) == nil {
		if own = reg.ReadTo(ownCursor); own == nil {
			before, verr := sp.View()
			if verr != nil {
				return nil, verr
			}
			own = before.Mark()
			reg.SetReadTo(ownCursor, own)
			if serr := finding.Save(path, reg, cursors); serr != nil {
				return nil, serr
			}
		}
	}

	// What this program itself recorded, so the rules about it read it,
	// and what its models did, the same way: a proposal, a refusal, a tool
	// call an agent made through MCP. A store that fails part way has
	// stored some of it, and the pass goes on over that.
	_, selfErr := storeSelfEvents(root, sp, now)
	_, agentErr := storeAgentEvents(root, sp, now)
	storeErr := errors.Join(selfErr, agentErr)
	// Everything stored by now, those records included, and nothing stored
	// while this reads: the next run reads what is past it.
	view, err := sp.View()
	if err != nil {
		return nil, err
	}
	forRules := notYetRead(view, reg, cursors, detectCursor)
	if forRules.Past == nil && forRules.Since.IsZero() && since > 0 {
		forRules.Since = now.Add(-since)
	}
	// ruled reports whether the rules have still to read an event.
	ruled := func(at spool.Place, e telemetry.Event) bool {
		if own != nil && (e.Source == SelfSource || e.Source == AgentSource) {
			return !own.Has(at)
		}
		return forRules.Wants(at, e.Received)
	}

	var events, matches, opened, suppressed, readAgain int
	// had is when each finding was last seen before this run.
	had := map[string]time.Time{}
	for _, f := range reg.All(now) {
		had[finding.Key(f.Kind, f.Source, f.Entity)] = f.Last
	}
	// back is what looking back opened or found to have happened again, and
	// fresh what is new and happening, both by finding.
	back, fresh := map[string]bool{}, map[string]bool{}
	// recordBack is given what may have been counted before. Of a finding
	// there is already, that is all but what came after it was last seen.
	recordBack := func(f finding.Finding, at time.Time) {
		key := finding.Key(f.Kind, f.Source, f.Entity)
		if last, held := had[key]; held && !at.After(last) {
			return
		}
		f.Past = true
		reg.Record(f, at)
		if !fresh[key] {
			back[key] = true
		}
	}
	// recordNow is for what is new. What looking back opened, in this run or
	// an earlier one, is then about something that is happening after all.
	recordNow := func(f finding.Finding, at time.Time) (isNew bool) {
		was, held := reg.Like(f)
		reg.Record(f, at)
		if isNew = !held || was.Past; isNew {
			key := finding.Key(f.Kind, f.Source, f.Entity)
			fresh[key] = true
			delete(back, key)
		}
		return isNew
	}
	var through time.Time
	// The rules are run as compiled programs: every pattern and CIDR block
	// prepared once, and the event's field map built once per event for
	// every rule to share — the map is the event's to give, not each
	// rule's to rebuild.
	progs := make([]*detect.Program, len(rules))
	for i, r := range rules {
		p, cerr := r.Compile()
		if cerr != nil {
			return nil, fmt.Errorf("%s cannot be run: %w", r.ID, cerr)
		}
		progs[i] = p
	}
	match := func(e telemetry.Event) []*detect.Program {
		f := e.Fields()
		var hit []*detect.Program
		for _, p := range progs {
			if p.MatchesFields(e.Source, f) {
				hit = append(hit, p)
			}
		}
		return hit
	}
	found := func(p *detect.Program, e telemetry.Event) finding.Finding {
		return finding.Finding{
			Kind: finding.FromDetection, Title: p.Title, Source: p.ID,
			Entity: e.Actor, Severity: p.Severity, State: finding.Open,
			Technique: p.Technique,
			Trial:     rings[p.ID].Ring == detect.Trial,
			Evidence: []finding.Evidence{{
				At: e.Time, What: e.Message, Source: e.Source,
				Alert: alertOf(e),
				// Always. Log text is written by whoever can reach the
				// log, including whoever is being detected.
				Tainted: true,
			}},
		}
	}
	// What one event does: every rule that matches it, through the
	// suppressions and rings, into the queue.
	consider := func(e telemetry.Event, matched []*detect.Program) {
		events++
		for _, p := range matched {
			matches++
			// Suppressed: counted against the suppression that hid it and
			// not recorded, so what a suppression costs is a number
			// somebody can look at.
			hidden := false
			for _, sup := range sups {
				if sup.Hides(p.ID, e, now) {
					hits[sup.ID]++
					suppressed++
					hidden = true
					break
				}
			}
			if hidden {
				continue
			}
			if p.Quiet {
				// Counted by a correlation, and raising nothing itself.
				continue
			}
			if recordNow(found(p, e), e.Time) {
				opened++
			}
		}
	}
	reconsider := func(e telemetry.Event, matched []*detect.Program) {
		for _, p := range matched {
			hidden := p.Quiet
			for _, sup := range sups {
				hidden = hidden || sup.Hides(p.ID, e, now)
			}
			if !hidden {
				recordBack(found(p, e), e.Time)
			}
		}
	}
	// The correlations and the indicators are prepared before the store is
	// read, because each of the three — rules, correlations, indicators —
	// has got to a place of its own and one scan feeds them all. Each is
	// asked about every event, which is what three separate scans did by
	// starting in different places; the events each one sees, and the order
	// it sees them in, are the same as they were, and that is the property
	// the watermark logic in internal/correlate and the reproducibility of
	// the whole run stand on.
	corrRead := notYetRead(view, reg, cursors, correlateCursor).Past
	if corrRead == nil {
		corrRead = forRules.Past
	}
	corr, err := prepareCorrelations(rulesDir(root, rulesAt), rules, rings,
		sp, view, corrRead, match, cursors, now)
	if err != nil {
		return nil, err
	}
	held, err := loadIndicators(root)
	if err != nil {
		return nil, err
	}
	live := liveIndicators(held, now)
	forIntel := notYetRead(view, reg, cursors, intelCursor)
	wanted := []spool.Wanted{forRules}
	if own != nil {
		wanted = append(wanted, spool.Wanted{Past: own})
	}
	var forAgain spool.Wanted
	if again > 0 {
		forAgain.Since = now.Add(-again)
		wanted = append(wanted, forAgain)
	}
	var forCorr spool.Wanted
	if corr != nil {
		if again > 0 {
			corr.lookBack(forAgain.Since, recordBack)
		}
		forCorr.Since = corr.from
		wanted = append(wanted, forCorr)
	}
	if held.Len() > 0 {
		wanted = append(wanted, forIntel)
	}
	var intelHit, intelOpened int
	var intelThrough time.Time
	err = view.Read(wanted, func(at spool.Place, e telemetry.Event) error {
		inRules := ruled(at, e)
		inCorr := corr != nil && forCorr.Wants(at, e.Received)
		inIntel := held.Len() > 0 && forIntel.Wants(at, e.Received)
		inAgain := again > 0 && forAgain.Wants(at, e.Received)
		if !inRules && !inCorr && !inIntel && !inAgain {
			return nil
		}
		var matched []*detect.Program
		if inRules || inCorr || inAgain {
			matched = match(e)
		}
		if inAgain && !inRules {
			readAgain++
			reconsider(e, matched)
		}
		if inAgain && !inIntel {
			for _, h := range live.Match(e) {
				recordBack(intelFinding(h, e), e.Time)
			}
		}
		if inRules {
			if e.Source != SelfSource && e.Source != AgentSource {
				through = later(through, e.Received)
			}
			consider(e, matched)
		}
		if inCorr {
			if oerr := corr.observe(e, corr.isNew(at, inRules), matched, sups, now); oerr != nil {
				return oerr
			}
		}
		if inIntel {
			intelThrough = later(intelThrough, e.Received)
			for _, h := range live.Match(e) {
				intelHit++
				if recordNow(intelFinding(h, e), e.Time) {
					intelOpened++
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !through.IsZero() {
		cursors[detectCursor] = later(cursors[detectCursor], through)
	}
	reg.SetReadTo(detectCursor, view.Mark())
	reg.SetReadTo(ownCursor, nil)
	if held.Len() > 0 {
		if !intelThrough.IsZero() {
			cursors[intelCursor] = later(cursors[intelCursor], intelThrough)
		}
		reg.SetReadTo(intelCursor, view.Mark())
	}
	// The correlations decide only now: a window can be closed once every
	// event that could land in it has been observed, and the scan above was
	// the last of those.
	corrRun, err := corr.finish(root, reg, view, rings, recordNow, cursors, now)
	if err != nil {
		return nil, err
	}
	opened += corrRun.Opened + intelOpened
	// What a person has judged is theirs, and what they said is in the audit
	// log and not in the register.
	var decided []finding.Decision
	if len(fresh) > 0 {
		said, err := audit.Read(auditPath(root))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		decided = finding.FromAudit(said)
	}
	// Before the register, which is written last: once it is, the run counts
	// as done, and nothing that can still fail may keep what it found from
	// the automations.
	if suppressed > 0 {
		if err := saveJSONFile(hitsPath(root), hits); err != nil {
			return nil, err
		}
	}
	if err := finding.Save(path, reg, cursors); err != nil {
		return nil, err
	}
	// What a version before 0.2.3 kept beside the register is in it now, or
	// will be once there is a correlation that reads it.
	if reg.Windows() != nil {
		_ = os.Remove(correlatedPath(root))
	}
	var raised []finding.Finding
	for _, f := range reg.All(now) {
		if !before[f.ID] {
			raised = append(raised, f)
		}
	}
	detail := map[string]string{
		"rules": strconv.Itoa(len(rules)), "events": strconv.Itoa(events),
		"matches": strconv.Itoa(matches), "opened": strconv.Itoa(opened),
		"suppressed": strconv.Itoa(suppressed), "off": strconv.Itoa(off),
		"correlations":     strconv.Itoa(corrRun.Rules),
		"correlated":       strconv.Itoa(corrRun.Hits),
		"correlation_late": strconv.Itoa(corrRun.Late),
		"indicators":       strconv.Itoa(held.Len()),
		"indicator_hits":   strconv.Itoa(intelHit),
	}
	if again > 0 {
		detail["again"], detail["opened_again"] = again.String(), strconv.Itoa(len(back))
	}
	// What the run raised is sealed in this entry, so "Aertun raised it by
	// then" is a claim `proof sealed --finding` can check.
	maps.Copy(detail, sealFindings(root, raised))
	outcome := audit.Success
	if storeErr != nil {
		outcome = audit.Failure
		detail["error"] = onOneLine(storeErr.Error())
	}
	record(root, audit.Record{
		Action: "detect.run", Resource: "/findings", Outcome: outcome,
		Principal: caller.Name, Kind: caller.Kind, Model: caller.Model, Verified: caller.Verified,
		Detail: detail,
	})
	sum := &detectSummary{Rules: len(rules), Events: events, Matches: matches,
		Opened: opened, Suppressed: suppressed, Off: off, Corr: corrRun,
		Indicators: held.Len(), IntelHit: intelHit, Findings: reg.Len(), Through: through,
		Again: readAgain, OpenedAgain: len(back)}
	for _, f := range reg.All(now) {
		// Trial findings are recorded but kept from the automations, as Risk
		// keeps them from its scores (risk.go): a rule that has not earned
		// the queue has not earned the power to suspend an account or mail
		// people either. There is no "trial" condition a rule author could
		// let them in by — Kinds lists no such field — so the exclusion is
		// made here, where what the automations see of a run is collected,
		// rather than left to every author to remember.
		if fresh[finding.Key(f.Kind, f.Source, f.Entity)] && !f.Trial {
			if f = finding.Apply(f, decided); f.State == finding.Open {
				sum.New = append(sum.New, f)
			}
		}
	}
	return sum, storeErr
}

// findingsCapability is the finding register for the admin: the same queue
// `aertun finding list` prints, and decisions written the way `aertun finding
// decide` writes them.
func findingsCapability(root string) *admin.Findings {
	return &admin.Findings{
		Queue: func(now time.Time) ([]finding.Finding, bool, error) {
			q, err := loadQueue(root, now)
			return q, fileExists(findingsPath(root)), err
		},
		History: func(id string) ([]finding.Decision, error) {
			events, err := audit.Read(auditPath(root))
			if err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			return finding.History(id, finding.FromAudit(events)), nil
		},
		Proposals: func(id string) ([]finding.Proposal, error) {
			events, err := audit.Read(auditPath(root))
			if err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			return finding.ProposalsFromAudit(events, id), nil
		},
		Decide: func(d finding.Decision) error {
			if err := d.Validate(); err != nil {
				return err
			}
			return recordE(root, d.Record())
		},
	}
}

// alertOf is the id another product gave the alert an event is, when the
// source's mapping named one: checked again for its shape here, because an
// event can reach the store by paths other than a mapping.
func alertOf(e telemetry.Event) string {
	if v := e.Raw[telemetry.AlertField]; telemetry.ValidAlertID(v) {
		return v
	}
	return ""
}
