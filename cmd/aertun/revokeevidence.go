// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/inbound"
	"github.com/aertun/aertun/internal/proof"
	"github.com/aertun/aertun/internal/revoke"
	"github.com/aertun/aertun/internal/source"
	"github.com/aertun/aertun/internal/spool"
	"github.com/aertun/aertun/internal/telemetry"
)

// What a revocation proof is weighed from.
//
// Everything is read before anything is decided, because the two questions
// cannot be asked in one pass: what the identity did depends on what it had
// opened, which any later record may show, and how far the answer can reach
// depends on how far each system has been read.
//
// Each rule here is a way a proof was once wrong, or could be, and the bench
// in stopbench_test.go holds every one of them to a stop whose truth is
// known. The error that matters is one: saying it stopped when it had not.

// act is one record of a watched identity acting, or of something that may
// be that.
type act struct {
	source, id string
	// by is who the record names, when that is not the identity itself.
	by      string
	at      time.Time
	refused bool
	// unclear is that the record does not say whether it acted.
	unclear bool
	// what is what was asked for, when it was refused for want of a
	// permission rather than of a credential, and request the one request
	// that several records are of.
	what, request string
	// sent is the delivery that brought it and what it said, and body only
	// the second, for a source that may send one again.
	sent, body string
	// signin is a console sign-in, which AWS records wherever the page was
	// served from, and aside one from before the stop by somebody seen
	// working elsewhere.
	signin, aside bool
	// others is an act about the identity and not by it.
	others bool
}

// owner is whose a key or a lasting id is. Shared is a credential it made
// for somebody else, so that using it is not telling who did.
type owner struct {
	id     string
	shared bool
}

// delivery is one message a source sent, by what it said.
type delivery struct {
	place, sent, body string
	at                time.Time
}

// revokeEvidence is what the event store and this program's log hold about
// one revocation.
type revokeEvidence struct {
	win     revoke.Window
	now     time.Time
	watched []string
	acts    []act
	// heard is, for each source, the first event's time in each stretch after
	// the grace, last the latest of all, and read is up to when its records
	// are here.
	heard map[string]map[int]time.Time
	last  map[string]time.Time
	read  map[string]time.Time
	// account is the AWS account of each source seen since the lookback,
	// and leads the accounts a session leads to, with where it was opened.
	account, leads map[string]string
	followed       []string
	// lost are the sources at which a credential was opened that nothing
	// can recognise in use.
	lost []string
	// leavesOut is what each source does not record.
	leavesOut map[string]string
	// on is whose each key and each lasting id is, others the keys of
	// sessions that are known to be somebody else's, and sessions the ones
	// they opened by the name AWS gives each.
	on       map[string]owner
	others   map[string]bool
	sessions map[string][]opening
	// passwords are the ones they had set for another IAM user, by who that
	// is, and until when one of them opened anything.
	passwords map[string][]opening
	// oldest is from when what an identity opened in AWS is known: the first
	// record held of it, or the last that was turned away and not kept.
	oldest time.Time
	// hints are what the operator can do about what is unclear, and notes
	// what they should know whatever the verdict.
	hints, notes []string
}

func (g *revokeEvidence) hint(format string, a ...any) {
	if s := fmt.Sprintf(format, a...); !slices.Contains(g.hints, s) && len(g.hints) < 8 {
		g.hints = append(g.hints, s)
	}
}

// gather reads the store once for what the identities opened and once for
// what was done as them.
func gather(root string, win revoke.Window, watched []string, events []audit.Event, now time.Time) (*revokeEvidence, error) {
	g := &revokeEvidence{win: win, now: now, watched: watched,
		heard: map[string]map[int]time.Time{}, last: map[string]time.Time{}, read: map[string]time.Time{},
		account: map[string]string{}, leads: map[string]string{}, leavesOut: map[string]string{}}
	if _, err := os.Stat(spoolDir(root)); errors.Is(err, os.ErrNotExist) {
		return g, nil
	} else if err != nil {
		return nil, err
	}
	mapped, err := mappings(root)
	if err != nil {
		return nil, err
	}
	// A file is read up to its last record and not up to the moment it was
	// imported.
	filed := map[string]bool{}
	for _, e := range events {
		if at, err := time.Parse(time.RFC3339Nano, e.At); e.Action == "collect.file" && err == nil && !at.Before(win.Revoked) {
			filed[strings.TrimPrefix(e.Resource, "/collect/")] = true
		}
	}
	sp, err := openSpool(root, spool.Options{})
	if err != nil {
		return nil, err
	}
	defer sp.Close()
	// To the end of the store, and not to a day after the period, or to now: a
	// record that came later still is still a record, and one stored while
	// this computer's clock ran ahead is here as well.
	from, to := win.Revoked.Add(-win.Lookback), time.Time{}
	wa := revoke.New(win, watched)
	if err := g.follow(sp, win.Revoked.Add(-proof.RevocationOpenedSince), to, wa); err != nil {
		return nil, err
	}
	hear := func(place string, at time.Time) {
		since := at.Sub(win.From())
		if since < 0 || !at.Before(now) {
			return
		}
		if at.After(g.last[place]) {
			g.last[place] = at
		}
		if g.heard[place] == nil {
			g.heard[place] = map[int]time.Time{}
		}
		i := int(since / win.Stretch)
		if first, ok := g.heard[place][i]; !ok || at.Before(first) {
			g.heard[place][i] = at
		}
	}
	// could is what each identity had been let do before it was revoked, and
	// couldNot what it was refused then.
	could, couldNot := map[string]bool{}, map[string]bool{}
	// reruns are jobs of a run somebody started again, whose own record does
	// not say who, and saidWho the runs whose does.
	var reruns []act
	saidWho := map[string]bool{}
	// answered are the requests whose answer is recorded.
	answered := map[string]bool{}
	var sent []delivery
	err = sp.Range(from, to, func(e telemetry.Event) error {
		// The store's copies of this program's own log are read from the
		// log itself, verified, and not counted twice.
		if e.Source == SelfSource || e.Source == AgentSource {
			return nil
		}
		if strings.HasPrefix(e.Source, "feed/") && !strings.HasPrefix(e.Raw["type"], "session-established") &&
			!strings.HasPrefix(e.Raw["type"], "session-presented") {
			// A shared signal names who it is about, and only these two say
			// that they did something: that their sessions were ended is no
			// act of theirs.
			return nil
		}
		actor := ""
		if e.Actor.Issuer != "" {
			actor = e.Actor.Issuer + ":" + e.Actor.Value
		}
		whose, acted := g.whose(wa, e, actor)
		from := place(e)
		if !proof.ValidSource(from) {
			// A source a proof cannot name. Its other events change
			// nothing; one naming a watched identity would be a use or a
			// witness left out, so it stops the proof instead.
			if acted {
				return fmt.Errorf("source %q saw %s, and a proof cannot name it: rename the "+
					"feed (lower-case letters, digits, . _ / -, at most 64 in all)", from, actor)
			}
			return nil
		}
		g.leavesOut[from] = sayable(mapped[e.Source].LeavesOut)
		if e.Actor.Issuer == "aws" {
			g.account[from] = e.Raw["recipientAccountId"]
		}
		up := e.Received.Add(-mapped[e.Source].Lateness)
		if filed[e.Source] {
			up = e.Time
		} else if e.Time.Before(up) {
			// A log running later than it usually does is here only up to
			// about the record that came, and what is from just before that
			// one may still be on its way.
			up = e.Time.Add(-mapped[e.Source].Lateness)
		}
		if up.After(g.read[from]) {
			g.read[from] = up
		}
		id := e.Raw["delivery"] + " " + e.Raw["sha256"]
		if e.Raw["sha256"] != "" {
			sent = append(sent, delivery{place: from, sent: id, body: e.Raw["sha256"], at: e.Time})
		} else {
			hear(from, e.Time)
		}
		said := became(e)
		if e.Raw["event"] != "" && e.Raw["same_act"] != "" {
			saidWho[from+" "+e.Raw["same_act"]] = true
		}
		request := ""
		if e.Raw["same_act"] != "" && e.Raw["event"] == "" {
			// A request is recorded as it comes in and again as it is
			// answered, under one id and one time.
			request = from + " " + e.Raw["same_act"] + " " + e.Time.Format(time.RFC3339Nano)
			answered[request] = answered[request] || said != wasNotSaid
		}
		if id, ok := wa.Watched("github:" + e.Raw["follows"]); ok && e.Raw["rerun"] != "" && !acted && !e.Time.Before(win.From()) {
			reruns = append(reruns, act{source: from, id: id, at: e.Time, unclear: true, sent: e.Raw["rerun"], body: e.Raw["rerun"]})
			return nil
		}
		if role, ok := wa.Watched("aws:" + e.Raw["made_role"]); ok && !acted && said == wasLetIn && !e.Time.Before(win.From()) {
			// Somebody else is still being given the role that was stopped.
			g.acts = append(g.acts, act{source: from, id: role, at: e.Time, unclear: true, others: true})
			g.hint("%s was given out again at %s to %s: stop whoever it is given to, or its trust policy",
				role, e.Time.Format(time.RFC3339), cmp.Or(actor, "somebody"))
		}
		if !acted && said != wasNobody {
			if o, ok := g.sameSession(e); ok && e.Time.Before(win.From()) {
				g.followed = append(g.followed, from)
			} else if ok {
				g.acts = append(g.acts, act{source: from, id: o.id, by: actor, at: e.Time, unclear: true})
				g.hint("%s, a session of the name %s had opened, was at work at %s with a key nothing here saw "+
					"being given out: it may be the same session taken to the console", actor, o.id, e.Time.Format(time.RFC3339))
			}
			g.samePerson(e, actor)
		}
		if !acted || said == wasNobody {
			return nil
		}
		at := e.Time
		began := e.Raw["acted_at"]
		if e.Raw["action"] == runEnded {
			began = e.Raw["started_at"]
		}
		if t, err := time.Parse(time.RFC3339, began); err == nil {
			at = t
		}
		if whose.shared {
			// The credential of somebody else that it made: their own work
			// before the stop, and nobody's to name after it. One refused
			// for want of a permission works.
			if said == wasRefused {
				return nil
			}
			if at.Before(win.From()) {
				// Where it was at work has to have been heard since.
				g.followed = append(g.followed, from)
				return nil
			}
			said = wasNotSaid
			g.hint("key %s, which %s had made for %s, is still in use: replace it, and ask again for the time after",
				e.Raw["key_id"], whose.id, actor)
		}
		if t, err := time.Parse(time.RFC3339, e.Raw["said_at"]); err == nil && t.Before(win.From()) && !at.Before(win.From()) {
			// Sent again long after: it says itself that it happened before.
			said = wasNotSaid
		}
		a := act{source: from, id: whose.id, at: at, request: request, refused: said == wasRefused || said == wasDenied, unclear: said == wasNotSaid,
			sent: id, body: e.Raw["sha256"], signin: e.Actor.Issuer == "aws" && e.Message == "ConsoleLogin"}
		if !revoke.Same(actor, whose.id) && revoke.Principal(actor) != whose.id {
			a.by = actor
		}
		if s := e.Raw["same_act"]; s != "" {
			a.sent = s
		}
		if e.Actor.Issuer == "aws" && e.Raw["eventName"] == "" {
			// A mapping of the operator's own that keeps too little to know a
			// session being opened.
			g.lost = append(g.lost, from)
			g.hint("the mapping %s keeps no eventName, so sessions opened there cannot be followed: use aws/cloudtrail", e.Source)
		}
		// The same thing asked of the same place by the same caller: a rule
		// that bars a region or a namespace refuses there what is let in
		// everywhere else, and a session may do less than whoever opened it.
		what := strings.Join([]string{caller(e, whose.id), from, e.Target.Value, e.Message, e.Raw["request"]}, " ")
		switch before := at.Before(win.Revoked); {
		case said == wasDenied:
			a.what = what
			if e.Raw["request"] == "" {
				// What was asked for was not kept, so nothing is the same.
				a.refused, a.unclear = false, true
			}
			couldNot[what] = couldNot[what] || before
		case said == wasLetIn && before:
			could[what] = true
		}
		if said == wasNotSaid && !whose.shared && !at.Before(win.From()) && e.Class == telemetry.ClassAuthentication {
			g.hint("%s records a sign-in as %s that failed at %s and does not say it was because the account is "+
				"stopped: check there that it is", e.Source, whose.id, at.Format(time.RFC3339))
		}
		g.acts = append(g.acts, a)
		return nil
	})
	if err != nil {
		return nil, err
	}
	g.acts = slices.DeleteFunc(g.acts, func(a act) bool { return a.unclear && a.request != "" && answered[a.request] })
	// Being refused something it could do before shows the revocation
	// holding. Being refused something it never could shows a credential
	// that still signs in.
	for i, a := range g.acts {
		if a.what != "" && (!could[a.what] || couldNot[a.what]) {
			g.acts[i].refused, g.acts[i].unclear = false, true
			if !a.at.Before(win.From()) {
				g.hint("%s was refused at %s something it is not known to have been let do before, as a credential "+
					"that still works is: delete or turn off the credential itself", a.id, a.at.Format(time.RFC3339))
			}
		}
	}
	for _, a := range reruns {
		if !saidWho[a.source+" "+a.sent] {
			g.acts = append(g.acts, a)
			g.hint("a job of %s in %s was started again and nothing says by whom: set the webhook to send workflow runs too",
				a.sent, a.source)
		}
	}
	g.sentAgain(sent, hear)
	g.signedIn()
	for account, from := range g.leads {
		n := len(g.followed)
		for place, of := range g.account {
			if of == account {
				g.followed = append(g.followed, place)
			}
		}
		if len(g.followed) == n {
			g.lost = append(g.lost, from)
			g.hint("it opened a session in AWS account %s, whose log is not collected here", account)
		}
	}
	slices.Sort(g.followed)
	g.followed = slices.Compact(g.followed)
	return g, nil
}

// caller is who asked, as far as what they may do goes. An IAM user's keys
// may all do the same, and the sessions made from them less. A role's
// sessions may each have been given less than the role has, except the ones
// IAM Identity Center opens, which go by the person's name.
func caller(e telemetry.Event, whose string) string {
	who, key := strings.ToLower(e.Actor.Value), e.Raw["key_id"]
	switch {
	case e.Actor.Issuer != "aws":
		return whose
	case strings.HasPrefix(e.Raw["user_id"], "AIDA") || strings.Contains(who, ":user/"):
		return whose + " " + key[:min(len(key), 4)]
	case strings.Contains(who, ":assumed-role/awsreservedsso_"):
		return who
	}
	return who + " " + key
}

// sentAgain settles what was delivered more than once. A delivery sent again
// is the first one, and not a second act. The same words under another
// delivery's name are not something that happened twice, since what GitHub
// signs is the words and not the name: they show neither the identity at work
// nor the source still sending.
func (g *revokeEvidence) sentAgain(sent []delivery, hear func(string, time.Time)) {
	slices.SortStableFunc(sent, func(a, b delivery) int { return a.at.Compare(b.at) })
	first := map[string]string{}
	for _, d := range sent {
		if _, again := first[d.place+" "+d.body]; !again {
			first[d.place+" "+d.body] = d.sent
			hear(d.place, d.at)
		}
	}
	slices.SortStableFunc(g.acts, func(a, b act) int { return a.at.Compare(b.at) })
	seen := map[string]bool{}
	g.acts = slices.DeleteFunc(g.acts, func(a act) bool {
		k := a.source + " " + a.sent
		again := a.body != "" && seen[k]
		seen[k] = true
		return again
	})
	for i, a := range g.acts {
		if by := first[a.source+" "+a.body]; a.body != "" && by != a.sent && strings.HasSuffix(a.sent, a.body) {
			g.acts[i].refused, g.acts[i].unclear = false, true
		}
	}
}

// signedIn sets a console sign-in from before the stop aside as a sign of
// where the identity worked, when it was seen working anywhere else: AWS
// records it in the region that served the page, which may be one nobody
// uses, and whose silence since would then never be explained. The proof says
// it was. One since the stop is an act like any other.
func (g *revokeEvidence) signedIn() {
	worked := map[string]bool{}
	for _, a := range g.acts {
		if !a.signin && a.at.Before(g.win.From()) {
			worked[a.id+" "+g.account[a.source]] = true
		}
	}
	for i, a := range g.acts {
		g.acts[i].aside = a.signin && a.at.Before(g.win.Revoked) && worked[a.id+" "+g.account[a.source]]
	}
}

// sameSession is the identity that had opened a session of the name an act is
// recorded under, when the key it was done with is one nothing here saw being
// given out. A session taken to the console works there with keys of its own,
// under the same name, for as long as the session lasts.
func (g *revokeEvidence) sameSession(e telemetry.Event) (owner, bool) {
	if e.Actor.Issuer != "aws" || g.others[e.Raw["key_id"]] {
		return owner{}, false
	}
	// Switching role is recorded under the new one's name.
	for _, o := range append(g.sessions[strings.ToLower(e.Raw["switched_from"])], g.sessions[strings.ToLower(e.Actor.Value)]...) {
		if !e.Time.Before(o.at) && e.Time.Before(o.at.Add(longestSession)) {
			return owner{id: o.by}, true
		}
	}
	return owner{}, false
}

// maker is whose a credential is that was handed out: an identity's that is
// watched, or that of somebody working with what one had made or left open.
func (g *revokeEvidence) maker(wa *revoke.Watch, e telemetry.Event, by string) (owner, bool) {
	if o, ok := g.whose(wa, e, by); ok {
		return o, true
	}
	if o, ok := g.sameSession(e); ok {
		return owner{id: o.id, shared: true}, true
	}
	// At work in the console, as a user whose password it had set.
	if key := e.Raw["key_id"]; e.Actor.Issuer == "aws" && !strings.HasPrefix(key, "AKIA") && !g.others[key] {
		user := e.Raw["recipientAccountId"] + "/" + userName(cmp.Or(e.Raw["switched_from"], e.Actor.Value))
		for _, p := range g.passwords[user] {
			if !e.Time.Before(p.at) && (p.until.IsZero() || e.Time.Before(p.until)) {
				return owner{id: p.by, shared: true}, true
			}
		}
	}
	return owner{}, false
}

// userName is the name of an IAM user's ARN, and nothing for anybody else's.
func userName(arn string) string {
	_, name, ok := strings.Cut(strings.ToLower(arn), ":user/")
	if !ok {
		return ""
	}
	return name[strings.LastIndex(name, "/")+1:]
}

// samePerson says when somebody whose one IAM Identity Center session is
// watched was at work since with another of their permission sets, which is
// another role with their name on it.
func (g *revokeEvidence) samePerson(e telemetry.Event, actor string) {
	role, who, ok := ssoSession(actor)
	if !ok || e.Time.Before(g.win.From()) {
		return
	}
	for _, id := range g.watched {
		if r, w, ok := ssoSession(id); ok && w == who && r != role {
			// Taking one role from somebody is no reason to doubt that it
			// is gone, and stopping the person is not shown by it.
			if s := "the same person has been at work since as " + actor + ", which this does not cover: name that " +
				"too, if it is the person who was stopped"; !slices.Contains(g.notes, s) {
				g.notes = append(g.notes, s)
			}
		}
	}
}

// ssoSession is the role and the person of an IAM Identity Center session.
func ssoSession(id string) (role, who string, ok bool) {
	at, who, ok := strings.Cut(strings.ToLower(id), ":assumed-role/awsreservedsso_")
	if !ok {
		return "", "", false
	}
	role, who, ok = strings.Cut(who, "/")
	return at + role, who, ok
}

// whose is the watched identity an event is an act of: by its name, by the
// app it came through, by the key it was done with, or by an id that outlasts
// a name.
func (g *revokeEvidence) whose(wa *revoke.Watch, e telemetry.Event, actor string) (owner, bool) {
	if id, ok := wa.Watched(actor); ok {
		return owner{id: id}, true
	}
	if from := e.Raw["switched_from"]; from != "" {
		// Switching role in the console is recorded as the role.
		if id, ok := wa.Watched("aws:" + from); ok {
			return owner{id: id}, true
		}
	}
	if via := e.Raw["via"]; via != "" {
		if id, ok := wa.Watched("github:" + via); ok {
			return owner{id: id}, true
		}
	}
	// What it is comes before what it used: a key it made for itself is its
	// own, whatever it is called now.
	for _, k := range append(lasting(e), e.Raw["key_id"]) {
		if o, ok := g.on[k]; ok && k != "" {
			return o, true
		}
	}
	return owner{}, false
}

// sayable is what a source leaves out, in the characters a proof's words are
// made of: an installed mapping may say it in any.
func sayable(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" ,.'()-", r) {
			return r
		}
		return ' '
	}, s)
	return s[:min(len(s), 200)]
}

// ownLog adds what this program's own log shows of an agent: every call the
// agent interface answered for it and every token it exchanged passed the
// gate that wrote it.
func (g *revokeEvidence) ownLog(events []audit.Event, name string) {
	for _, e := range events {
		call := e.Action == "mcp.call" && e.Detail["agent"] == name
		beside := besideIt[e.Action] && e.Detail["agent"] == name
		if !call && !beside && (e.Principal != name || e.Kind != audit.KindAI) {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, e.At)
		if err != nil {
			continue
		}
		// A call that passed the gate and then failed was let in; a token
		// exchange that failed gave out nothing.
		refused := e.Outcome == audit.Denied || !call && e.Outcome != audit.Success
		from := SelfSource
		if beside {
			from = guardSource
		}
		// A call one of the proxy's rules denied is no sign of the stop.
		g.acts = append(g.acts, act{source: from, id: "aertun:" + name, at: at,
			refused: refused && !beside, unclear: refused && beside})
	}
}

// unseen refuses an identity the operator named that nothing had seen act
// before it was stopped, when others were: it is a spelling to correct or a
// name to leave out, and a proof that carried it would be read as covering
// it. One seen acting since, or in doubt, is not left out: that is what the
// proof then says.
func (g *revokeEvidence) unseen(named []string) error {
	saw := map[string]bool{}
	for _, a := range g.acts {
		if !a.others && !a.aside && (g.before(a) || !a.refused && !a.at.Before(g.win.From())) {
			saw[a.id] = true
		}
	}
	for _, id := range named {
		if len(saw) > 0 && !saw[id] {
			return fmt.Errorf("nothing here had seen %s act in the %s before the revocation, so "+
				"a proof naming it would say nothing of it: check how the connector writes it, look "+
				"further back (--lookback), or leave it out", id, g.win.Lookback)
		}
	}
	return nil
}

// before reports whether an act is one that shows its source would have seen
// the identity: in the lookback or in the grace.
func (g *revokeEvidence) before(a act) bool {
	return a.at.Before(g.win.From()) && !a.at.Before(g.win.Revoked.Add(-g.win.Lookback)) &&
		(!a.refused || a.at.Before(g.win.Revoked))
}

// witnesses are the sources that saw an identity act before the grace ended
// and are not its own account of itself, and the ones a session it had
// opened leads to.
func (g *revokeEvidence) witnesses() []string {
	out := slices.Clone(g.followed)
	for _, a := range g.acts {
		if g.before(a) && !a.aside && a.source != otelSource && a.source != SelfSource && a.source != guardSource &&
			!slices.Contains(out, a.source) {
			out = append(out, a.source)
		}
	}
	return out
}

// end is where the period ends when the operator does not say: where the
// records do. until is now, less how late the identities' systems deliver;
// a system read a while ago ends it sooner, unless it has gone quiet for
// longer than a stretch, which is a silence for the proof to show and not
// one to stop short of. A use already here after that is not left out for
// being recent: the period then runs to now.
func (g *revokeEvidence) end(until time.Time) time.Time {
	for _, s := range g.witnesses() {
		if up := g.read[s]; up.Before(until) && until.Sub(up) <= g.win.Stretch {
			until = up
		}
	}
	if _, ok := g.after(until); ok {
		return g.now
	}
	return until
}

// after is the first use at or after a time.
func (g *revokeEvidence) after(t time.Time) (time.Time, bool) {
	var first time.Time
	for _, a := range g.acts {
		if !a.refused && !a.unclear && !a.at.Before(t) && (first.IsZero() || a.at.Before(first)) {
			first = a.at
		}
	}
	return first, !first.IsZero()
}

// weigh is what each source showed over the period, and every use.
func (g *revokeEvidence) weigh(root string, win revoke.Window, events []audit.Event, agent bool) ([]proof.RevocationSource,
	[]proof.RevocationUse, time.Time, error) {

	wa := revoke.New(win, g.watched)
	// The agents' own telemetry is their word about themselves.
	wa.Account(otelSource)
	wa.Account(guardSource)
	if agent {
		wa.Complete(SelfSource)
	}
	for _, a := range g.acts {
		switch {
		case a.aside:
			if g.before(a) {
				wa.SignIn(a.source)
			}
		case a.unclear && !a.at.Before(win.From()), !a.refused && !a.at.Before(g.now):
			// Whether it was let in is not said, up to now and not only to
			// the end of the period, or it is dated after now by a clock
			// that runs ahead.
			wa.Unclear(a.source, 1)
		default:
			wa.EventBy(a.source, a.id, a.by, a.at, a.refused)
		}
	}
	for s, stretches := range g.heard {
		for _, at := range stretches {
			wa.Event(s, "", at, false)
		}
	}
	for _, s := range g.witnesses() {
		if g.read[s].Before(win.Until) && len(g.usesSince(win)) == 0 {
			wa.Behind(s)
		}
	}
	for s, what := range g.leavesOut {
		wa.LeavesOut(s, what)
	}
	for _, s := range g.lost {
		wa.Unfollowed(s, 1)
	}
	for _, s := range g.followed {
		wa.Followed(s)
	}
	if err := g.unread(root, win, events, wa); err != nil {
		return nil, nil, time.Time{}, err
	}
	sources, uses := wa.Result()
	return sources, uses, wa.InGrace(), nil
}

func (g *revokeEvidence) usesSince(win revoke.Window) []act {
	var out []act
	for _, a := range g.acts {
		if !a.refused && !a.unclear && !a.at.Before(win.From()) && a.at.Before(win.Until) {
			out = append(out, a)
		}
	}
	return out
}

// What a record says became of an act.
type outcome int

const (
	// wasLetIn is an act that was let in, whatever became of it: a call that
	// failed for its own reasons was made with a credential that works.
	wasLetIn outcome = iota
	// wasRefused is the credential itself being turned away.
	wasRefused
	// wasDenied is a credential that is good asking for what it may not have.
	wasDenied
	// wasNotSaid is a record that leaves it open.
	wasNotSaid
	// wasNobody is somebody failing to sign in under a name they typed, which
	// anybody can do and which shows nothing of the identity.
	wasNobody
)

// became is what a record says became of an act. Only what a source is known
// to write for a credential that is stopped is taken for that, and only what
// it is known to write for a wrong password for nobody: every other failure
// is left open, because a second factor refused, or a rule that bars a place,
// comes after a first factor that still works.
func became(e telemetry.Event) outcome {
	code := strings.ToLower(e.Raw["errorCode"])
	holds := func(in []string) bool {
		return slices.ContainsFunc(in, func(no string) bool { return strings.Contains(code, no) })
	}
	switch {
	case e.Actor.Issuer == "aws" && e.Message == "ConsoleLogin":
		// AWS gives a failed sign-in no error code.
		switch {
		case strings.EqualFold(e.Raw["signin"], "Failure") || code != "":
			return wasNobody
		case e.Raw["signin"] == "":
			return wasNotSaid
		}
		return wasLetIn
	case e.Disposition == telemetry.DispositionBlocked,
		// A request recorded as it came in, before it was answered.
		e.Actor.Issuer == "kubernetes" && e.Raw["code"] == "",
		// Okta asking for more of whoever typed the name.
		e.Actor.Issuer == "okta" && e.Raw["result"] != "" && !slices.Contains(oktaSays, strings.ToUpper(e.Raw["result"])),
		setOff(e):
		return wasNotSaid
	case e.Raw["action"] == runEnded && (e.Raw["started_at"] == "" || e.Raw["run_attempt"] != "1"),
		e.Raw["action"] == "workflows.prepared_workflow_job":
		// GitHub's audit log names whoever began a run beside each thing the
		// run does. What they did is begin it, and starting one again has a
		// record of its own.
		return wasNobody
	case e.Disposition != telemetry.DispositionFailed:
		return wasLetIn
	case e.Actor.Issuer == "entra" && e.Class == telemetry.ClassAuthentication:
		switch {
		case slices.Contains(entraStopped, code):
			return wasRefused
		case slices.Contains(entraStranger, code):
			return wasNobody
		}
		return wasNotSaid
	case e.Actor.Issuer == "okta" && e.Raw["eventType"] == "user.session.start" && e.Raw["reason"] == "INVALID_CREDENTIALS":
		// A second factor that failed has a record of its own.
		return wasNobody
	case e.Class == telemetry.ClassAuthentication:
		return wasNotSaid
	case code != "":
		switch {
		case holds(awsDenied):
			return wasDenied
		case holds(awsStopped):
			return wasRefused
		}
		return wasLetIn
	case e.Raw["code"] == "401":
		return wasRefused
	case e.Raw["code"] == "403":
		return wasDenied
	case e.Raw["code"] != "":
		return wasLetIn
	}
	return wasNotSaid
}

// Entra's codes for an account that is disabled or whose grant or session was
// revoked, and for one somebody only typed the name of: a wrong password, a
// lock after many of them, no such user.
var (
	entraStopped  = []string{"50057", "50133", "50173", "70008", "700082"}
	entraStranger = []string{"50034", "50053", "50126"}
)

// runEnded and runBegan are what GitHub's audit log calls a run's two ends.
const (
	runBegan = "workflows.created_workflow_run"
	runEnded = "workflows.completed_workflow_run"
)

// setOff reports whether a record is of a run that another one's end set off,
// in the name of whoever began the first, which may have been long before.
func setOff(e telemetry.Event) bool {
	_, attempt, _ := strings.Cut(e.Raw["same_act"], " attempt ")
	return e.Raw["trigger"] == "workflow_run" && (e.Raw["event"] != "" && (attempt == "" || attempt == "1") ||
		e.Raw["action"] == runBegan || e.Raw["action"] == runEnded)
}

// oktaSays are the results that say whether somebody was let in.
var oktaSays = []string{"SUCCESS", "ALLOW", "FAILURE", "DENY"}

// What an AWS error code holds, in any service's spelling, when the caller
// was known and turned away, and when the credential was. Of 300 errors in
// one published trail, 60 were one of these; the rest came from calls that
// were let in.
var (
	awsDenied  = []string{"accessdenied", "unauthorized", "notauthorized", "authorizationerror", "forbidden"}
	awsStopped = []string{"expiredtoken", "invalidclienttokenid", "unrecognizedclient", "authfailure", "invalidaccesskeyid"}
)

// openers are the AWS calls that hand out a credential, and whether it ends
// by itself.
//
// Taking away an identity's credential does not end what was opened with it.
// An AWS key that was deleted leaves every session made from it running for
// up to a day and a half, and a key it made for another user works until
// somebody finds it. CloudTrail records each being made, with the id of the
// key it handed out, and records that id again beside every act done with
// it, which joins the two without a guess. A password or a service's own
// credential set for another user leaves no such trace, and neither does a
// deploy key made on GitHub, which belongs to the repository and outlives
// whoever made it. One of those not taken back is lost.
var openers = map[string]bool{
	"AssumeRole": true, "AssumeRoot": true, "GetFederationToken": true, "GetSessionToken": true, "SwitchRole": true,
	"GetRoleCredentials": true, "Federate": true,
	"CreateAccessKey": false, "UpdateAccessKey": false, "CreateLoginProfile": false, "UpdateLoginProfile": false,
	"CreateServiceSpecificCredential": false, "ResetServiceSpecificCredential": false, "UpdateServiceSpecificCredential": false,
	"UploadSSHPublicKey": false, "UpdateSSHPublicKey": false,
	"UploadSigningCertificate": false, "UpdateSigningCertificate": false,
}

// takesBack are the calls that end a credential somebody was given.
var takesBack = []string{"DeleteUser", "DeleteLoginProfile", "UpdateLoginProfile", "DeleteServiceSpecificCredential",
	"ResetServiceSpecificCredential", "DeleteSSHPublicKey", "DeleteSigningCertificate"}

// credentialIDs are where a record names a service credential, an SSH key or
// a certificate, which no record of its use does.
var credentialIDs = []string{"made_service_id", "made_ssh_id", "made_cert_id", "named_service_id", "named_ssh_id", "named_cert_id"}

// guardSource is what an agent did past the coding-agent hook and the MCP
// proxy. An agent can be started without either, so their silence shows
// nothing, and what they saw since the stop refutes.
const guardSource = "aertun/guard"

var besideIt = map[string]bool{"hook.guarded": true, "proxy.call": true}

// longestSession is the longest an AWS session lasts: a federated user's.
// signedInFor is the longest a sign-in to the console does, whatever becomes
// of the password it was made with, and a session of IAM Identity Center or a
// token Google gives for a service account.
const (
	longestSession = 36 * time.Hour
	signedInFor    = 12 * time.Hour
)

// lasts is how long what a call hands out works, and zero when it does not
// end by itself.
func lasts(name string) time.Duration {
	switch {
	case name == "GetRoleCredentials" || name == "Federate" || name == "SwitchRole" || name == gcpToken:
		return signedInFor
	case openers[name]:
		return longestSession
	}
	return 0
}

// gcpToken is any of the calls that get a token of a service account.
const gcpToken = "a token for a service account"

// lying reads a record of a credential that lies about under a name of its
// own, which no record of its use carries: a deploy key, a service account's
// key or token, a certificate. what says what it is, id is what the record
// that deletes it names it by, if any does, and gone is that this is that one.
func lying(e telemetry.Event) (what, id string, gone, ok bool) {
	action, did := e.Raw["action"], strings.ToLower(e.Message)
	switch {
	case e.Disposition == telemetry.DispositionFailed:
	case e.Actor.Issuer == "github" && e.Raw["deploy_key"] != "":
		id = e.Raw["deploy_key"]
		return "deploy key " + id + " for " + cmp.Or(e.Raw["repo"], "a repository"), "deploy key " + id, action == "deleted", true
	case e.Actor.Issuer == "github" && (action == "public_key.create" || action == "public_key.delete"):
		if e.Raw["repo"] == "" && strings.EqualFold(e.Raw["user"], e.Actor.Value) {
			break // a key of its own, whose use is recorded as its own
		}
		if f := e.Raw["fingerprint"]; f != "" {
			id = "public key " + f
		}
		return "a deploy key for " + cmp.Or(e.Raw["repo"], "a repository"), id, action == "public_key.delete", true
	case e.Actor.Issuer == "gcp" && strings.HasSuffix(did, "serviceaccountkey"):
		if _, key, ok := strings.Cut(cmp.Or(e.Raw["made_name"], e.Target.Value), "/keys/"); ok {
			id = "service account key " + key
		}
		return "a key for " + cmp.Or(e.Target.Value, "a service account"), id, strings.HasSuffix(did, "deleteserviceaccountkey"),
			!strings.HasSuffix(did, "getserviceaccountkey") && !strings.HasSuffix(did, "disableserviceaccountkey")
	case e.Actor.Issuer == "gcp" && slices.ContainsFunc([]string{"generateaccesstoken", "generateidtoken", "signjwt", "signblob"},
		func(call string) bool { return strings.HasSuffix(did, call) }):
		return gcpToken, "", false, true
	case e.Actor.Issuer == "kubernetes" && e.Raw["resource"] == "serviceaccounts":
		id = "service account " + e.Raw["namespace"] + "/" + e.Raw["name"]
		// Which part of it was asked for was not kept before 0.2.2.
		made := did == "create" && (e.Raw["subresource"] == "token" || e.Raw["request"] == "")
		return "a token for " + id, id, did == "delete", made || did == "delete"
	case e.Actor.Issuer == "kubernetes" && e.Raw["resource"] == "certificatesigningrequests" && did == "create":
		return "a certificate it asked for", "", false, true
	}
	return "", "", false, false
}

// opening is one credential being handed out.
type opening struct {
	who   telemetry.Event
	by    string
	name  string
	key   string
	place string
	// account is the one a session was opened in, when it is another than
	// the one the record is from.
	account string
	// user is the IAM user it is for, with its account, when it is another
	// than whoever made it.
	user string
	// credential is one of credentialIDs, and what and lies say what lying
	// found.
	credential, what, lies string
	// session is the name AWS gives the session it opened.
	session string
	at      time.Time
	// until is when a password somebody had was no use any more.
	until time.Time
}

// lasting are the ids an actor keeps when its name is changed: an IAM user's,
// a GitHub account's or an app's own. Without them, a stopped identity that
// was renamed is one nobody has heard of. A role cannot be renamed, and
// another account's log names it by its id alone: the role's, and then this
// one session's.
func lasting(e telemetry.Event) []string {
	var out []string
	switch id := e.Raw["user_id"]; {
	case e.Actor.Issuer == "aws" && strings.HasPrefix(id, "AIDA"):
		out = append(out, "aws id "+id)
	case e.Actor.Issuer == "aws" && strings.HasPrefix(id, "AROA"):
		role, _, _ := strings.Cut(id, ":")
		out = append(out, "aws id "+id, "aws id "+role)
	case e.Actor.Issuer == "github":
		if n := e.Raw["actor_id"]; n != "" {
			out = append(out, "github id "+n)
		}
		if n := e.Raw["app_id"]; n != "" {
			out = append(out, "github app "+n)
		}
	}
	return out
}

// follow finds every key the watched identities opened, and the ones opened
// with those, each with the identity it goes back to, and every lasting id of
// theirs. One that could not be recognised in use is lost. It reads ninety
// days back whatever the lookback, because a key outlives the quiet that
// follows making it.
func (g *revokeEvidence) follow(sp *spool.Spool, from, to time.Time, wa *revoke.Watch) error {
	g.on, g.others, g.sessions, g.passwords = map[string]owner{}, map[string]bool{}, map[string][]opening{}, map[string][]opening{}
	// undone are the credentials taken back, revived the ones turned on
	// again, and renamed the IAM users given another name.
	var opened, undone, revived, renamed []opening
	deleted := map[string]time.Time{}
	lastingID := map[string]bool{}
	err := sp.Range(from, to, func(e telemetry.Event) error {
		by := e.Actor.Issuer + ":" + e.Actor.Value
		if strings.HasPrefix(e.Source, "aws/") && (g.oldest.IsZero() || e.Time.Before(g.oldest)) {
			g.oldest = e.Time
		}
		if id, ok := wa.Watched(by); ok {
			ids := lasting(e)
			lastingID[id] = lastingID[id] || len(ids) > 0
			if len(ids) == 2 && e.Actor.Issuer == "aws" && !strings.Contains(id, ":role/") {
				// One person's session of a role they share is not the role.
				ids = ids[:1]
			}
			for _, k := range ids {
				g.on[k] = owner{id: id}
			}
		}
		if what, id, gone, ok := lying(e); ok {
			if !gone {
				opened = append(opened, opening{who: e, by: by, name: what, what: what, lies: id, place: place(e), at: e.Time})
			} else if at, ok := deleted[id]; id != "" && (!ok || e.Time.Before(at)) {
				deleted[id] = e.Time
			}
			return nil
		}
		if e.Actor.Issuer != "aws" || e.Disposition == telemetry.DispositionFailed {
			return nil
		}
		account := e.Raw["recipientAccountId"]
		o := opening{who: e, by: by, name: e.Raw["eventName"], place: place(e), at: e.Time,
			key:     cmp.Or(e.Raw["made_session"], e.Raw["made_key"]),
			session: strings.ToLower(cmp.Or(e.Raw["made_role"], e.Raw["made_federated"]))}
		for _, k := range credentialIDs {
			o.credential = cmp.Or(o.credential, e.Raw[k])
		}
		_, opens := openers[o.name]
		on := strings.EqualFold(e.Raw["set_status"], "Active")
		if opens && strings.HasPrefix(o.name, "Update") && o.name != "UpdateLoginProfile" {
			// Turned on again is as good as made, and turned off is taken
			// back. What was asked for was not kept before 0.2.2, and may
			// have been either.
			if !on && e.Raw["set_status"] != "" {
				undone = append(undone, o)
				return nil
			}
			revived = append(revived, o)
			if o.name == "UpdateAccessKey" {
				o.key = e.Raw["named_key"]
			}
		}
		if from := e.Raw["switched_from"]; o.name == "SwitchRole" && from != "" {
			// The role's name is the session's from here on.
			o.by, o.session = "aws:"+from, strings.ToLower(e.Actor.Value)
			if f := strings.Split(from, ":"); len(f) == 6 && f[4] != account {
				o.account = account
			}
		}
		self := userName(e.Actor.Value)
		target := cmp.Or(strings.ToLower(e.Raw["made_for"]), self)
		if target != self || e.Raw["request"] == "" {
			// A record from before what was asked was kept does not say whose
			// it was.
			o.user = account + "/" + cmp.Or(target, "unknown")
		}
		if o.name == "UpdateUser" {
			renamed = append(renamed, opening{user: account + "/" + strings.ToLower(e.Raw["made_for"]), place: o.place, at: o.at})
		}
		if slices.Contains(takesBack, o.name) {
			back := o
			back.user = account + "/" + target
			undone = append(undone, back)
		}
		if o.key == "" && !opens || !openers[o.name] && o.key == "" && o.user == "" {
			return nil
		}
		if f := strings.Split(cmp.Or(e.Raw["made_role"], e.Raw["asked_role"]), ":"); len(f) == 6 && f[4] != account {
			o.account = f[4]
		}
		if in := e.Raw["made_in"]; in != "" {
			if f := strings.Split(in, ":"); len(f) == 6 {
				in = f[4]
			}
			if in != account {
				o.account = in
			}
		}
		opened = append(opened, o)
		return nil
	})
	if err != nil {
		return err
	}
	for _, o := range opened {
		if o.key != "" {
			g.others[o.key] = true
		}
	}
	// A session may open another, and the records come in any order.
	made := make([]owner, len(opened))
	for grew := true; grew; {
		grew = false
		for i, o := range opened {
			if made[i].id != "" {
				continue
			}
			whose, ok := g.maker(wa, o.who, o.by)
			if !ok {
				continue
			}
			made[i], grew = whose, true
			if o.session != "" {
				g.sessions[o.session] = append(g.sessions[o.session], opening{by: whose.id, at: o.at})
			}
			if strings.HasSuffix(o.name, "LoginProfile") && o.user != "" {
				p := opening{by: whose.id, at: o.at}
				for _, u := range undone {
					if end := u.at.Add(signedInFor); u.user == o.user && u.at.After(o.at) && (p.until.IsZero() || end.Before(p.until)) &&
						(u.name == "DeleteUser" || strings.HasSuffix(u.name, "LoginProfile")) {
						p.until = end
					}
				}
				g.passwords[o.user] = append(g.passwords[o.user], p)
			}
			if _, known := g.on[o.key]; o.key != "" && !known {
				whose.shared = whose.shared || !openers[o.name] && o.who.Raw["made_session"] == ""
				g.on[o.key] = whose
				delete(g.others, o.key)
			}
		}
	}
	for i, o := range opened {
		whose, ends := made[i], lasts(o.name)
		over := ends > 0 && o.at.Add(ends).Before(g.win.From())
		if o.name == "SwitchRole" && o.who.Raw["switched_from"] == "" && !over && proof.ValidSource(o.place) &&
			slices.ContainsFunc(g.watched, func(id string) bool { return strings.HasPrefix(id, "aws:") }) {
			g.lost = append(g.lost, o.place)
			g.hint("somebody switched to %s in the console at %s, and the record, which an earlier version stored, does "+
				"not say who: ask about the time from twelve hours after", o.by, o.at.Format(time.RFC3339))
			continue
		}
		if whose.id == "" || over || !proof.ValidSource(o.place) {
			continue
		}
		if at, gone := deleted[o.lies]; o.lies != "" && gone && at.Before(g.win.From()) {
			continue
		}
		if o.account != "" {
			g.leads[o.account] = o.place
		}
		if o.key != "" || o.session != "" || slices.ContainsFunc(undone, func(u opening) bool {
			_, own := g.maker(wa, u.who, u.by)
			return g.takenBack(o, u, own) && !slices.ContainsFunc(revived, func(r opening) bool {
				return r.credential != "" && r.credential == u.credential && r.at.After(u.at)
			})
		}) {
			continue
		}
		g.lost = append(g.lost, o.place)
		switch {
		case ends > 0:
			g.hint("%s had opened something at %s that nothing here can recognise in use (%s). It ends by itself by %s: "+
				"ask about the time after that", whose.id, o.at.Format(time.RFC3339), o.name, o.at.Add(ends).Format(time.RFC3339))
		case o.what != "":
			g.hint("%s had made %s: delete it, and ask again for the time after", whose.id, o.what)
		case strings.HasSuffix(o.name, "LoginProfile"):
			g.hint("%s had set the password of %s: reset it, and ask again for the time from twelve hours "+
				"after, when every sign-in made with it has ended", whose.id, o.user)
		default:
			g.hint("%s had called %s for %s: delete what it made, and ask again for the time after",
				whose.id, o.name, o.user)
		}
	}
	// A user is known under a new name by their lasting id, which records
	// from before 0.2.2 do not carry.
	for _, id := range g.watched {
		f := strings.Split(id, ":")
		if len(f) != 7 || userName(id) == "" || lastingID[id] {
			continue
		}
		for _, r := range renamed {
			if account, name, _ := strings.Cut(r.user, "/"); account == f[5] && (name == "" || name == userName(id)) && proof.ValidSource(r.place) {
				g.lost = append(g.lost, r.place)
				g.hint("%s may have been given another name at %s, and no record here says which user it is by an id "+
					"that lasts: name the new one too", id, r.at.Format(time.RFC3339))
			}
		}
	}
	return nil
}

// takenBack reports whether a credential that was set for another user was
// taken back before the period, by u. own is that the identity, or somebody
// using what it had made, did u: a password it changed again is still its.
func (g *revokeEvidence) takenBack(o, u opening, own bool) bool {
	if o.user == "" || !u.at.After(o.at) || !u.at.Before(g.win.From()) {
		return false
	}
	switch {
	case u.name == "DeleteUser":
		return u.user == o.user
	case strings.HasSuffix(o.name, "LoginProfile"):
		return u.user == o.user && u.at.Add(signedInFor).Before(g.win.From()) &&
			(u.name == "DeleteLoginProfile" || u.name == "UpdateLoginProfile" && !own)
	}
	return o.credential != "" && u.credential == o.credential && (!own || u.name != "ResetServiceSpecificCredential")
}

// unread marks on the watch every record the identities' own systems sent in
// the period that no mapping could read and that names one of them, or a key
// it had opened, or that was not kept to ask.
func (g *revokeEvidence) unread(root string, win revoke.Window, events []audit.Event, wa *revoke.Watch) error {
	held := deadLetters(root)
	began, err := held.Began()
	if err != nil {
		return err
	}
	for _, e := range events {
		// Turned away before they were kept: nothing says what they were.
		at, err := time.Parse(time.RFC3339Nano, e.At)
		if n, _ := strconv.Atoi(e.Detail["missed"]); err == nil && n > 0 && strings.HasPrefix(e.Resource, "/collect/aws/") &&
			at.Before(win.From()) && (began.IsZero() || at.Before(began)) {
			g.knownSince(at)
		}
	}
	if began.IsZero() || win.From().Before(began) {
		if err := g.countedOnly(root, win.From(), cmp.Or(began, g.now), events, wa); err != nil {
			return err
		}
	}
	if err := g.givenUp(root, win.From(), events, wa); err != nil {
		return err
	}
	g.inHand(root, wa)
	g.skipped(win.From(), events, wa)
	sources, err := held.Sources()
	if err != nil {
		return err
	}
	for _, s := range sources {
		issuer, _, _ := strings.Cut(s.Source, "/")
		var names []string
		for _, id := range g.watched {
			of, value, _ := strings.Cut(id, ":")
			if of != issuer {
				continue
			}
			last := value[strings.LastIndexAny(value, "/:")+1:]
			names = append(names, value, `"`+last+`"`)
			if strings.Contains(revoke.Principal(id), ":role/") {
				names = append(names, "assumed-role/"+last+"/")
			}
		}
		if len(names) == 0 || !proof.ValidSource(s.Source) {
			continue
		}
		if issuer == "aws" {
			for key := range g.on {
				names = append(names, strings.TrimPrefix(key, "aws id "))
			}
		}
		named, gone, err := held.Unsettled(s.Source, win.From(), g.now, func(record string) bool {
			record = strings.ToLower(record)
			// Anybody can fail to sign in under a name they know.
			return !strings.Contains(record, `"consolelogin":"failure"`) && slices.ContainsFunc(names, func(n string) bool {
				return strings.Contains(record, strings.ToLower(n))
			})
		})
		if err != nil {
			return err
		}
		// One from before that names it and hands something out may be why
		// what was handed out is not known.
		early, lost, err := held.Unsettled(s.Source, win.Revoked.Add(-proof.RevocationOpenedSince), win.From(), func(record string) bool {
			record = strings.ToLower(record)
			return handsOut(record) && slices.ContainsFunc(names, func(n string) bool {
				return strings.Contains(record, strings.ToLower(n))
			})
		})
		if err != nil {
			return err
		}
		if lost > 0 && issuer == "aws" {
			// What was not kept to ask may have been the like, and nothing
			// is claimed of before it.
			since := win.From().Add(-longestSession)
			if _, late, err := held.Unsettled(s.Source, since, win.From(), func(string) bool { return false }); err != nil {
				return err
			} else if late > 0 {
				since = win.From()
			}
			g.knownSince(since)
		}
		named += early
		if named+gone > 0 {
			wa.Unclear(s.Source, named+gone)
			g.hint("%d record(s) of %s could not be read or were not kept: aertun source list shows what the mapping expects",
				named+gone, s.Source)
		}
	}
	return nil
}

// opened is how far back what the identities opened in AWS was looked for,
// and no time at all when it was not: nobody of AWS is among them, or what
// is here says nothing of before the stop.
func (g *revokeEvidence) opened() time.Time {
	since := g.win.Revoked.Add(-proof.RevocationOpenedSince)
	if g.oldest.After(since) {
		since = g.oldest
	}
	if g.oldest.IsZero() || !since.Before(g.win.Revoked) ||
		!slices.ContainsFunc(g.watched, func(id string) bool { return strings.HasPrefix(id, "aws:") }) {
		return time.Time{}
	}
	return since
}

// knownSince moves what is known of what was opened to no earlier than at.
func (g *revokeEvidence) knownSince(at time.Time) {
	if at.After(g.oldest) {
		g.oldest = at
	}
}

// handsOut reports whether a record, in lower case, is of a call that hands
// out a credential.
func handsOut(record string) bool {
	for call := range openers {
		if strings.Contains(record, `"`+strings.ToLower(call)+`"`) {
			return true
		}
	}
	return slices.ContainsFunc([]string{"deploy_key", "public_key.create", "serviceaccountkey", "generateaccesstoken",
		"generateidtoken", `"serviceaccounts"`, `"certificatesigningrequests"`},
		func(call string) bool { return strings.Contains(record, call) })
}

// inHand marks what a server took and has not stored: one that is running
// will have in a moment, and one that was killed says so when it is started.
func (g *revokeEvidence) inHand(root string, wa *revoke.Watch) {
	left, _ := os.ReadDir(waitingDir(root))
	for _, f := range left {
		of, err := os.ReadFile(filepath.Join(waitingDir(root), f.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue // stored since
		}
		source := string(of)
		if w := g.witnesses(); err != nil && len(w) > 0 {
			source = w[0]
		}
		if g.counts(source) {
			wa.Unclear(source, 1)
			g.hint("the feed %s has taken something that is not stored yet: ask again in a minute, with the server running", f.Name())
		}
	}
}

// counts reports whether what a source says bears on the identities: it is
// their system's, or it had seen them at work.
func (g *revokeEvidence) counts(source string) bool {
	return g.theirs(source) || slices.Contains(g.witnesses(), source)
}

// theirs reports whether a source's records are of one of the identities'
// own systems.
func (g *revokeEvidence) theirs(source string) bool {
	issuer, _, _ := strings.Cut(source, "/")
	return proof.ValidSource(source) && slices.ContainsFunc(g.watched, func(id string) bool {
		return strings.HasPrefix(id, issuer+":")
	})
}

// feedSource is the source a feed's deliveries are stored as.
func feedSource(f inbound.Feed) string {
	switch {
	case f.Kind == inbound.SSF || f.Kind == inbound.AuditStream:
		// What others say of somebody, and another site's log.
		return feedSourceName(f)
	case f.Kind == inbound.Okta:
		return "okta/system"
	case f.Kind == inbound.GitHub && f.Mapping == "github/audit":
		return githubSource
	}
	return f.Mapping
}

// givenUp marks the deliveries that were taken and then given up on, which
// the log says and nothing else does.
func (g *revokeEvidence) givenUp(root string, from time.Time, events []audit.Event, wa *revoke.Watch) error {
	feeds, err := loadFeeds(root)
	if err != nil {
		return err
	}
	for _, e := range events {
		at, err := time.Parse(time.RFC3339Nano, e.At)
		if e.Action != "inbound.dropped" || err != nil || at.Before(from) {
			continue
		}
		name := strings.TrimPrefix(e.Resource, "/feeds/")
		source := e.Detail["source"]
		f, known := feeds[name]
		if source == "" && known {
			source = feedSource(f)
		}
		if w := g.witnesses(); source == "" && len(w) > 0 {
			// Of a feed since removed, by a version that did not say which
			// system it was: it may have been this one's.
			source = w[0]
		}
		if g.counts(source) {
			n, _ := strconv.Atoi(e.Detail["records"])
			wa.Unclear(source, max(n, 1))
			g.hint("the feed %s took deliveries it could not store at %s, and what they said is lost: %s",
				name, e.At, e.Detail["why"])
		}
	}
	return nil
}

// skipped marks the reads of a source that may have missed records: one that
// says it may have, and one that stopped at a limit with no whole read since.
func (g *revokeEvidence) skipped(from time.Time, events []audit.Event, wa *revoke.Watch) {
	cut := map[string]string{}
	for _, e := range events {
		name, ok := strings.CutPrefix(e.Resource, "/collect/")
		at, err := time.Parse(time.RFC3339Nano, e.At)
		if !ok || err != nil || e.Action != "collect.run" || e.Outcome != audit.Success || !g.theirs(name) {
			continue
		}
		delete(cut, name)
		if e.Detail["cut"] != "" {
			cut[name] = e.At
		}
		if e.Detail["gap"] != "" && !at.Before(from) {
			wa.Unclear(name, 1)
			g.hint("the read of %s at %s may have missed records: read it more often", name, e.At)
		}
	}
	for name, at := range cut {
		wa.Unclear(name, 1)
		g.hint("the read of %s at %s stopped at a limit and none has been whole since: collect it again", name, at)
	}
}

// countedOnly marks what was turned away before such records were kept, when
// only how many was: which of them name an identity nobody can say, so any
// of them may.
func (g *revokeEvidence) countedOnly(root string, from, to time.Time, events []audit.Event, wa *revoke.Watch) error {
	for _, e := range events {
		name, ok := strings.CutPrefix(e.Resource, "/collect/")
		at, err := time.Parse(time.RFC3339Nano, e.At)
		if !ok || err != nil || at.Before(from) || !at.Before(to) || !g.theirs(name) {
			continue
		}
		if n, err := strconv.Atoi(e.Detail["missed"]); err == nil && n > 0 {
			wa.Unclear(name, n)
		}
	}
	feeds, err := loadFeeds(root)
	if err != nil {
		return err
	}
	status, err := loadFeedStatus(root)
	if err != nil {
		return err
	}
	for name, f := range feeds {
		if st := status[name]; st != nil && st.Missed > 0 && g.theirs(feedSource(f)) {
			wa.Unclear(feedSource(f), st.Missed)
		}
	}
	return nil
}

// mappings are the log sources this deployment reads, by name: how late each
// delivers, and what it leaves out.
func mappings(root string) (map[string]source.Source, error) {
	all, err := allSources(root)
	if err != nil {
		return nil, err
	}
	out := map[string]source.Source{}
	for _, s := range all {
		out[s.Issuer+"/"+s.Stream] = s
	}
	return out, nil
}

// place is the source whose silence an event breaks. AWS keeps a record for
// each account and region, and GitHub sends each organisation's messages, or
// each repository's when the webhook is a repository's own, on their own.
// Google Cloud keeps one for each project, folder or organization, and Azure
// for each subscription. Each can stop arriving alone, so an event from one
// says nothing about another. Where a record does not say, its LeavesOut does.
func place(e telemetry.Event) string {
	of := ""
	switch e.Source {
	case githubSource, "github/audit":
		of = cmp.Or(e.Raw["hook_repo"], e.Raw["account"], e.Raw["org"], e.Raw["business"])
	case "gcp/audit":
		of, _, _ = strings.Cut(e.Raw["logName"], "/logs/")
		of = strings.TrimPrefix(of, "projects/")
	case "azure/activity":
		if of = e.Raw["subscriptionId"]; of == "" {
			if at := strings.Split(strings.ToLower(e.Target.Value), "/"); len(at) > 2 && at[1] == "subscriptions" {
				of = at[2]
			}
		}
	}
	if of != "" {
		at := e.Source + "/" + strings.ToLower(of)
		if !proof.ValidSource(at) {
			sum := sha256.Sum256([]byte(at))
			at = strings.Map(func(r rune) rune {
				if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("._/-", r) {
					return r
				}
				return '-'
			}, at)
			at = at[:min(len(at), 47)] + "-" + hex.EncodeToString(sum[:8])
		}
		return at
	}
	account, region := e.Raw["recipientAccountId"], e.Raw["awsRegion"]
	if e.Actor.Issuer != "aws" && !strings.HasPrefix(e.Source, "aws/") || account == "" && region == "" {
		return e.Source
	}
	return e.Source + "/" + cmp.Or(account, "unknown") + "/" + cmp.Or(region, "unknown")
}
