// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/deadletter"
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
	at         time.Time
	refused    bool
	// unclear is that the record does not say whether it was refused.
	unclear bool
	// what is what was asked for, when it was refused for want of a
	// permission rather than of a credential.
	what string
	// sent is the delivery that brought it and what it said, for a source
	// that may send one again.
	sent string
}

// revokeEvidence is what the event store and this program's log hold about
// one revocation.
type revokeEvidence struct {
	win     revoke.Window
	now     time.Time
	watched []string
	acts    []act
	// heard is, for each source, the first event's time in each stretch after
	// the grace, and read is up to when its records are here.
	heard map[string]map[int]time.Time
	read  map[string]time.Time
	// lost are the sources at which a credential was opened that nothing
	// can recognise in use.
	lost []string
	// leavesOut is what each source does not record.
	leavesOut map[string]string
	// on is whose each key and each lasting id is.
	on map[string]string
}

// gather reads the store once for what the identities opened and once for
// what was done as them.
func gather(root string, win revoke.Window, watched []string, now time.Time) (*revokeEvidence, error) {
	g := &revokeEvidence{win: win, now: now, watched: watched,
		heard: map[string]map[int]time.Time{}, read: map[string]time.Time{}, leavesOut: map[string]string{}}
	if _, err := os.Stat(spoolDir(root)); errors.Is(err, os.ErrNotExist) {
		return g, nil
	} else if err != nil {
		return nil, err
	}
	mapped, err := mappings(root)
	if err != nil {
		return nil, err
	}
	sp, err := openSpool(root, spool.Options{})
	if err != nil {
		return nil, err
	}
	defer sp.Close()
	// To now, and not to a day after the period: a record that came later
	// still is still a record.
	from, to := win.Revoked.Add(-win.Lookback), now.Add(time.Second)
	wa := revoke.New(win, watched)
	g.on, err = g.follow(sp, win.Revoked.Add(-proof.MaxRevocationLookback), to, wa)
	if err != nil {
		return nil, err
	}
	// could is what each identity had been let do before it was revoked.
	could := map[string]bool{}
	err = sp.Range(from, to, func(e telemetry.Event) error {
		// The store's copies of this program's own log are read from the
		// log itself, verified, and not counted twice.
		if e.Source == SelfSource || e.Source == AgentSource {
			return nil
		}
		actor := ""
		if e.Actor.Issuer != "" {
			actor = e.Actor.Issuer + ":" + e.Actor.Value
		}
		id, acted := wa.Watched(actor)
		if !acted {
			id = cmp.Or(g.on[e.Raw["key_id"]], g.on[lasting(e)])
			acted = id != ""
		}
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
		g.leavesOut[from] = mapped[e.Source].LeavesOut
		if up := e.Received.Add(-mapped[e.Source].Lateness); up.After(g.read[from]) {
			g.read[from] = up
		}
		if since := e.Time.Sub(win.From()); since >= 0 {
			if g.heard[from] == nil {
				g.heard[from] = map[int]time.Time{}
			}
			i := int(since / win.Stretch)
			if first, ok := g.heard[from][i]; (!ok || e.Time.Before(first)) && e.Time.Before(now) {
				g.heard[from][i] = e.Time
			}
		}
		if acted {
			refused, clear := refusal(e)
			a := act{source: from, id: id, at: e.Time, refused: refused, unclear: !clear}
			if refused && denied(e) {
				a.what = id + " " + e.Message
			} else if !refused && clear && e.Time.Before(win.Revoked) {
				could[id+" "+e.Message] = true
			}
			if d := e.Raw["delivery"]; d != "" {
				a.sent = d + " " + e.Raw["sha256"]
			}
			g.acts = append(g.acts, a)
		}
		return nil
	})
	// Being refused something it could do before shows the revocation
	// holding. Being refused something it never could shows a credential
	// that still signs in.
	for i, a := range g.acts {
		if a.what != "" && !could[a.what] {
			g.acts[i].refused, g.acts[i].unclear = false, true
		}
	}
	// A delivery sent again is the first one, not a second act. The same
	// delivery saying something else is not it sent again.
	slices.SortStableFunc(g.acts, func(a, b act) int { return a.at.Compare(b.at) })
	sent := map[string]bool{}
	g.acts = slices.DeleteFunc(g.acts, func(a act) bool {
		again := a.sent != "" && sent[a.source+" "+a.sent]
		sent[a.source+" "+a.sent] = true
		return again
	})
	return g, err
}

// ownLog adds what this program's own log shows of an agent: every call the
// agent interface answered for it and every token it exchanged passed the
// gate that wrote it.
func (g *revokeEvidence) ownLog(events []audit.Event, name string) {
	for _, e := range events {
		call := e.Action == "mcp.call" && e.Detail["agent"] == name
		if !call && (e.Principal != name || e.Kind != audit.KindAI) {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, e.At)
		if err != nil {
			continue
		}
		// A call that passed the gate and then failed was let in; a token
		// exchange that failed gave out nothing.
		refused := e.Outcome == audit.Denied || !call && e.Outcome != audit.Success
		g.acts = append(g.acts, act{source: SelfSource, id: "aertun:" + name, at: at, refused: refused})
	}
}

// unseen refuses an identity the operator named that nothing has seen, when
// others were: it is a spelling to correct or a name to leave out, and a
// proof that carried it would be read as covering it.
func (g *revokeEvidence) unseen(named []string) error {
	saw := map[string]bool{}
	for _, a := range g.acts {
		saw[a.id] = true
	}
	for _, id := range named {
		if len(g.acts) > 0 && !saw[id] {
			return fmt.Errorf("nothing here has seen %s in the %s before the revocation or since, so "+
				"a proof naming it would say nothing of it: check how the connector writes it, look "+
				"further back (--lookback), or leave it out", id, g.win.Lookback)
		}
	}
	return nil
}

// witnesses are the sources that saw an identity act before the revocation
// and are not its own account of itself.
func (g *revokeEvidence) witnesses() []string {
	var out []string
	for _, a := range g.acts {
		if a.at.Before(g.win.Revoked) && !a.at.Before(g.win.Revoked.Add(-g.win.Lookback)) &&
			a.source != otelSource && a.source != SelfSource && !slices.Contains(out, a.source) {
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
func (g *revokeEvidence) weigh(win revoke.Window, held deadletter.Store, agent bool) ([]proof.RevocationSource,
	[]proof.RevocationUse, error) {

	wa := revoke.New(win, g.watched)
	// The agents' own telemetry is their word about themselves.
	wa.Account(otelSource)
	if agent {
		wa.Complete(SelfSource)
	}
	for _, a := range g.acts {
		switch {
		case a.unclear && !a.at.Before(win.From()) || !a.refused && !a.at.Before(g.now):
			// Whether it was let in is not said, or it is dated after now
			// by a clock that runs ahead.
			wa.Unclear(a.source, 1)
		default:
			wa.Event(a.source, a.id, a.at, a.refused)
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
	if err := g.unread(held, wa); err != nil {
		return nil, nil, err
	}
	sources, uses := wa.Result()
	return sources, uses, nil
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

// refusal is whether a source says it turned an act away, and whether it
// says at all. An act that failed for its own reasons was let in: the
// credential works, whatever became of the call.
func refusal(e telemetry.Event) (refused, clear bool) {
	switch {
	case e.Disposition == telemetry.DispositionBlocked:
		return true, true
	case e.Disposition != telemetry.DispositionFailed:
		return false, true
	case e.Class == telemetry.ClassAuthentication:
		return true, true
	case e.Raw["errorCode"] != "":
		code := strings.ToLower(e.Raw["errorCode"])
		for _, no := range awsRefusals {
			if strings.Contains(code, no) {
				return true, true
			}
		}
		return false, true
	case e.Raw["code"] != "":
		return e.Raw["code"] == "401" || e.Raw["code"] == "403", true
	}
	return false, false
}

// denied reports whether a refusal was for want of a permission: the
// credential was good, or the source would not know whose act it was.
func denied(e telemetry.Event) bool {
	code := strings.ToLower(e.Raw["errorCode"])
	for _, no := range []string{"accessdenied", "unauthorized", "notauthorized", "forbidden"} {
		if strings.Contains(code, no) {
			return true
		}
	}
	return e.Raw["code"] == "403"
}

// awsRefusals are what an AWS error code holds, in any service's spelling,
// when the caller was turned away. Of 300 errors in one published trail, 60
// were; the rest came from credentials that worked.
var awsRefusals = []string{"accessdenied", "unauthorized", "notauthorized", "expiredtoken",
	"invalidclienttokenid", "unrecognizedclient", "authfailure", "invalidaccesskeyid",
	"signaturedoesnotmatch", "forbidden"}

// openers are the AWS calls that hand out a credential, and whether it ends
// by itself.
//
// Taking away an identity's credential does not end what was opened with it.
// An AWS key that was deleted leaves every session made from it running for
// up to a day and a half, and a key it made for another user works until
// somebody finds it. CloudTrail records each being made, with the id of the
// key it handed out, and records that id again beside every act done with
// it, which joins the two without a guess. A deploy key made on GitHub
// belongs to the repository and outlives whoever made it, and no record says
// which key a push came by, so one not deleted is lost.
var openers = map[string]bool{
	"AssumeRole": true, "AssumeRoot": true, "GetFederationToken": true, "SwitchRole": true,
	"CreateAccessKey": false, "CreateLoginProfile": false,
}

// longestSession is the longest an AWS session lasts: a federated user's.
const longestSession = 36 * time.Hour

// opening is one credential being handed out.
type opening struct {
	by, byKey, byID, key, name, place string
	// account is the one a role was taken on in, when it is another than
	// the one the record is from.
	account string
	// made is the id of a deploy key, which no record of its use carries.
	made string
	at   time.Time
}

// lasting is the id an actor keeps when its name is changed: an IAM user's
// or a GitHub account's own. Without it, a stopped identity that was renamed
// is one nobody has heard of. A role cannot be renamed.
func lasting(e telemetry.Event) string {
	switch id := e.Raw["user_id"]; {
	case e.Actor.Issuer == "aws" && strings.HasPrefix(id, "AIDA"):
		return "aws id " + id
	case e.Actor.Issuer == "github" && e.Raw["actor_id"] != "":
		return "github id " + e.Raw["actor_id"]
	}
	return ""
}

// follow is every key the watched identities opened, and the ones opened
// with those, each to the identity it goes back to, and every lasting id of
// theirs. One that could not be recognised in use is lost. It reads thirty
// days back whatever the lookback, because a key outlives the quiet that
// follows making it.
func (g *revokeEvidence) follow(sp *spool.Spool, from, to time.Time, wa *revoke.Watch) (map[string]string, error) {
	var opened []opening
	heard := map[string]bool{}
	on, deleted := map[string]string{}, map[string]bool{}
	err := sp.Range(from, to, func(e telemetry.Event) error {
		by := e.Actor.Issuer + ":" + e.Actor.Value
		if id, ok := wa.Watched(by); ok && lasting(e) != "" {
			on[lasting(e)] = id
		}
		if key := e.Raw["deploy_key"]; e.Actor.Issuer == "github" && key != "" {
			if e.Raw["action"] == "deleted" {
				deleted[key] = true
			} else {
				opened = append(opened, opening{by: by, byID: lasting(e), name: "deploy_key",
					made: key, place: place(e), at: e.Time})
			}
			return nil
		}
		if e.Actor.Issuer != "aws" {
			return nil
		}
		account := e.Raw["recipientAccountId"]
		if !e.Time.Before(g.win.From()) {
			heard[account] = true
		}
		o := opening{by: by, byKey: e.Raw["key_id"], byID: lasting(e), name: e.Raw["eventName"],
			key: cmp.Or(e.Raw["made_session"], e.Raw["made_key"]), place: place(e), at: e.Time}
		if _, opens := openers[o.name]; e.Disposition == telemetry.DispositionFailed || o.key == "" && !opens {
			return nil
		}
		if f := strings.Split(e.Raw["made_role"], ":"); len(f) == 6 && f[4] != account {
			o.account = f[4]
		}
		opened = append(opened, o)
		return nil
	})
	if err != nil {
		return nil, err
	}
	whose := func(o opening) string {
		if id, ok := wa.Watched(o.by); ok {
			return id
		}
		return cmp.Or(on[o.byKey], on[o.byID])
	}
	// A session may open another, and the records come in any order.
	for grew := true; grew; {
		grew = false
		for _, o := range opened {
			if id := whose(o); id != "" && o.key != "" && on[o.key] == "" {
				on[o.key], grew = id, true
			}
		}
	}
	for _, o := range opened {
		over := openers[o.name] && o.at.Add(longestSession).Before(g.win.From())
		if whose(o) != "" && !over && !deleted[o.made] && (o.key == "" || o.account != "" && !heard[o.account]) &&
			proof.ValidSource(o.place) {
			g.lost = append(g.lost, o.place)
		}
	}
	return on, nil
}

// unread marks on the watch every record the identities' own systems sent in
// the period that no mapping could read and that names one of them, or a key
// it had opened, or that was not kept to ask.
func (g *revokeEvidence) unread(held deadletter.Store, wa *revoke.Watch) error {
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
				names = append(names, `"`+strings.TrimPrefix(key, "aws id ")+`"`)
			}
		}
		named, gone, err := held.Unsettled(s.Source, g.win.From(), g.now, func(record string) bool {
			record = strings.ToLower(record)
			return slices.ContainsFunc(names, func(n string) bool {
				return strings.Contains(record, strings.ToLower(n))
			})
		})
		if err != nil {
			return err
		}
		if named+gone > 0 {
			wa.Unclear(s.Source, named+gone)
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
// each account and region, and GitHub sends each organisation's messages on
// their own, and each can stop arriving alone, so an event from one says
// nothing about another.
func place(e telemetry.Event) string {
	if account := e.Raw["account"]; account != "" && e.Source == githubSource {
		return e.Source + "/" + strings.ToLower(account)
	}
	account, region := e.Raw["recipientAccountId"], e.Raw["awsRegion"]
	if e.Actor.Issuer != "aws" && !strings.HasPrefix(e.Source, "aws/") || account == "" && region == "" {
		return e.Source
	}
	return e.Source + "/" + cmp.Or(account, "unknown") + "/" + cmp.Or(region, "unknown")
}
