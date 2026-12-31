// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/finding"
	"github.com/aertun/aertun/internal/spool"
	"github.com/aertun/aertun/internal/telemetry"
)

// ownRule is a rule about a record of this program's own.
const ownRule = `{"id":"self.made","title":"Something was made","why":"for the test",
 "sources":["aertun/audit"],"severity":3,
 "when":{"match":{"field":"message","op":"equals","values":["test.made"]}},
 "fixtures":[
  {"name":"made","match":true,"event":{"source":"aertun/audit","message":"test.made","time":"2026-09-01T00:00:00Z","received":"2026-09-01T00:00:01Z","class":6003,"actor":{"issuer":"aertun","value":"x"}}},
  {"name":"other","match":false,"event":{"source":"aertun/audit","message":"other","time":"2026-09-01T00:00:00Z","received":"2026-09-01T00:00:01Z","class":6003,"actor":{"issuer":"aertun","value":"x"}}}]}`

// arrived gives events one arrival time, as one collection does: the moment
// it began, whenever each of them is stored.
func arrived(at time.Time, in []labelled) []labelled {
	out := append([]labelled(nil), in...)
	for i := range out {
		out[i].event.Received = at
	}
	return out
}

func runRules(t *testing.T, root, rules string, more ...string) {
	t.Helper()
	if err := detectRun(root, append([]string{"--rules", rules}, more...)); err != nil {
		t.Fatal(err)
	}
}

// timesSeen is how often a finding was counted, and 0 when there is none.
func timesSeen(t *testing.T, root, source, who string) int {
	t.Helper()
	for _, f := range queue(t, root) {
		if f.Source == source && f.Entity.Value == who {
			return f.Seen
		}
	}
	return 0
}

// TestWhatIsStoredAfterARunIsReadWhateverItsArrivalTime.
//
// A collection stamps what it brings with the moment it began and stores it
// when it has it. What a webhook brought in between carries a later time,
// and a run that then remembered that time never read the collection.
func TestWhatIsStoredAfterARunIsReadWhateverItsArrivalTime(t *testing.T) {
	root, rules := corrSite(t, nil)
	if err := cmdIntel(root, []string{"add", "203.0.113.9", "--source", "cert"}); err != nil {
		t.Fatal(err)
	}
	began := closedWindow().Add(6 * time.Minute)
	pushed := went("dana", "198.51.100.7", 1, "connect")
	pushed.event.Received = began.Add(5 * time.Minute)
	appendEvents(t, root, []labelled{pushed})
	runRules(t, root, rules)

	collected := append(failures("admin-dana", closedWindow(), 5),
		went("sam", "203.0.113.9", 200, "connect"))
	appendEvents(t, root, arrived(began, collected))
	runRules(t, root, rules)
	// And once more: nothing is counted twice.
	runRules(t, root, rules)

	if n := timesSeen(t, root, rule, "admin-dana"); n != 5 {
		t.Errorf("the rule counted %d of 5 failures collected before the last arrival", n)
	}
	if n := timesSeen(t, root, "intel/"+intelID(t, root, "203.0.113.9"), "sam"); n != 1 {
		t.Errorf("the indicator counted %d of 1 connection collected before the last arrival", n)
	}
	if got := correlated(t, root); len(got) != 1 || got[0].Seen != 1 {
		t.Errorf("the correlation over what was collected late: %+v", got)
	}
}

// A run in the middle of a collection reads the half that is stored, and the
// next reads the other half, though both arrived at the same moment.
func TestARunInTheMiddleOfACollectionLosesNoneOfIt(t *testing.T) {
	root, rules := corrSite(t, nil)
	began := closedWindow().Add(6 * time.Minute)
	all := arrived(began, failures("admin-dana", closedWindow(), 5))
	appendEvents(t, root, all[:2])
	runRules(t, root, rules)
	appendEvents(t, root, all[2:])
	runRules(t, root, rules)
	if n := timesSeen(t, root, rule, "admin-dana"); n != 5 {
		t.Errorf("the rule counted %d of 5", n)
	}
	if got := correlated(t, root); len(got) != 1 {
		t.Errorf("the correlation: %+v", got)
	}
}

// What was stored days after it arrived, because its store was down, is
// still correlated: the windows it falls in are read again whole.
func TestACorrelationReadsBackToWhatWasStoredLate(t *testing.T) {
	root, rules := corrSite(t, nil)
	w0 := time.Now().UTC().Add(-50 * time.Hour).Truncate(15 * time.Minute)
	five := failures("admin-dana", w0, 5)
	// Two arrived and were stored at the time; the store then failed for
	// the other three, which were kept with the time they arrived.
	appendEvents(t, root, five[:2])
	appendEvents(t, root, failures("ordinary", time.Now().UTC().Add(-30*time.Minute), 1))
	runRules(t, root, rules)
	if got := correlated(t, root); len(got) != 0 {
		t.Fatalf("two of five fired: %+v", got)
	}
	appendEvents(t, root, five[2:])
	runRules(t, root, rules)
	if got := correlated(t, root); len(got) != 1 || got[0].Entity.Value != "admin-dana" {
		t.Errorf("the correlation over what was stored late: %+v", got)
	}
}

// A run that stops before it has written the register has read nothing: its
// own records too are read by the next.
func TestARunThatFailsLosesNoneOfWhatAertunRecorded(t *testing.T) {
	root, rules := siemSite(t, nil)
	put(t, rules+"/own.json", ownRule)
	record(root, audit.Record{Action: "test.made", Resource: "/test", Outcome: audit.Success,
		Principal: "somebody", Kind: audit.KindHuman, Verified: true})
	// The indicators cannot be read, which stops the run after what Aertun
	// recorded has been stored.
	if err := os.MkdirAll(intelPath(root), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := detectRun(root, []string{"--rules", rules}); err == nil {
		t.Fatal("the run was meant to fail")
	}
	if err := os.Remove(intelPath(root)); err != nil {
		t.Fatal(err)
	}
	runRules(t, root, rules)
	n := 0
	for _, f := range queue(t, root) {
		if f.Source == "self.made" {
			n = f.Seen
		}
	}
	if n != 1 {
		t.Errorf("what the log recorded was counted %d times", n)
	}
}

// A site an earlier version ran: it kept the latest arrival and nothing
// else. What that version read is not counted again, what it had not read
// is, and from then on the place decides.
func TestASiteAnEarlierVersionRanGoesOnFromWhereItWas(t *testing.T) {
	root, rules := siemSite(t, failures("admin-dana", closedWindow(), 5))
	record(root, audit.Record{Action: "test.made", Resource: "/test", Outcome: audit.Success,
		Principal: "somebody", Kind: audit.KindHuman, Verified: true})
	put(t, rules+"/own.json", ownRule)
	runRules(t, root, rules)
	asBefore := func() {
		reg, cursors, err := finding.Load(findingsPath(root))
		if err != nil {
			t.Fatal(err)
		}
		reg.SetReadTo(detectCursor, nil)
		if err := finding.Save(findingsPath(root), reg, cursors); err != nil {
			t.Fatal(err)
		}
	}
	made := func() int {
		for _, f := range queue(t, root) {
			if f.Source == "self.made" {
				return f.Seen
			}
		}
		return 0
	}
	asBefore()
	appendEvents(t, root, failures("admin-raj", closedWindow().Add(time.Hour), 3))
	runRules(t, root, rules)
	if n := timesSeen(t, root, rule, "admin-dana"); n != 5 {
		t.Errorf("what the earlier version counted 5 times stands at %d", n)
	}
	if n := timesSeen(t, root, rule, "admin-raj"); n != 3 {
		t.Errorf("%d of the 3 that arrived since were counted", n)
	}
	if n := made(); n != 1 {
		t.Errorf("its own record was counted %d times", n)
	}
	appendEvents(t, root, failures("admin-ops", closedWindow(), 2))
	runRules(t, root, rules)
	if n := timesSeen(t, root, rule, "admin-ops"); n != 2 {
		t.Errorf("%d of the 2 stored late were counted once a place is kept", n)
	}
	// Nothing from outside at all: only its own records, which that
	// version never kept an arrival for.
	record(root, audit.Record{Action: "test.made", Resource: "/test", Outcome: audit.Success,
		Principal: "somebody", Kind: audit.KindHuman, Verified: true})
	runRules(t, root, rules)
	runRules(t, root, rules)
	if n := made(); n != 2 {
		t.Errorf("two of its own records were counted %d times", n)
	}
}

// Looking back finds what an earlier version passed over, once, and counts
// nothing that was found then a second time.
func TestLookingAgainFindsWhatWasPassedOver(t *testing.T) {
	root, rules := corrSite(t, append(failures("admin-dana", closedWindow(), 5),
		went("sam", "203.0.113.9", 200, "connect")))
	if err := cmdIntel(root, []string{"add", "203.0.113.9", "--source", "cert"}); err != nil {
		t.Fatal(err)
	}
	runRules(t, root, rules)
	// An earlier version went past these without reading them: they are in
	// the store, and its bookmark is behind them.
	appendEvents(t, root, append(failures("admin-raj", closedWindow().Add(-2*time.Hour), 5),
		went("omar", "203.0.113.9", 190, "connect")))
	sp, err := openSpool(root, spool.Options{})
	if err != nil {
		t.Fatal(err)
	}
	v, err := sp.View()
	if err != nil {
		t.Fatal(err)
	}
	reg, cursors, err := finding.Load(findingsPath(root))
	if err != nil {
		t.Fatal(err)
	}
	reg.SetReadTo(detectCursor, v.Mark())
	reg.SetReadTo(intelCursor, v.Mark())
	if err := finding.Save(findingsPath(root), reg, cursors); err != nil {
		t.Fatal(err)
	}
	runRules(t, root, rules)
	if n := timesSeen(t, root, rule, "admin-raj"); n != 0 {
		t.Fatalf("this is not what was passed over: counted %d times", n)
	}

	bad := "intel/" + intelID(t, root, "203.0.113.9")
	for i := range 2 {
		sum, err := detectPass(root, rules, 0, 24*time.Hour, &Caller{Name: "somebody", Kind: audit.KindHuman}, sp)
		if err != nil {
			t.Fatal(err)
		}
		if want := 3 * (1 - i); sum.OpenedAgain != want {
			t.Errorf("look %d opened %d findings, not %d", i+1, sum.OpenedAgain, want)
		}
		if len(sum.New) != 0 {
			t.Errorf("look %d gave %d old findings to the automations", i+1, len(sum.New))
		}
		for _, c := range []struct {
			source, who string
			n           int
		}{{rule, "admin-dana", 5}, {rule, "admin-raj", 5}, {bad, "sam", 1}, {bad, "omar", 1},
			{"corr.privileged-spray", "admin-dana", 1}, {"corr.privileged-spray", "admin-raj", 1}} {
			if n := timesSeen(t, root, c.source, c.who); n != c.n {
				t.Errorf("look %d: %s of %s was counted %d times, not %d", i+1, c.source, c.who, n, c.n)
			}
		}
	}
}

// A finding looking back opens, which something new is about as well, is
// one the automations are given.
func TestWhatIsHappeningNowIsGivenToTheAutomationsWhileLookingBack(t *testing.T) {
	root, rules := siemSite(t, failures("admin-dana", closedWindow(), 2))
	sp, err := openSpool(root, spool.Options{})
	if err != nil {
		t.Fatal(err)
	}
	v, err := sp.View()
	if err != nil {
		t.Fatal(err)
	}
	reg := finding.NewRegister()
	reg.SetReadTo(detectCursor, v.Mark())
	if err := finding.Save(findingsPath(root), reg, nil); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, root, failures("admin-dana", time.Now().UTC().Add(-5*time.Minute), 1))
	sum, err := detectPass(root, rules, 0, 24*time.Hour, &Caller{Name: "somebody", Kind: audit.KindHuman}, sp)
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.New) != 1 || sum.Opened != 1 || sum.OpenedAgain != 0 {
		t.Errorf("%d given to the automations, %d opened, %d by looking back", len(sum.New), sum.Opened, sum.OpenedAgain)
	}
	if n := timesSeen(t, root, rule, "admin-dana"); n != 3 {
		t.Errorf("counted %d times", n)
	}
}

// A run that could not write the register has raised nothing, and the
// window it found is raised by the next.
func TestAWindowIsRaisedOnlyOnceItsFindingIsWritten(t *testing.T) {
	root, rules := corrSite(t, nil)
	runRules(t, root, rules)
	appendEvents(t, root, failures("admin-dana", closedWindow(), 5))
	// The register is full by one: the run finds more than it may write.
	reg, cursors, err := finding.Load(findingsPath(root))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := reg.Len(); i < finding.MaxFindings; i++ {
		reg.Record(finding.Finding{Kind: finding.FromDetection, Title: "x", Source: "full",
			Entity: telemetry.ID{Issuer: "t", Value: strconv.Itoa(i)}, Severity: 1, State: finding.Open}, now)
	}
	if err := finding.Save(findingsPath(root), reg, cursors); err != nil {
		t.Fatal(err)
	}
	if err := detectRun(root, []string{"--rules", rules}); err == nil {
		t.Fatal("the run was meant to fail")
	}
	small := finding.NewRegister()
	for _, producer := range []string{detectCursor, intelCursor} {
		small.SetReadTo(producer, reg.ReadTo(producer))
	}
	if err := finding.Save(findingsPath(root), small, cursors); err != nil {
		t.Fatal(err)
	}
	runRules(t, root, rules)
	if got := correlated(t, root); len(got) != 1 {
		t.Errorf("the window the failed run found: %+v", got)
	}
}
