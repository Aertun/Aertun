// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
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
	for _, producer := range []string{detectCursor, intelCursor, correlateCursor} {
		reg.SetReadTo(producer, v.Mark())
	}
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
// one the automations are given, whichever of the two is read first.
func TestWhatIsHappeningNowIsGivenToTheAutomationsWhileLookingBack(t *testing.T) {
	for _, at := range []time.Time{time.Now().UTC().Add(-5 * time.Minute), closedWindow().Add(-time.Hour)} {
		root, rules := siemSite(t, nil)
		runRules(t, root, rules)
		passedOver(t, root, failures("admin-dana", closedWindow(), 2))
		appendEvents(t, root, failures("admin-dana", at, 1))
		sum, err := pass(t, root, rules, 24*time.Hour)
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
	for _, producer := range []string{detectCursor, intelCursor, correlateCursor} {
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

// pass is a run of the rules as the server does one.
func pass(t *testing.T, root, rules string, again time.Duration) (*detectSummary, error) {
	t.Helper()
	sp, err := openSpool(root, spool.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	return detectPass(root, rules, 0, again, &Caller{Name: "somebody", Kind: audit.KindHuman}, sp)
}

// passedOver stores events and has every reader past them, as a version
// before 0.2.3 could leave them.
func passedOver(t *testing.T, root string, in []labelled) {
	t.Helper()
	appendEvents(t, root, in)
	sp, err := openSpool(root, spool.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	v, err := sp.View()
	if err != nil {
		t.Fatal(err)
	}
	reg, cursors, err := finding.Load(findingsPath(root))
	if err != nil {
		t.Fatal(err)
	}
	for _, producer := range []string{detectCursor, intelCursor, correlateCursor} {
		reg.SetReadTo(producer, v.Mark())
	}
	if err := finding.Save(findingsPath(root), reg, cursors); err != nil {
		t.Fatal(err)
	}
}

func theFinding(t *testing.T, root, source, who string) finding.Finding {
	t.Helper()
	for _, f := range queue(t, root) {
		if f.Source == source && f.Entity.Value == who {
			return f
		}
	}
	t.Fatalf("there is no finding of %s about %s", source, who)
	return finding.Finding{}
}

func markFixed(t *testing.T, root, id string) {
	t.Helper()
	if err := cmdFinding(root, []string{"decide", id, "fixed", "--because", "password changed"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
}

// A finding that came back after its fix stays open when an older event is
// read after the newer one.
func TestAnOlderEventReadLateDoesNotCloseAFinding(t *testing.T) {
	root, rules := siemSite(t, failures("admin-dana", time.Now().UTC().Add(-5*time.Hour), 1))
	runRules(t, root, rules)
	began := time.Now().UTC()
	older := arrived(began, failures("admin-dana", began.Add(-30*time.Minute), 1))
	markFixed(t, root, theFinding(t, root, rule, "admin-dana").ID)
	appendEvents(t, root, failures("admin-dana", time.Now().UTC(), 1))
	runRules(t, root, rules)
	appendEvents(t, root, older)
	runRules(t, root, rules)
	if f := theFinding(t, root, rule, "admin-dana"); f.State != finding.Open || f.Seen != 3 {
		t.Errorf("it is %s and was seen %d times", f.State, f.Seen)
	}
}

// Looking back tells nobody of what it opens. When that happens after all, in
// whatever run, it is news.
func TestWhatLookingBackOpenedIsNewsOnceItHappens(t *testing.T) {
	root, rules := siemSite(t, failures("ordinary", closedWindow(), 1))
	runRules(t, root, rules)
	passedOver(t, root, failures("admin-dana", closedWindow().Add(-24*time.Hour), 1))
	for i, want := range []int{0, 1, 0} {
		again := time.Duration(0)
		if i == 0 {
			again = 72 * time.Hour
		} else {
			appendEvents(t, root, failures("admin-dana", time.Now().UTC().Add(-time.Minute), 1))
		}
		sum, err := pass(t, root, rules, again)
		if err != nil {
			t.Fatal(err)
		}
		if len(sum.New) != want || sum.Opened != want {
			t.Errorf("run %d gave the automations %d findings and opened %d, not %d", i+1, len(sum.New), sum.Opened, want)
		}
	}
	if n := timesSeen(t, root, rule, "admin-dana"); n != 3 {
		t.Errorf("counted %d times", n)
	}
}

// What was passed over may be that a finding marked fixed was not.
func TestLookingBackSeesThatAFixDidNotHold(t *testing.T) {
	root, rules := siemSite(t, failures("admin-dana", closedWindow(), 2))
	runRules(t, root, rules)
	markFixed(t, root, theFinding(t, root, rule, "admin-dana").ID)
	passedOver(t, root, failures("admin-dana", time.Now().UTC(), 1))
	for range 2 {
		if _, err := pass(t, root, rules, 72*time.Hour); err != nil {
			t.Fatal(err)
		}
		if f := theFinding(t, root, rule, "admin-dana"); f.State != finding.Open || f.Seen != 3 {
			t.Errorf("it is %s and was seen %d times", f.State, f.Seen)
		}
	}
}

// A source collected once a day, beside one so busy and quick that the
// average delay says nothing is ever late.
func TestASlowSourceBesideABusyOneIsCorrelated(t *testing.T) {
	root, rules := corrSite(t, nil)
	var quick []labelled
	for i := range 600 {
		quick = append(quick, failures("ordinary", time.Now().UTC().Add(-time.Duration(620-i)*time.Minute), 1)...)
	}
	appendEvents(t, root, quick)
	runRules(t, root, rules)
	now := time.Now().UTC()
	old := failures("admin-old", now.Add(-9*24*time.Hour), 5)
	appendEvents(t, root, arrived(now, slices.Concat(old, failures("admin-dana", now.Add(-6*time.Hour).Truncate(15*time.Minute), 5))))
	sum, err := pass(t, root, rules, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := correlated(t, root); len(got) != 1 || got[0].Entity.Value != "admin-dana" {
		t.Errorf("five failures in one window, collected six hours later: %+v", got)
	}
	// Too old for a window to be decided again, and said.
	if sum.Corr.Late != 5 || timesSeen(t, root, rule, "admin-old") != 5 {
		t.Errorf("%d are said to be too old to correlate, and the rule saw %d", sum.Corr.Late, timesSeen(t, root, rule, "admin-old"))
	}
}

// What is stored while a correlation is off is correlated once it is on.
func TestWhatIsStoredWhileACorrelationIsOffIsCorrelatedAfterwards(t *testing.T) {
	root, rules := corrSite(t, nil)
	appendEvents(t, root, failures("ordinary", time.Now().UTC().Add(-30*time.Minute), 1))
	runRules(t, root, rules)
	ring := func(to string) {
		if err := cmdDetect(root, []string{"ring", "corr.privileged-spray", to, "--because", "tuning", "--rules", rules}); err != nil {
			t.Fatal(err)
		}
	}
	ring("off")
	late := closedWindow().Add(-5 * time.Hour)
	appendEvents(t, root, arrived(late.Add(6*time.Minute), failures("admin-dana", late, 5)))
	runRules(t, root, rules)
	ring("live")
	runRules(t, root, rules)
	if got := correlated(t, root); len(got) != 1 || got[0].Seen != 1 {
		t.Errorf("%+v", got)
	}
}

// The event store deleted and begun again is read from its start.
func TestAStoreBegunAgainIsRead(t *testing.T) {
	root, rules := siemSite(t, failures("ordinary", time.Now().UTC().Add(-2*time.Hour), 30))
	runRules(t, root, rules)
	if err := os.RemoveAll(spoolDir(root)); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, root, failures("admin-dana", time.Now().UTC(), 1))
	runRules(t, root, rules)
	runRules(t, root, rules)
	if n := timesSeen(t, root, rule, "admin-dana"); n != 1 {
		t.Errorf("an event of the new store was counted %d times", n)
	}
}

// Whatever file a run cannot write, what it found reaches the automations
// once and is counted once.
func TestARunThatCannotWriteAFileLosesNothingItFound(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("nothing is read-only to this account")
	}
	root, rules := corrSite(t, nil)
	runRules(t, root, rules)
	if err := cmdDetect(root, []string{"suppress", rule, "actor=okta:admin-known", "--owner", "sam", "--because", "a test account",
		"--until", time.Now().AddDate(0, 1, 0).Format("2006-01-02"), "--rules", rules}); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, root, slices.Concat(failures("admin-dana", closedWindow(), 5), failures("admin-known", closedWindow(), 1)))
	// Aertun's own records first, so that they are not what fails.
	sp, err := openSpool(root, spool.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storeSelfEvents(root, sp, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := storeAgentEvents(root, sp, time.Now()); err != nil {
		t.Fatal(err)
	}
	sp.Close()
	given := map[string]int{}
	for _, mode := range []os.FileMode{0o500, 0o700} {
		if err := os.Chmod(filepath.Dir(hitsPath(root)), mode); err != nil {
			t.Fatal(err)
		}
		sum, err := pass(t, root, rules, 0)
		if (err != nil) != (mode == 0o500) {
			t.Fatalf("with the directory at %o: %v", mode, err)
		}
		if sum != nil {
			for _, f := range sum.New {
				given[f.Source]++
			}
		}
	}
	// The rule on its own is in the trial ring, and tells nobody.
	for source, want := range map[string][2]int{rule: {0, 5}, "corr.privileged-spray": {1, 1}} {
		if got := [2]int{given[source], timesSeen(t, root, source, "admin-dana")}; got != want {
			t.Errorf("%s was given to the automations %d times and counted %d times, not %d and %d", source, got[0], got[1], want[0], want[1])
		}
	}
}

// Indicators keep a place of their own, whichever command reads for them.
func TestIndicatorsReadEverythingOnceHoweverTheyComeAndGo(t *testing.T) {
	root, rules := siemSite(t, []labelled{went("sam", "203.0.113.9", 300, "connect")})
	runRules(t, root, rules)
	add := func(ip string) string {
		if err := cmdIntel(root, []string{"add", ip, "--source", "cert"}); err != nil {
			t.Fatal(err)
		}
		return intelID(t, root, ip)
	}
	id := add("203.0.113.9")
	want := func(n int, what string) {
		t.Helper()
		if got := timesSeen(t, root, "intel/"+id, "sam"); got != n {
			t.Errorf("%s: %d, not %d", what, got, n)
		}
	}
	want(1, "looked for in what is held")
	appendEvents(t, root, []labelled{went("sam", "203.0.113.9", 400, "connect")})
	runRules(t, root, rules)
	want(2, "stored late")
	if err := cmdIntel(root, []string{"remove", id}); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, root, []labelled{went("sam", "198.51.100.77", 350, "connect")})
	runRules(t, root, rules)
	id = add("198.51.100.77")
	want(1, "stored while there were none")
	runRules(t, root, rules)
	want(1, "and not twice")
	appendEvents(t, root, []labelled{went("sam", "198.51.100.77", 450, "connect")})
	add("192.0.2.200")
	want(2, "read by the next adding")
	runRules(t, root, rules)
	want(2, "and not twice by the run after it")
}

// However many runs there are while events are stored in no order, they find
// every window that one run over all of it finds, and count each once.
func TestRunsInBetweenFindWhatOneRunFinds(t *testing.T) {
	for _, condition := range []string{"gte: 3", "gte: 2", "lt: 2"} {
		windows := 0
		for seed := range uint64(3) {
			rnd := rand.New(rand.NewPCG(seed, 5))
			now := time.Now().UTC()
			var all []labelled
			for range 80 {
				at := now.Add(-time.Duration(rnd.IntN(8*60)) * time.Minute)
				received := at.Add(time.Duration(rnd.IntN(120)) * time.Second)
				if received.After(now) {
					received = now
				}
				all = append(all, arrived(received, failures(fmt.Sprintf("admin-%d", rnd.IntN(3)), at, 1))...)
			}
			run := func(batches func() int) (string, map[string]time.Time) {
				root, rules := siemSite(t, nil)
				put(t, rules+"/spray.yml", strings.Replace(sprayCorrelation, "gte: 5", condition, 1))
				for i := 0; i < len(all); {
					n := min(batches(), len(all)-i)
					appendEvents(t, root, all[i:i+n])
					i += n
					if _, err := pass(t, root, rules, 0); err != nil {
						t.Fatal(err)
					}
				}
				reg, _, err := finding.Load(findingsPath(root))
				if err != nil {
					t.Fatal(err)
				}
				return root, reg.Windows()
			}
			one, want := run(func() int { return len(all) })
			many, got := run(func() int { return 1 + rnd.IntN(12) })
			windows += len(want)
			for w := range want {
				if _, ok := got[w]; !ok {
					t.Errorf("%s, seed %d: %s was missed", condition, seed, w)
				}
			}
			counted := 0
			for _, f := range correlated(t, many) {
				counted += f.Seen
			}
			if counted != len(got) {
				t.Errorf("%s, seed %d: %d windows were counted %d times", condition, seed, len(got), counted)
			}
			for i := range 3 {
				who := fmt.Sprintf("admin-%d", i)
				if a, b := timesSeen(t, one, rule, who), timesSeen(t, many, rule, who); a != b {
					t.Errorf("%s, seed %d: %s was counted %d times in one run and %d in many", condition, seed, who, a, b)
				}
			}
		}
		if windows == 0 {
			t.Errorf("%s: there was no window to miss", condition)
		}
	}
}

// What a person has judged is theirs: a finding looking back opened, and
// somebody called expected, is not given to the automations when it happens.
func TestWhatAPersonHasJudgedIsKeptFromTheAutomations(t *testing.T) {
	for state, given := range map[string]int{"": 1, "benign": 0, "accepted": 0, "fixed": 1} {
		root, rules := siemSite(t, failures("ordinary", closedWindow(), 1))
		runRules(t, root, rules)
		passedOver(t, root, failures("admin-backup", closedWindow().Add(-24*time.Hour), 1))
		if sum, err := pass(t, root, rules, 72*time.Hour); err != nil || sum.OpenedAgain != 1 || len(sum.New) != 0 {
			t.Fatalf("looking back: %+v %v", sum, err)
		}
		args := []string{"decide", theFinding(t, root, rule, "admin-backup").ID, state, "--because", "the backup account does this"}
		if state == "accepted" {
			args = append(args, "--until", time.Now().AddDate(0, 1, 0).Format("2006-01-02"))
		}
		if state != "" {
			if err := cmdFinding(root, args); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		appendEvents(t, root, failures("admin-backup", time.Now().UTC(), 1))
		if sum, err := pass(t, root, rules, 0); err != nil || len(sum.New) != given {
			t.Errorf("a person said %q, and the automations were given %d findings: %v", state, len(sum.New), err)
		}
	}
}

// beside puts a rule that looks for few events beside the one that looks for
// many. It waits for the slowest event there ever was, and the other must not
// be taken back with it.
func beside(t *testing.T, rules string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(rules, "quiet.yml"), []byte(strings.NewReplacer(
		"corr.privileged-spray", "corr.quiet", "gte: 5", "lt: 1").Replace(sprayCorrelation)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// slowHistory is what a tool brings that is connected with weeks of history.
func slowHistory() []labelled {
	now := time.Now().UTC()
	var out []labelled
	for i := range 40 {
		out = append(out, arrived(now, failures("somebody", now.Add(-25*24*time.Hour+time.Duration(i)*time.Hour), 1))...)
	}
	return out
}

func TestAWindowIsRaisedOnceBesideARuleThatWaitsForWeeks(t *testing.T) {
	root, rules := corrSite(t, nil)
	beside(t, rules)
	appendEvents(t, root, failures("admin-dana", closedWindow().Add(-20*24*time.Hour), 5))
	appendEvents(t, root, failures("ordinary", closedWindow(), 40))
	runRules(t, root, rules)
	appendEvents(t, root, slowHistory())
	appendEvents(t, root, failures("admin-eve", closedWindow().Add(time.Hour), 5))
	for range 3 {
		runRules(t, root, rules)
	}
	// And the rule that looks for many does not wait for weeks with it.
	got := correlated(t, root)
	if len(got) != 2 {
		t.Errorf("%d windows are found, not two", len(got))
	}
	for _, f := range got {
		if f.Seen != 1 {
			t.Errorf("the window about %s is counted %d times", f.Entity.Value, f.Seen)
		}
	}
}

// A device whose clock is hours ahead says its events happened after they
// arrived. Stored late, they are read from when they arrived.
func TestADeviceWhoseClockIsAheadIsCorrelatedWhenItIsStoredLate(t *testing.T) {
	root, rules := corrSite(t, failures("ordinary", closedWindow(), 40))
	runRules(t, root, rules)
	w0 := closedWindow().Add(-3 * time.Hour)
	appendEvents(t, root, arrived(w0.Add(-3*time.Hour), failures("admin-dana", w0, 5)))
	runRules(t, root, rules)
	if got := correlated(t, root); len(got) != 1 {
		t.Errorf("five failures in one window, stored late: %+v", got)
	}
}

// A source is connected with days of history, beside a rule that looks for
// few events and so waits as long as the slowest source. What it says of
// those days is decided once the store waits no longer.
func TestARuleThatWaitsDecidesTheHistoryOfANewSource(t *testing.T) {
	root, rules := corrSite(t, nil)
	if err := os.WriteFile(filepath.Join(rules, "quiet.yml"), []byte(strings.NewReplacer(
		"corr.privileged-spray", "corr.quiet", "gte: 5", "lt: 2").Replace(sprayCorrelation)), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	quick := func(n int, from time.Time) {
		t.Helper()
		var out []labelled
		for i := range n {
			at := from.Add(time.Duration(i) * time.Millisecond)
			e := signIn("okta/system", "busy", telemetry.DispositionFailed, "sign-in failed", at)
			e.Received = at.Add(time.Second)
			out = append(out, labelled{"busy", true, e})
		}
		appendEvents(t, root, out)
		runRules(t, root, rules)
	}
	quick(200, now.Add(-20*time.Minute))
	var history []labelled
	for i := range 36 {
		history = append(history, failures(fmt.Sprintf("admin-%02d", i), now.Add(-74*time.Hour+time.Duration(i)*2*time.Hour), 1)...)
	}
	appendEvents(t, root, arrived(now, history))
	runRules(t, root, rules)
	quick(6000, now.Add(-10*time.Minute))
	runRules(t, root, rules)
	found := map[string]int{}
	for _, f := range queue(t, root) {
		if f.Source == "corr.quiet" {
			found[f.Entity.Value] = f.Seen
		}
	}
	for i := range 36 {
		if who := fmt.Sprintf("admin-%02d", i); found[who] != 1 {
			t.Errorf("the one failure of %s is found %d times", who, found[who])
		}
	}
}

// A file of events that were all read is deleted by hand, or by a clean-up
// that was cut off before the index was written. Nothing in it is wanted.
func TestAReadFileThatIsGoneStopsNoRun(t *testing.T) {
	root, rules := siemSite(t, failures("admin-old", closedWindow(), 3))
	runRules(t, root, rules)
	sp, err := openSpool(root, spool.Options{})
	if err != nil {
		t.Fatal(err)
	}
	old := sp.Segments()[0].Name
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, root, failures("admin-mid", time.Now().UTC().Add(-3*time.Minute), 1))
	runRules(t, root, rules)
	if err := os.Remove(filepath.Join(spoolDir(root), old)); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, root, failures("admin-new", time.Now().UTC().Add(-2*time.Minute), 1))
	for range 2 {
		if _, err := pass(t, root, rules, 0); err != nil {
			t.Fatal(err)
		}
	}
	if n := timesSeen(t, root, rule, "admin-new"); n != 1 {
		t.Errorf("what was stored afterwards is found %d times", n)
	}
	if n := timesSeen(t, root, rule, "admin-old"); n != 3 {
		t.Errorf("what was in it is counted %d times", n)
	}
}

// A window of weeks ago that looking back opened stays old news.
func TestAnOldWindowStartsNoAutomationWhenASlowSourceIsConnected(t *testing.T) {
	root, rules := corrSite(t, nil)
	beside(t, rules)
	appendEvents(t, root, failures("ordinary", closedWindow(), 40))
	runRules(t, root, rules)
	passedOver(t, root, failures("admin-dana", closedWindow().Add(-20*24*time.Hour), 5))
	if sum, err := pass(t, root, rules, 60*24*time.Hour); err != nil || len(sum.New) != 0 || len(correlated(t, root)) != 1 {
		t.Fatalf("%+v %v", sum, err)
	}
	appendEvents(t, root, slowHistory())
	for range 3 {
		if sum, err := pass(t, root, rules, 0); err != nil || len(sum.New) != 0 {
			t.Fatalf("the automations were given %+v: %v", sum.New, err)
		}
	}
}

// What was raised is remembered as long as something stored late can have it
// decided again, and no longer.
func TestWhatWasRaisedIsRememberedAsLongAsItCanComeAgain(t *testing.T) {
	root, rules := corrSite(t, nil)
	w0 := closedWindow().Add(-6 * 24 * time.Hour)
	appendEvents(t, root, failures("admin-old", closedWindow().Add(-30*24*time.Hour), 5))
	appendEvents(t, root, failures("admin-dana", w0, 5))
	appendEvents(t, root, failures("ordinary", closedWindow(), 40))
	runRules(t, root, rules)
	runRules(t, root, rules)
	reg, _, err := finding.Load(findingsPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(reg.Windows()); n != 1 {
		t.Errorf("%d windows are remembered, not the one of six days ago alone: %v", n, reg.Windows())
	}
	appendEvents(t, root, arrived(time.Now().UTC(), failures("admin-eve", w0, 1)))
	runRules(t, root, rules)
	for _, f := range correlated(t, root) {
		if f.Seen != 1 {
			t.Errorf("the window about %s is counted %d times", f.Entity.Value, f.Seen)
		}
	}
}

// The windows a version before 0.2.3 raised are taken over by the first run
// that has a correlation to hold against them, and not lost before.
func TestTheWindowsAnEarlierVersionRaisedAreTakenOver(t *testing.T) {
	// Recent enough for the next run to decide it again.
	root, rules := corrSite(t, failures("admin-dana", time.Now().UTC().Add(-45*time.Minute).Truncate(15*time.Minute), 5))
	runRules(t, root, rules)
	reg, cursors, err := finding.Load(findingsPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if err := saveJSONFile(correlatedPath(root), reg.Windows()); err != nil || len(reg.Windows()) != 1 {
		t.Fatal(reg.Windows(), err)
	}
	reg.SetWindows(nil)
	for _, p := range []string{detectCursor, intelCursor, correlateCursor} {
		reg.SetReadTo(p, nil)
	}
	if err := finding.Save(findingsPath(root), reg, cursors); err != nil {
		t.Fatal(err)
	}
	for _, ring := range []string{"off", "live"} {
		if err := cmdDetect(root, []string{"ring", "corr.privileged-spray", ring, "--because", "tuning", "--rules", rules}); err != nil {
			t.Fatal(err)
		}
		runRules(t, root, rules)
		runRules(t, root, rules)
	}
	if got := correlated(t, root); len(got) != 1 || got[0].Seen != 1 {
		t.Errorf("one window is counted %d times", got[0].Seen)
	}
	if fileExists(correlatedPath(root)) {
		t.Error("the file is still there after it was taken over")
	}
}

// What an indicator added today finds is as old as what looking back finds,
// and is news when it happens again.
func TestWhatANewIndicatorFoundIsNewsOnceItHappens(t *testing.T) {
	root, rules := siemSite(t, []labelled{went("sam", "203.0.113.9", 3000, "connect")})
	runRules(t, root, rules)
	for _, bad := range []string{"203.0.113.9", "192.0.2.77"} {
		if err := cmdIntel(root, []string{"add", bad, "--source", "cert"}); err != nil {
			t.Fatal(err)
		}
	}
	if sum, err := pass(t, root, rules, 0); err != nil || len(sum.New) != 0 {
		t.Fatalf("what was found in the past was given to the automations: %+v %v", sum, err)
	}
	appendEvents(t, root, []labelled{went("sam", "203.0.113.9", 1, "connect")})
	if sum, err := pass(t, root, rules, 0); err != nil || len(sum.New) != 1 {
		t.Errorf("it happened, and the automations were given %d findings: %v", len(sum.New), err)
	}
}

// An older copy of the store put back, which grew past what was read of the
// newer one before the next run.
func TestAnOlderCopyThatGrewIsRead(t *testing.T) {
	root, rules := siemSite(t, nil)
	add := func(who string, n int) {
		sp, err := openSpool(root, spool.Options{})
		if err != nil {
			t.Fatal(err)
		}
		// Released and not closed, so that its last segment is still open.
		defer sp.Release()
		for _, e := range failures(who, time.Now().UTC(), n) {
			if _, err := sp.Append(e.event); err != nil {
				t.Fatal(err)
			}
		}
	}
	run := func() {
		sp, err := openSpool(root, spool.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer sp.Release()
		if _, err := detectPass(root, rules, 0, 0, &Caller{Name: "somebody", Kind: audit.KindHuman}, sp); err != nil {
			t.Error(err)
		}
	}
	add("admin-a", 3)
	run()
	copied := filepath.Join(t.TempDir(), "copy")
	if err := os.CopyFS(copied, os.DirFS(spoolDir(root))); err != nil {
		t.Fatal(err)
	}
	add("admin-a", 6)
	run()
	if err := os.RemoveAll(spoolDir(root)); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(spoolDir(root), os.DirFS(copied)); err != nil {
		t.Fatal(err)
	}
	add("admin-newer", 20)
	run()
	if n := timesSeen(t, root, rule, "admin-newer"); n != 20 {
		t.Errorf("%d of the 20 events stored after the copy was put back were read", n)
	}
}

// Events too old for their windows to be decided again are counted where the
// server's own runs are written down, too.
func TestARunWritesDownWhatCameTooLate(t *testing.T) {
	root, rules := corrSite(t, failures("ordinary", closedWindow(), 40))
	runRules(t, root, rules)
	// The two nobody correlates are not counted: none of them could matter.
	appendEvents(t, root, arrived(time.Now().UTC(), append(failures("admin-dana", time.Now().UTC().Add(-9*24*time.Hour), 3),
		went("sam", "203.0.113.9", 9*24*60, "connect"), went("sam", "203.0.113.9", 9*24*60, "connect"))))
	if _, err := pass(t, root, rules, 0); err != nil {
		t.Fatal(err)
	}
	all, err := audit.Read(auditPath(root))
	if err != nil {
		t.Fatal(err)
	}
	last := ""
	for _, e := range all {
		if e.Action == "detect.run" {
			last = e.Detail["correlation_late"]
		}
	}
	if last != "3" {
		t.Errorf("the run says that %q events came too late, not 3", last)
	}
}

// The same with a rule of each kind side by side, one that looks for many and
// one that looks for few, and a source connected half-way that brings days of
// history: every window of both, once.
func TestRunsInBetweenFindTheHistoryOfANewSource(t *testing.T) {
	for seed := range uint64(3) {
		rnd := rand.New(rand.NewPCG(seed, 23))
		now := time.Now().UTC()
		made := func(n, minutes int, received func(at time.Time) time.Time) (out []labelled) {
			for range n {
				at := now.Add(-time.Duration(20+rnd.IntN(minutes)) * time.Minute)
				out = append(out, arrived(received(at), failures(fmt.Sprintf("admin-%d", rnd.IntN(3)), at, 1+rnd.IntN(2)))...)
			}
			return out
		}
		soon := func(at time.Time) time.Time { return at.Add(time.Second) }
		live := made(40, 8*60, soon)
		history := made(60, 6*24*60, func(time.Time) time.Time { return now })
		var quick []labelled
		for i := range 6000 {
			at := now.Add(-10*time.Minute + time.Duration(i)*time.Millisecond)
			quick = append(quick, arrived(soon(at), failures("busy", at, 1))...)
		}
		run := func(batches ...[]labelled) (int, map[string]time.Time) {
			root, rules := siemSite(t, nil)
			put(t, rules+"/many.yml", strings.Replace(sprayCorrelation, "gte: 5", "gte: 2", 1))
			put(t, rules+"/few.yml", strings.NewReplacer("corr.privileged-spray", "corr.quiet", "gte: 5", "lt: 2").Replace(sprayCorrelation))
			for _, b := range append(batches, quick, nil) {
				appendEvents(t, root, b)
				if _, err := pass(t, root, rules, 0); err != nil {
					t.Fatal(err)
				}
			}
			reg, _, err := finding.Load(findingsPath(root))
			if err != nil {
				t.Fatal(err)
			}
			counted := 0
			for _, f := range queue(t, root) {
				if strings.HasPrefix(f.Source, "corr.") {
					counted += f.Seen
				}
			}
			return counted, reg.Windows()
		}
		_, want := run(slices.Concat(live, history))
		var many [][]labelled
		for i := 0; i < len(live); i += 9 {
			if many = append(many, live[i:min(i+9, len(live))]); i == 18 {
				many = append(many, history)
			}
		}
		counted, got := run(many...)
		for w := range want {
			if _, ok := got[w]; !ok {
				t.Errorf("seed %d: %s was missed", seed, w)
			}
		}
		if len(want) < 20 || counted != len(got) {
			t.Errorf("seed %d: %d windows to find; %d found and counted %d times", seed, len(want), len(got), counted)
		}
	}
}
