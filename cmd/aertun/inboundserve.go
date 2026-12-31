// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/aertun/aertun/internal/seal"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aertun/aertun/internal/agentreg"
	"github.com/aertun/aertun/internal/atomicfile"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/automate"
	"github.com/aertun/aertun/internal/collector"
	"github.com/aertun/aertun/internal/deadletter"
	"github.com/aertun/aertun/internal/detect"
	"github.com/aertun/aertun/internal/fetch"
	"github.com/aertun/aertun/internal/inbound"
	"github.com/aertun/aertun/internal/oidc"
	"github.com/aertun/aertun/internal/otlp"
	"github.com/aertun/aertun/internal/source"
	"github.com/aertun/aertun/internal/spool"
	"github.com/aertun/aertun/internal/ssf"
	"github.com/aertun/aertun/internal/telemetry"
	"github.com/aertun/aertun/internal/upkeep"
)

// Events pushed to the server, the moment they happen.
//
// A feed's endpoint is /feeds/NAME on the admin. What arrives is proved
// (internal/inbound, internal/ssf), stored in the event store like anything
// collected, read by the rules at once, and — when it says something a rule
// can act on — put to the automations as a signal. See internal/inbound for
// how each kind proves where it came from.

// spoolMu is the server's one way to the event store. Everything in this
// process that writes there takes it, because two handles on one store each
// keep their own index, and whichever saves last would lose the other's
// segments.
var spoolMu sync.Mutex

// withSpool opens the store, does fn and lets the store go without sealing
// the segment, so the next writer adds to it rather than starting another.
func withSpool(root string, fn func(*spool.Spool) error) error {
	spoolMu.Lock()
	defer spoolMu.Unlock()
	return useSpool(root, fn)
}

func useSpool(root string, fn func(*spool.Spool) error) error {
	sp, err := openSpool(root, spool.Options{})
	if err != nil {
		return err
	}
	ferr := fn(sp)
	if rerr := sp.Release(); ferr == nil {
		ferr = rerr
	}
	return ferr
}

// detectInServer runs the rules over what has arrived and gives what they
// raise to the automations. A site with no rules has nothing to run, which
// is not a failure here; anything else that stops the pass is recorded.
func detectInServer(root string, sp *spool.Spool) {
	_, _ = detectAs(root, sp, "detect-on-arrival")
}

// detectAs runs one pass as a service with the name given, and says how
// many findings it opened.
func detectAs(root string, sp *spool.Spool, name string) (int, error) {
	caller := &Caller{Name: name, Kind: audit.KindService, Verified: true}
	sum, err := detectPass(root, "", 0, 0, caller, sp)
	if errors.Is(err, errNoRules) {
		return 0, nil
	}
	if sum == nil {
		record(root, audit.Record{Action: "detect.run", Resource: "/findings", Outcome: audit.Failure,
			Principal: caller.Name, Kind: caller.Kind, Model: caller.Model, Verified: true,
			Detail: map[string]string{"error": onOneLine(err.Error())}})
		return 0, err
	}
	// A pass that ran with an error (aertun's own records not all stored)
	// recorded itself; what it raised goes to the automations all the same.
	automateFindings(root, sum.New)
	return len(sum.New), err
}

// detectJob runs the rules over Aertun's own log on the server's timer.
//
// The rules about aertun itself, what agents did and the correlations
// across them ran when somebody typed `aertun detect run`, when a feed
// pushed events, or when scheduled collection brought some in. An
// installation that governs agents and collects from nowhere ran none of
// them, and nothing was checked in a quiet hour even where collection was
// set up. Now each tick in which the log has grown past what the rules
// last read runs a pass, and what it raises goes to the automations like
// anything that arrives.
func detectJob(root string) upkeep.Job {
	return upkeep.Job{Name: "detect", Do: func(now time.Time) (int, error) {
		grew, err := selfLogGrew(root)
		if err != nil || !grew {
			return 0, err
		}
		opened := 0
		err = withSpool(root, func(sp *spool.Spool) error {
			n, derr := detectAs(root, sp, "detect-schedule")
			opened = n
			return derr
		})
		return opened, err
	}}
}

// -- feeds, kept --------------------------------------------------------------

func inboundDir(root string) string        { return filepath.Join(root, "inbound") }
func feedsPath(root string) string         { return filepath.Join(inboundDir(root), "feeds.json") }
func feedStatusPath(root string) string    { return filepath.Join(inboundDir(root), "status.json") }
func feedSecretName(name string) string    { return "inbound-" + name }
func feedSourceName(f inbound.Feed) string { return "feed/" + f.Name }

var feedsMu sync.Mutex

func loadFeeds(root string) (map[string]inbound.Feed, error) {
	out := map[string]inbound.Feed{}
	b, err := os.ReadFile(feedsPath(root))
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s is unreadable: %w", feedsPath(root), err)
	}
	return out, nil
}

func saveFeeds(root string, m map[string]inbound.Feed) error {
	if err := os.MkdirAll(inboundDir(root), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(feedsPath(root), b, 0o600)
}

// changeFeed reads, changes and writes one feed under the lock.
func changeFeed(root, name string, fn func(*inbound.Feed) error) error {
	feedsMu.Lock()
	defer feedsMu.Unlock()
	m, err := loadFeeds(root)
	if err != nil {
		return err
	}
	f, ok := m[name]
	if !ok {
		return fmt.Errorf("there is no feed %q (aertun inbound list)", name)
	}
	if err := fn(&f); err != nil {
		return err
	}
	m[name] = f
	return saveFeeds(root, m)
}

// inboundStatus is what a feed has done, for the screen and the command.
type inboundStatus struct {
	Deliveries int         `json:"deliveries"`
	Records    int         `json:"records"`
	Stored     int         `json:"stored"`
	Known      int         `json:"known"`
	Missed     int         `json:"missed"`
	Field      string      `json:"field,omitempty"`
	Signals    int         `json:"signals"`
	Refused    int         `json:"refused"`
	LastAt     time.Time   `json:"last_at,omitempty"`
	LastRefuse time.Time   `json:"last_refused,omitempty"`
	Why        string      `json:"why,omitempty"`
	Error      string      `json:"error,omitempty"`
	Seen       []string    `json:"seen,omitempty"`
	Recent     []signalRow `json:"recent,omitempty"`
}

// signalRow is one signal as the screen lists it.
type signalRow struct {
	At       time.Time `json:"at"`
	Type     string    `json:"type"`
	Person   string    `json:"person"`
	Severity string    `json:"severity"`
	Reason   string    `json:"reason,omitempty"`
}

func loadFeedStatus(root string) (map[string]*inboundStatus, error) {
	out := map[string]*inboundStatus{}
	b, err := os.ReadFile(feedStatusPath(root))
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s is unreadable: %w", feedStatusPath(root), err)
	}
	return out, nil
}

// -- the endpoint -------------------------------------------------------------

// inboundServer answers /feeds/NAME.
type inboundServer struct {
	root string
	now  func() time.Time
	seen inbound.Seen
	// keyClient reads a transmitter's keys.
	keyClient *fetch.Client

	mu        sync.Mutex
	status    map[string]*inboundStatus
	receivers map[string]cachedReceiver
	// streams are the audit streams' receivers, by feed.
	streams map[string]*heldStream
	queue   []pushed
	// failing is how many queued deliveries are waiting on a store that
	// failed: while any are, a request does not try the store itself.
	failing int
	signals []automate.Event
	rate    map[string]*rateWindow
	// large are the places for a body over smallBody, from its reading until
	// its delivery is handled.
	large chan struct{}
	// waiting is how many deliveries of each feed were taken and are not
	// yet stored or given up on, and marked the feeds the disk says it of,
	// for the next start to read should this one be cut short.
	waiting map[string]int
	marked  map[string]bool
	// broke is when a delivery that broke off was last kept count of, by
	// feed.
	broke map[string]time.Time
	work  chan struct{}
	dirty bool
	// fresh is that events were stored since the rules last ran, by the
	// worker or by a delivery that found the store free.
	fresh bool
	// sealing are the digests of records delivered on sealing feeds and not
	// yet committed, by feed: committed together, one audit entry for each
	// feed every tick, rather than one for every delivery.
	sealing map[string]*sealQueue
}

// sealQueue is one feed's records waiting to be sealed.
type sealQueue struct {
	feed    inbound.Feed
	digests []string
	seen    map[string]bool
}

type cachedReceiver struct {
	key string
	r   *ssf.Receiver
}

// pushed is one delivery waiting for the store.
type pushed struct {
	feed inbound.Feed
	docs []any
	set  *ssf.SET
	at   time.Time
	// tries is how many times storing it has failed, and failedAt when it
	// first did.
	tries    int
	failedAt time.Time
}

// inboundStopWait bounds how long the server waits, when it stops, for the
// worker's last pass over what waits.
const inboundStopWait = 30 * time.Second

// storeRetryFor is how long a delivery whose store keeps failing is tried
// again, on every pass and at least every tick, before it is given up on,
// loudly: long enough to outlast a disk being cleared, short enough that a
// queue held in memory does not wait on a store that is not coming back.
const storeRetryFor = time.Hour

// records is how many records a delivery carried, for a record that it was
// given up on: a shared signal is one.
func (p pushed) records() int {
	if p.set != nil {
		return 1
	}
	return len(p.docs)
}

// recordDropped says, in the audit log, that a delivery was given up on, and
// of which system, which is not to be asked of the feed once it is removed.
func (s *inboundServer) recordDropped(p pushed, why string) {
	s.recordLost(p.feed.Name, feedSource(p.feed), p.records(), p.tries, why)
}

func (s *inboundServer) recordLost(feed, source string, records, tries int, why string) {
	record(s.root, audit.Record{Action: "inbound.dropped", Resource: "/feeds/" + feed,
		Outcome: audit.Failure, Principal: automateBy, Kind: audit.KindService, Verified: true,
		Detail: map[string]string{"feed": feed, "source": source, "records": fmt.Sprint(records),
			"tries": fmt.Sprint(tries), "why": why}})
}

// waitingDir holds a file for each feed that had deliveries taken and not
// stored, naming the system they came from.
func waitingDir(root string) string { return filepath.Join(inboundDir(root), "waiting") }

// mark writes that a feed has deliveries waiting, before its sender is told
// that they were received. A server that is killed says nothing on its way
// out, and what it held in memory would otherwise be gone without a word.
// Under s.mu, and only when a feed starts to wait.
func (s *inboundServer) mark(f inbound.Feed) {
	if s.waiting[f.Name] == 0 || s.marked[f.Name] {
		return
	}
	err := os.MkdirAll(waitingDir(s.root), 0o700)
	if err == nil {
		err = atomicfile.Write(filepath.Join(waitingDir(s.root), f.Name), []byte(feedSource(f)), 0o600)
	}
	if err != nil {
		s.statusOf(f.Name).Error = err.Error()
		s.dirty = true
		return
	}
	s.marked[f.Name] = true
}

// settled counts a delivery as stored or given up on. Under s.mu.
func (s *inboundServer) settled(f inbound.Feed) {
	if s.waiting[f.Name] > 0 {
		s.waiting[f.Name]--
	}
	if s.waiting[f.Name] == 0 && s.marked[f.Name] && os.Remove(filepath.Join(waitingDir(s.root), f.Name)) == nil {
		delete(s.marked, f.Name)
	}
}

// cutShort records what the last server had taken and not stored when it
// ended without a word.
func (s *inboundServer) cutShort() {
	left, _ := os.ReadDir(waitingDir(s.root))
	for _, e := range left {
		at := filepath.Join(waitingDir(s.root), e.Name())
		source, err := os.ReadFile(at)
		if err != nil || !inbound.ValidName(e.Name()) {
			continue
		}
		s.recordLost(e.Name(), string(source), 1, 0,
			"the server ended before one or more deliveries it had taken were stored")
		_ = os.Remove(at)
	}
}

type rateWindow struct {
	start time.Time
	n     int
}

// feedRate is how many deliveries a feed may make in a minute. Okta's cap
// is 400,000 events a day across every hook, a few a second; this is far
// above anything legitimate and far below what fills a disk.
const feedRate = 3000

// queueCap bounds what waits in memory while the store is busy.
const queueCap = 10_000

func newInboundServer(root string) *inboundServer {
	c := fetch.New()
	c.Purpose = "signals"
	c.UserAgent = "aertun/1 (+shared signals receiver)"
	s := &inboundServer{root: root, now: time.Now, keyClient: c, receivers: map[string]cachedReceiver{},
		rate: map[string]*rateWindow{}, large: make(chan struct{}, 4), work: make(chan struct{}, 1),
		waiting: map[string]int{}, marked: map[string]bool{}, broke: map[string]time.Time{}}
	s.cutShort()
	// From here what a feed is sent and cannot be read is kept.
	if err := deadLetters(root).Begin(s.now()); err != nil {
		record(root, audit.Record{Action: "inbound.store", Resource: "/feeds", Outcome: audit.Failure,
			Principal: automateBy, Kind: audit.KindService, Verified: true,
			Detail: map[string]string{"error": onOneLine("dead letters: " + err.Error())}})
	}
	if st, err := loadFeedStatus(root); err == nil {
		s.status = st
	} else {
		s.status = map[string]*inboundStatus{}
	}
	return s
}

// run is the worker: it takes what waits, stores it, runs the rules and the
// automations, and writes the status. It stops with ctx.
func (s *inboundServer) run(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			s.process()
			// What still could not be stored is lost with the process, and
			// is said to be.
			s.mu.Lock()
			left := s.queue
			s.queue = nil
			s.mu.Unlock()
			for _, p := range left {
				s.recordDropped(p, "the server stopped before it could be stored")
				s.mu.Lock()
				s.settled(p.feed)
				s.mu.Unlock()
			}
			s.sealPending(false)
			s.flush()
			return
		case <-s.work:
			// A burst arrives as several deliveries; one pass takes them all.
			select {
			case <-ctx.Done():
			case <-time.After(300 * time.Millisecond):
			}
			s.process()
			// A full batch is sealed at once; the rest wait for the tick.
			s.sealPending(true)
			s.flush()
		case <-tick.C:
			// A delivery waiting on a failed store is tried again at least
			// this often, even on a feed that has gone quiet.
			s.mu.Lock()
			waiting := len(s.queue) > 0
			s.mu.Unlock()
			if waiting {
				s.process()
			}
			s.sealPending(false)
			s.flush()
		}
	}
}

func (s *inboundServer) poke() {
	select {
	case s.work <- struct{}{}:
	default:
	}
}

// process stores what waits, runs the rules over it, then the automations.
func (s *inboundServer) process() {
	err := withSpool(s.root, func(sp *spool.Spool) error {
		s.drain(sp)
		s.mu.Lock()
		fresh := s.fresh
		s.fresh = false
		s.mu.Unlock()
		if fresh {
			detectInServer(s.root, sp)
		}
		return nil
	})
	if err != nil {
		record(s.root, audit.Record{Action: "inbound.store", Resource: "/feeds", Outcome: audit.Failure,
			Principal: automateBy, Kind: audit.KindService, Verified: true,
			Detail: map[string]string{"error": onOneLine(err.Error())}})
	}
	s.mu.Lock()
	sigs := s.signals
	s.signals = nil
	s.mu.Unlock()
	if len(sigs) == 0 {
		return
	}
	engine := automationEngine(s.root)
	for _, ev := range sigs {
		_, _ = engine.Handle(ev)
	}
}

// drain writes what waits into sp, under spoolMu, and reports how many
// events it stored.
func (s *inboundServer) drain(sp *spool.Spool) int {
	s.mu.Lock()
	q := s.queue
	s.queue = nil
	s.mu.Unlock()
	if len(q) == 0 {
		return 0
	}
	aliases, _ := loadAliases(s.root)
	if aliases == nil {
		aliases = map[string]alias{}
	}
	stored, learned := 0, false
	var again []pushed
	for _, p := range q {
		n, l, failed := s.store(sp, p, aliases)
		stored += n
		learned = learned || l
		if !failed {
			s.mu.Lock()
			s.settled(p.feed)
			s.mu.Unlock()
			continue
		}
		// The sender was told it was received, so it is not dropped on a
		// store that failed: it waits for the next pass, and only once it
		// has failed for storeRetryFor is it given up, with a record saying
		// so.
		p.tries++
		if p.failedAt.IsZero() {
			p.failedAt = s.now()
		}
		if s.now().Sub(p.failedAt) < storeRetryFor {
			again = append(again, p)
			continue
		}
		s.recordDropped(p, "its store failed for "+storeRetryFor.String())
		s.mu.Lock()
		s.settled(p.feed)
		s.mu.Unlock()
	}
	s.mu.Lock()
	s.queue = append(again, s.queue...)
	s.failing = len(again)
	s.mu.Unlock()
	if learned {
		_ = saveAliases(s.root, aliases)
	}
	if stored > 0 {
		s.mu.Lock()
		s.fresh = true
		s.mu.Unlock()
	}
	return stored
}

// store maps one delivery into events and appends them, and turns what it
// says into signals for the automations. It reports a delivery whose
// events were not stored (its mapping could not be loaded, or the append
// failed), so it can be tried again, with nothing about it remembered as
// seen.
func (s *inboundServer) store(sp *spool.Spool, p pushed, aliases map[string]alias) (int, bool, bool) {
	s.mu.Lock()
	st := s.statusOf(p.feed.Name)
	s.mu.Unlock()
	var events []telemetry.Event
	var digests []string
	var sigs []automate.Event
	// mapped is what mapping the delivery found, applied to the feed's
	// status only once its events are stored.
	var mapped *collectStatus
	learned := false
	switch {
	case p.set != nil:
		e, sig := setEvent(p.feed, p.set, aliases, p.at)
		events = append(events, e)
		if sig != nil {
			sigs = append(sigs, *sig)
		}
	default:
		src, err := s.mapping(p.feed)
		if err != nil {
			s.mu.Lock()
			st.Error = err.Error()
			s.dirty = true
			s.mu.Unlock()
			return 0, false, true
		}
		s.mu.Lock()
		cs := collectStatus{Seen: slices.Clone(st.Seen)}
		s.mu.Unlock()
		events, digests = mapRecords(src, p.docs, &cs, aliases, p.at)
		learned = cs.learned
		mapped = &cs
		if p.feed.Kind == inbound.Okta {
			for _, d := range p.docs {
				m, _ := d.(map[string]any)
				if sig := oktaSignalEvent(p.feed, m, p.at); sig != nil {
					sigs = append(sigs, *sig)
				}
			}
		}
	}
	// One batch for one push: the writer's lock and the index's save are
	// taken once, and a bad event refuses the whole push rather than
	// leaving half of it stored around the failure. AppendBatch writes the
	// lines before it syncs and saves its index, so a failure can leave
	// some or all of them stored: those count as stored, and only a
	// delivery with events not written is tried again, for the rest.
	into, serr := sp.AppendBatch(events)
	written := writtenOf(into, len(events), serr)
	appended := written == len(events)
	// Sealed whether or not every record mapped: what is sealed is that the
	// record arrived, which does not depend on reading it.
	if p.feed.Seal && appended {
		if err := s.queueSeal(p.feed, p.docs); err != nil && serr == nil {
			serr = err
		}
	}
	s.mu.Lock()
	st.Stored += written
	var refused []deadletter.Refused
	if mapped != nil {
		// What was written is remembered as seen, so a try again stores
		// only the rest; what mapping found counts once, when all of it is
		// stored.
		st.Seen = remembered(st.Seen, digests[:written])
		if appended {
			st.Records, st.Known, st.Missed = st.Records+mapped.Records, st.Known+mapped.Known,
				st.Missed+mapped.Missed
			if mapped.Field != "" {
				st.Field = mapped.Field
			}
			refused = mapped.refused
		}
	}
	if serr != nil {
		st.Error = serr.Error()
	} else {
		st.Error = ""
	}
	if !appended {
		sigs = nil // raised when the delivery is stored, not each time it is tried
	}
	for _, sig := range sigs {
		st.Signals++
		st.Recent = append([]signalRow{{At: p.at, Type: sig.Fields["type"], Person: sig.Subject,
			Severity: sig.Fields["severity"], Reason: sig.Fields["reason"]}}, st.Recent...)
		if len(st.Recent) > 50 {
			st.Recent = st.Recent[:50]
		}
	}
	s.signals = append(s.signals, sigs...)
	s.dirty = true
	s.mu.Unlock()
	if len(refused) > 0 {
		if src, err := s.mapping(p.feed); err == nil {
			if err := deadLetters(s.root).Add(src.Issuer+"/"+src.Stream, refused, p.at); err != nil {
				s.recordLost(p.feed.Name, src.Issuer+"/"+src.Stream, len(refused), p.tries,
					onOneLine("records that could not be read could not be kept either: "+err.Error()))
			}
		}
	}
	// Tried again only when some of its events were not written. A seal or
	// an index save that failed after they were is reported: trying the
	// delivery again would store a shared signal's event and raise its
	// automation signals a second time.
	return written, learned, !appended
}

// queueSeal takes a delivery's records' digests to be sealed with the feed's
// others. A record that is not one JSON object is no alert and is not
// sealed; one delivered twice is sealed once.
func (s *inboundServer) queueSeal(f inbound.Feed, docs []any) error {
	var digests []string
	for _, d := range docs {
		if _, ok := d.(map[string]any); !ok {
			continue
		}
		b, err := json.Marshal(d)
		if err != nil {
			return err
		}
		digest, err := seal.Digest(b)
		if err != nil {
			return err
		}
		digests = append(digests, digest)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sealing == nil {
		s.sealing = map[string]*sealQueue{}
	}
	q := s.sealing[f.Name]
	if q == nil {
		q = &sealQueue{feed: f, seen: map[string]bool{}}
		s.sealing[f.Name] = q
	}
	for _, d := range digests {
		if !q.seen[d] {
			q.seen[d] = true
			q.digests = append(q.digests, d)
		}
	}
	return nil
}

// sealPending commits what waits to be sealed, one audit entry for each
// feed and each full batch, in the feed's name: the sender proved itself to
// the feed, and the entry says only that these records arrived by now. With
// onlyFull, only a feed holding a full batch is sealed, so a burst does not
// wait for the tick and a trickle is not an entry an alert.
func (s *inboundServer) sealPending(onlyFull bool) {
	s.mu.Lock()
	var ready []*sealQueue
	for name, q := range s.sealing {
		if len(q.digests) == 0 || (onlyFull && len(q.digests) < seal.MaxBatch) {
			continue
		}
		ready = append(ready, q)
		delete(s.sealing, name)
	}
	s.mu.Unlock()
	for _, q := range ready {
		if err := s.seal(q.feed, q.digests); err != nil {
			s.mu.Lock()
			s.statusOf(q.feed.Name).Error = "sealing: " + err.Error()
			s.dirty = true
			s.mu.Unlock()
		}
	}
}

// seal commits digests in batches of at most seal.MaxBatch.
func (s *inboundServer) seal(f inbound.Feed, digests []string) error {
	for len(digests) > 0 {
		n := min(len(digests), seal.MaxBatch)
		b, err := seal.NewBatch(digests[:n])
		if err != nil {
			return err
		}
		digests = digests[n:]
		dir := seal.Dir(s.root)
		existed, err := seal.Save(dir, b)
		if err != nil {
			return err
		}
		detail := seal.Detail(b)
		detail["feed"] = f.Name
		if err := recordE(s.root, audit.Record{Action: seal.ActionSealed, Resource: "/feeds/" + f.Name,
			Outcome: audit.Success, Principal: "feed:" + f.Name, Kind: audit.KindService, Verified: true,
			Detail: detail}); err != nil {
			if !existed {
				_ = seal.Remove(dir, b.Root)
			}
			return err
		}
	}
	return nil
}

// mapping is the source mapping a feed's records go through.
// readsDelivery reports whether a GitHub feed's mapping reads what this
// program makes of a delivery, rather than the body as GitHub sent it, which
// is what one of the operator's own reads, whatever they called it.
func (s *inboundServer) readsDelivery(f inbound.Feed) bool {
	if f.Mapping == "github/audit" {
		return true
	}
	src, err := s.mapping(f)
	return f.Mapping == githubSource && err == nil && src.Time == "arrived"
}

func (s *inboundServer) mapping(f inbound.Feed) (source.Source, error) {
	name := f.Mapping
	if f.Kind == inbound.Okta {
		name = "okta/system"
	}
	return findSource(s.root, name)
}

func (s *inboundServer) statusOf(name string) *inboundStatus {
	st := s.status[name]
	if st == nil {
		st = &inboundStatus{}
		s.status[name] = st
	}
	return st
}

func (s *inboundServer) flush() {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return
	}
	b, err := json.MarshalIndent(s.status, "", " ")
	s.dirty = false
	s.mu.Unlock()
	if err != nil {
		return
	}
	if os.MkdirAll(inboundDir(s.root), 0o700) == nil {
		_ = atomicfile.Write(feedStatusPath(s.root), b, 0o600)
	}
}

// refused counts a delivery that did not prove itself. Not written to the
// audit log one by one: whoever is failing would be choosing how fast it
// grows. The count and the last reason are on the feed's status.
func (s *inboundServer) refused(name, why string) {
	s.mu.Lock()
	st := s.statusOf(name)
	st.Refused++
	st.LastRefuse = s.now().UTC()
	st.Why = why
	s.dirty = true
	s.mu.Unlock()
}

func (s *inboundServer) allow(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	w := s.rate[name]
	if w == nil || now.Sub(w.start) >= time.Minute {
		w = &rateWindow{start: now}
		s.rate[name] = w
	}
	w.n++
	return w.n <= feedRate
}

// accept queues a delivery and stores it now if the store is free.
func (s *inboundServer) accept(p pushed) error {
	s.mu.Lock()
	if len(s.queue) >= queueCap {
		s.mu.Unlock()
		return errors.New("busy")
	}
	s.queue = append(s.queue, p)
	s.waiting[p.feed.Name]++
	st := s.statusOf(p.feed.Name)
	st.Deliveries++
	st.LastAt = p.at
	s.dirty = true
	s.mu.Unlock()
	// Written before the answer when nothing else holds the store, so a
	// sender told "received" was; otherwise right after whoever holds it.
	// Not while deliveries wait on a store that failed: trying it again,
	// with all of them, belongs to the worker, not to a request that would
	// keep its sender waiting.
	s.mu.Lock()
	failing := s.failing > 0
	s.mu.Unlock()
	if !failing && spoolMu.TryLock() {
		func() {
			defer spoolMu.Unlock()
			_ = useSpool(s.root, func(sp *spool.Spool) error {
				s.drain(sp)
				return nil
			})
		}()
	}
	s.mu.Lock()
	s.mark(p.feed)
	s.mu.Unlock()
	s.poke()
	return nil
}

func (s *inboundServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	name := strings.TrimPrefix(r.URL.Path, "/feeds/")
	if !inbound.ValidName(name) {
		http.NotFound(w, r)
		return
	}
	feeds, err := loadFeeds(s.root)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	f, ok := feeds[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	limit := int64(smallBody)
	switch f.Kind {
	case inbound.SSF:
		limit = ssf.MaxToken
	case inbound.AuditStream:
		limit = streamBodyLimit
	case inbound.Webhook, inbound.GitHub:
		limit = webhookBodyLimit
	}
	// Their senders keep what was not taken and send it again, so nothing
	// is lost by turning them away before anything is read. A webhook's
	// sender does not, so what it sent is read and checked first, and one
	// turned away is counted (turnedAway).
	if f.Kind == inbound.SSF || f.Kind == inbound.AuditStream {
		if code, why := s.closed(f); code != 0 {
			w.Header().Set("Retry-After", "60")
			http.Error(w, why, code)
			return
		}
	}
	body, done, code, err := s.body(w, r, limit)
	defer done()
	if err != nil {
		if f.Kind == inbound.Webhook || f.Kind == inbound.GitHub || f.Kind == inbound.Okta {
			s.brokeOff(f, err.Error()+", before it could be checked who sent it")
		}
		http.Error(w, err.Error(), code)
		return
	}
	switch f.Kind {
	case inbound.Okta:
		s.okta(w, r, f, body)
	case inbound.Webhook, inbound.GitHub:
		s.webhook(w, r, f, body)
	case inbound.SSF:
		s.shared(w, r, f, body)
	case inbound.AuditStream:
		s.auditStream(w, r, f, body)
	default:
		http.NotFound(w, r)
	}
}

const (
	// smallBody is what any delivery may be without waiting for a place.
	smallBody = 1 << 20
	// webhookBodyLimit is the largest webhook taken: GitHub sends nothing
	// over twenty-five megabytes, and a push of many commits is one of the
	// deliveries that most needs reading.
	webhookBodyLimit = 25 << 20
	// largeWait is how long a large body waits for a place. GitHub gives up
	// after ten seconds.
	largeWait = 8 * time.Second
	// largeRead is how long one that has a place may take to arrive, so
	// that nobody holds a place by sending slowly.
	largeRead = 10 * time.Second
)

// body reads what was sent. One over smallBody waits for one of a few
// places, so that many at once cannot fill the memory before any of them
// has shown who it is from. done gives the place back, once the delivery is
// handled.
func (s *inboundServer) body(w http.ResponseWriter, r *http.Request, limit int64) (sent []byte, done func(), code int, err error) {
	done = func() {}
	in := http.MaxBytesReader(w, r.Body, limit)
	small, err := io.ReadAll(io.LimitReader(in, smallBody+1))
	if err == nil && len(small) > smallBody {
		wait := time.NewTimer(largeWait)
		defer wait.Stop()
		select {
		case s.large <- struct{}{}:
			done = func() { <-s.large }
		case <-wait.C:
			return nil, done, http.StatusServiceUnavailable, errors.New("too many large deliveries at once")
		}
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(largeRead))
		var rest []byte
		rest, err = io.ReadAll(in)
		small = append(small, rest...)
	}
	var over *http.MaxBytesError
	switch {
	case errors.As(err, &over):
		return nil, done, http.StatusRequestEntityTooLarge, errors.New("the body is too large")
	case err != nil:
		return nil, done, http.StatusBadRequest, errors.New("the body did not arrive whole")
	}
	return small, done, 0, nil
}

// closed is why a feed takes nothing now, zero when it does.
func (s *inboundServer) closed(f inbound.Feed) (int, string) {
	switch {
	case f.Off:
		return http.StatusServiceUnavailable, "this feed is switched off"
	case !s.allow(f.Name):
		return http.StatusTooManyRequests, "too many deliveries"
	}
	return 0, ""
}

// turnedAway answers a delivery that showed who it is from to a feed that
// takes nothing now, and counts it. It is asked after the check, because the
// count of deliveries is a limit on the sender: counted before it, anybody
// could use the minute up with unsigned ones and have the sender's own
// turned away.
func (s *inboundServer) turnedAway(w http.ResponseWriter, f inbound.Feed) bool {
	code, why := s.closed(f)
	if code == 0 {
		return false
	}
	s.notKept(f, why)
	w.Header().Set("Retry-After", "60")
	http.Error(w, why, code)
	return true
}

// notKept counts a delivery that came from a feed's sender, or may have, and
// was not stored. A sender that does not try again leaves nothing else of
// it, and a proof that an identity did nothing has to know there was
// something nobody read.
func (s *inboundServer) notKept(f inbound.Feed, why string) {
	s.refused(f.Name, why)
	src, err := s.mapping(f)
	if err == nil {
		err = deadLetters(s.root).Add(src.Issuer+"/"+src.Stream, []deadletter.Refused{{}}, s.now())
	}
	if err != nil {
		s.recordDropped(pushed{feed: f, docs: []any{nil}}, onOneLine(why+"; "+err.Error()))
	}
}

// brokeOff counts a delivery that ended before it could be checked. It may
// have been the sender's, so it is kept count of, and may have been
// anybody's, so once a minute at most: a stranger does not choose how much
// is written here.
func (s *inboundServer) brokeOff(f inbound.Feed, why string) {
	now := s.now()
	s.mu.Lock()
	again := now.Sub(s.broke[f.Name]) < time.Minute
	if !again {
		s.broke[f.Name] = now
	}
	s.mu.Unlock()
	if again {
		s.refused(f.Name, why)
		return
	}
	s.notKept(f, why)
}

func (s *inboundServer) okta(w http.ResponseWriter, r *http.Request, f inbound.Feed, body []byte) {
	if !inbound.StaticMatches(inbound.BearerOrRaw(r.Header.Get("Authorization")), f.TokenHash) {
		s.refused(f.Name, "the Authorization header does not hold this feed's secret")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodGet:
		b, ok := inbound.OktaChallenge(r)
		if !ok {
			http.Error(w, "a GET here is Okta's verification, with its challenge header", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	case http.MethodPost:
		if s.turnedAway(w, f) {
			return
		}
		d, err := inbound.ParseOkta(body)
		if err != nil {
			s.notKept(f, err.Error())
			http.Error(w, "not an event hook delivery", http.StatusBadRequest)
			return
		}
		if d.EventID != "" && !s.seen.First(f.Name+":"+d.EventID, s.now()) {
			w.WriteHeader(http.StatusOK)
			return
		}
		docs := make([]any, 0, len(d.Data.Events))
		for _, e := range d.Data.Events {
			docs = append(docs, e)
		}
		if err := s.accept(pushed{feed: f, docs: docs, at: s.now().UTC()}); err != nil {
			if d.EventID != "" {
				s.seen.Forget(f.Name + ":" + d.EventID)
			}
			s.notKept(f, "too many deliveries wait for the store")
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "GET or POST", http.StatusMethodNotAllowed)
	}
}

func (s *inboundServer) webhook(w http.ResponseWriter, r *http.Request, f inbound.Feed, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if f.Kind == inbound.Webhook && f.TokenHash != "" && f.Secret == "" {
		s.bearerWebhook(w, r, f, body)
		return
	}
	secrets, err := loadSecrets(s.root)
	secret := secrets[f.Secret]
	if err != nil || secret == "" {
		s.notKept(f, "this feed has no secret to check against")
		http.Error(w, "this feed has no secret to check against", http.StatusServiceUnavailable)
		return
	}
	var id string
	if f.Kind == inbound.GitHub {
		if id, err = inbound.VerifyGitHub(r.Header, body, secret); err == nil {
			// What is signed is the body and not the delivery's name, so
			// another body under a name already seen is another delivery.
			sum := sha256.Sum256(body)
			id += " " + hex.EncodeToString(sum[:])
		}
	} else {
		id, err = inbound.VerifyStandard(r.Header, body, secret, s.now())
	}
	if err != nil {
		s.refused(f.Name, err.Error())
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if s.turnedAway(w, f) {
		return
	}
	if !s.seen.First(f.Name+":"+id, s.now()) {
		w.WriteHeader(http.StatusOK)
		return
	}
	at := s.now().UTC()
	var docs []any
	if f.Kind == inbound.GitHub && s.readsDelivery(f) {
		// A feed added when github/audit was the mapping to name has read
		// nothing since: the audit log is not what a webhook delivers.
		f.Mapping = githubSource
		var rec map[string]any
		if rec, err = inbound.GitHubRecord(r.Header, body, at); err == nil {
			docs = []any{rec}
		}
	} else {
		docs, err = inbound.Records(body)
	}
	if err != nil {
		s.seen.Forget(f.Name + ":" + id)
		s.notKept(f, err.Error())
		http.Error(w, "the body is not JSON records", http.StatusBadRequest)
		return
	}
	if err := s.accept(pushed{feed: f, docs: docs, at: at}); err != nil {
		s.seen.Forget(f.Name + ":" + id)
		s.notKept(f, "too many deliveries wait for the store")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// bearerWebhook takes a delivery from a sender that sets a static secret in
// Authorization and signs nothing. The delivery is named by its body's
// digest, so the same body sent again inside the replay window is answered
// as taken and not stored twice; what a bearer secret cannot show — that the
// body is the one its sender sent — is why such a feed is given out only
// over https.
func (s *inboundServer) bearerWebhook(w http.ResponseWriter, r *http.Request, f inbound.Feed, body []byte) {
	if !inbound.StaticMatches(inbound.BearerOrRaw(r.Header.Get("Authorization")), f.TokenHash) {
		s.refused(f.Name, "the Authorization header does not hold this feed's secret")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if s.turnedAway(w, f) {
		return
	}
	sum := sha256.Sum256(body)
	id := f.Name + ":" + hex.EncodeToString(sum[:])
	if !s.seen.First(id, s.now()) {
		w.WriteHeader(http.StatusOK)
		return
	}
	docs, err := inbound.RecordLines(body)
	if err != nil {
		s.seen.Forget(id)
		s.notKept(f, err.Error())
		http.Error(w, "the body is not JSON records", http.StatusBadRequest)
		return
	}
	if err := s.accept(pushed{feed: f, docs: docs, at: s.now().UTC()}); err != nil {
		s.seen.Forget(id)
		s.notKept(f, "too many deliveries wait for the store")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func setError(w http.ResponseWriter, status int, e *ssf.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(e)
}

func (s *inboundServer) shared(w http.ResponseWriter, r *http.Request, f inbound.Feed, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if f.TokenHash != "" && !inbound.StaticMatches(inbound.BearerOrRaw(r.Header.Get("Authorization")), f.TokenHash) {
		s.refused(f.Name, "the Authorization header does not hold this stream's secret")
		setError(w, http.StatusUnauthorized, &ssf.Error{Code: "authentication_failed", Description: "the push did not carry this stream's authorization"})
		return
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct != "application/secevent+jwt" && ct != "application/jwt" {
		setError(w, http.StatusBadRequest, &ssf.Error{Code: "invalid_request", Description: "a push is a security event token, content type application/secevent+jwt"})
		return
	}
	rcv, err := s.receiver(f)
	if err != nil {
		setError(w, http.StatusServiceUnavailable, &ssf.Error{Code: "access_denied", Description: "this receiver cannot verify events right now"})
		return
	}
	set, err := rcv.Verify(string(body))
	if err != nil {
		var e *ssf.Error
		if !errors.As(err, &e) {
			e = &ssf.Error{Code: "invalid_request", Description: err.Error()}
		}
		s.refused(f.Name, e.Error())
		setError(w, http.StatusBadRequest, e)
		return
	}
	if !s.seen.First(f.Name+":"+set.JTI, s.now()) {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch set.Short {
	case "verification":
		state, _ := set.Claims["state"].(string)
		if set.Subject.ID == f.StreamID || f.StreamID == "" {
			_ = changeFeed(s.root, f.Name, func(x *inbound.Feed) error {
				if x.State != "" && state != "" && inbound.StaticMatches(state, x.State) {
					x.Verified, x.State = s.now().UTC(), ""
				}
				return nil
			})
		}
		w.WriteHeader(http.StatusAccepted)
		return
	case "stream-updated":
		status, _ := set.Claims["status"].(string)
		_ = changeFeed(s.root, f.Name, func(x *inbound.Feed) error {
			if status == "enabled" || status == "paused" || status == "disabled" {
				x.Status = status
			}
			return nil
		})
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if err := s.accept(pushed{feed: f, set: set, at: s.now().UTC()}); err != nil {
		s.seen.Forget(f.Name + ":" + set.JTI)
		setError(w, http.StatusServiceUnavailable, &ssf.Error{Code: "access_denied", Description: "busy; send it again"})
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// receiver is a stream's verifier, kept while its configuration stands.
func (s *inboundServer) receiver(f inbound.Feed) (*ssf.Receiver, error) {
	key := f.Issuer + "|" + f.Audience + "|" + f.JWKSURI
	s.mu.Lock()
	c, ok := s.receivers[f.Name]
	s.mu.Unlock()
	if ok && c.key == key {
		return c.r, nil
	}
	ks, err := oidc.NewKeySet(f.JWKSURI, func(ctx context.Context, u string) ([]byte, error) {
		res, err := s.keyClient.Get(ctx, u)
		if err != nil {
			return nil, err
		}
		return res.Body, nil
	})
	if err != nil {
		return nil, err
	}
	r := &ssf.Receiver{Issuer: f.Issuer, Audience: f.Audience, Keys: ks,
		Algorithms: []oidc.Algorithm{oidc.RS256, oidc.ES256, oidc.PS256}}
	s.mu.Lock()
	s.receivers[f.Name] = cachedReceiver{key: key, r: r}
	s.mu.Unlock()
	return r, nil
}

// -- what a delivery means ----------------------------------------------------

var signalWords = map[string]string{
	"session-revoked": "session ended", "credential-change": "credential changed",
	"device-compliance-change": "device compliance changed", "assurance-level-change": "assurance changed",
	"risk-level-change": "risk changed", "token-claims-change": "claims changed",
	"account-disabled": "account disabled", "account-enabled": "account enabled", "account-purged": "account deleted",
	"account-credential-change-required": "credential change required", "credential-compromise": "credential compromised",
	"identifier-changed": "identifier changed", "identifier-recycled": "identifier recycled",
	"recovery-activated": "account recovery started", "recovery-information-changed": "recovery details changed",
	"reported": "suspicious activity reported", "threat": "threat detected", "session-moved": "session context changed",
}

func signalSummary(feed, typ, person, reason string) string {
	words := signalWords[typ]
	if words == "" {
		words = typ
	}
	out := fmt.Sprintf("%s: %s for %s", feed, words, person)
	if reason != "" {
		out += " (" + reason + ")"
	}
	return out
}

// setEvent is a shared signal as an event for the store, and as a signal for
// the rules when it is about somebody.
func setEvent(f inbound.Feed, set *ssf.SET, aliases map[string]alias, at time.Time) (telemetry.Event, *automate.Event) {
	sig := set.Signal()
	issuer := f.Alias
	if issuer == "" {
		issuer = f.Name
	}
	person := set.Subject.Person()
	ref := set.Subject.Ref()
	if person == "" && ref != "" {
		if a, ok := aliases[issuer+":"+ref]; ok {
			person = a.Person
		}
	}
	who := person
	if who == "" {
		who = ref
	}
	if who == "" {
		who = "an unnamed subject"
	}
	when := set.IssuedAt
	if ts, ok := set.Claims["event_timestamp"].(float64); ok && ts > 0 {
		when = time.Unix(int64(ts), 0)
	}
	sev := map[string]telemetry.Severity{"high": telemetry.SeverityHigh, "medium": telemetry.SeverityMedium,
		"low": telemetry.SeverityLow}[sig.Severity]
	e := telemetry.Event{Time: when.UTC(), Received: at, Class: telemetry.ClassAccountChange, Activity: 99,
		Severity: sev, Source: feedSourceName(f), Message: signalSummary(f.Name, sig.Type, who, sig.Reason),
		Raw: map[string]string{"type": sig.Type, "jti": set.JTI, "event": set.Type}}
	if ref != "" || person != "" {
		v := ref
		if v == "" {
			v = person
		}
		e.Actor = telemetry.ID{Issuer: issuer, Value: v}
	}
	if person != "" {
		e.Raw[source.PersonField] = person
	}
	for k, v := range sig.Fields {
		e.Raw[k] = v
	}
	if person == "" {
		return e, nil
	}
	fields := map[string]string{"type": sig.Type, "severity": sig.Severity, "source": f.Name, "issuer": f.Issuer, "reason": sig.Reason}
	for _, k := range []string{"current_level", "previous_level", "change_type", "credential_type", "current_status", "principal"} {
		if v := sig.Fields[k]; v != "" {
			fields[k] = v
		}
	}
	if v := sig.Fields["initiating_entity"]; v != "" {
		fields["initiator"] = v
	}
	return e, &automate.Event{Kind: "signal", Subject: person, At: at, Fields: fields,
		Summary: e.Message}
}

// oktaSignalEvent is the signal an Okta event carries, if any.
func oktaSignalEvent(f inbound.Feed, ev map[string]any, at time.Time) *automate.Event {
	typ, person, fields, ok := inbound.OktaSignal(ev)
	if !ok {
		return nil
	}
	sev := inbound.OktaSeverity(typ, fields)
	out := map[string]string{"type": typ, "severity": sev, "source": f.Name, "issuer": "okta"}
	for k, v := range fields {
		if k == "okta_event" {
			out["reason"] = v
			continue
		}
		out[k] = v
	}
	return &automate.Event{Kind: "signal", Subject: person, At: at, Fields: out,
		Summary: signalSummary(f.Name, typ, person, fields["okta_event"])}
}

// feedNames lists feeds in order, for the command and the screen.
func feedNames(m map[string]inbound.Feed) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// -- OpenTelemetry traces -----------------------------------------------------

// otelCarriesTheToolLabels stamps each GenAI tool call with the labels the
// tool-label table declares for its tool — the same boundary, the same
// honesty, as the join name above: declared data renamed onto the event,
// never a judgement the program made.
//
// The table is the declaration the lethal trifecta stands on (catalogue B2:
// untrusted read → sensitive read → egress, one session). What a tool reads
// and whether it sends outward are facts about the tool, not about any one
// call's arguments — arguments are attacker-influenced text and never enter
// the store — so the label arrives the way the recorder-host mapping's names
// do: looked up from a file somebody wrote, stamped at ingest, and read by
// rules as data. Three honesty rules, and they are the whole design:
//
// Declared, not inferred. A tool listed in the table carries its labels and
// a tool nothing lists carries nothing at all — no empty list, no guess from
// the tool's name, no fallback. An unlabelled fetcher joins no chain, which
// is the honest miss: the table can lag a tool rename, and a leg that
// quietly disappears is recoverable in triage where a fabricated label
// would not be.
//
// The event's own word wins. A raw.labels the deployment's mapping already
// wrote is left alone, exactly as the span's own raw.agent is above — the
// mapping is the deployment's, and this boundary renames what was declared
// elsewhere rather than overwriting it.
//
// Read per push, never cached. The table is loaded for each delivery, so an
// edit reaches the next push and never rewrites what was stored before it —
// the same reach the recorder-host mapping has, for the same reason.
func otelCarriesTheToolLabels(events []telemetry.Event, labels detect.ToolLabels) {
	for i := range events {
		e := &events[i]
		if e.Source != "otel/genai" {
			continue
		}
		tool := e.Raw["tool"]
		if tool == "" {
			continue
		}
		if _, said := e.Raw["labels"]; said {
			continue
		}
		declared := labels.DeclaredFor(tool)
		if declared == "" {
			continue
		}
		if e.Raw == nil {
			e.Raw = map[string]string{}
		}
		e.Raw["labels"] = declared
	}
}

// loadToolLabels reads the deployment's tool-label table from the rules
// directory, where the pack installed it and the organisation tunes it.
//
// An absent table is an empty one — nothing declared, nothing stamped, no
// chain that needs a label can fire — which is the fail-closed answer to
// "nobody said what this tool reads" and exactly the absent-file line the
// recorder-host mapping draws. A table that is there and cannot be read is
// an error, not an empty table: storing the push as though nobody had
// declared anything would silently undo every declaration in the file, and
// the honest failure is the loud one that refuses the push.
func loadToolLabels(root string) (detect.ToolLabels, error) {
	b, err := os.ReadFile(filepath.Join(rulesDir(root, ""), detect.ToolLabelsFile))
	if os.IsNotExist(err) {
		return detect.ToolLabels{}, nil
	}
	if err != nil {
		return detect.ToolLabels{}, err
	}
	labels, perr := detect.ParseToolLabels(b)
	if perr != nil {
		return detect.ToolLabels{}, fmt.Errorf(
			"the tool-label table cannot be read, so no GenAI evidence can "+
				"be labelled against it: %w", perr)
	}
	return labels, nil
}

// otelCarriesTheJoinName copies each GenAI span's actor into the raw field
// the recorder-side declaration writes — the way every cross-source
// correlation in the pack joins, on one named field both sides carry
// (raw.person for the identity rules, actor.value for the platform ones).
//
// Nothing is inferred: the span's actor is a fact the SDK stated, and this
// renames it into the join field rather than deciding anything. The two
// halves then meet in corr.watch-then-call — the watch leg carrying the
// name an operator declared for the host, this leg carrying the name the
// SDK claims for itself — and where those are the same string, the join is
// as honest as either half: the operator said the agent runs there, and the
// agent said it did this. Where they differ, nothing joins and nothing is
// forced to.
//
// A raw.agent the span itself carried is left alone: the source's own word
// about its agent beats a rename of the typed actor.
func otelCarriesTheJoinName(events []telemetry.Event) {
	for i := range events {
		e := &events[i]
		if e.Source != "otel/genai" || e.Actor.Value == "" {
			continue
		}
		if e.Raw == nil {
			e.Raw = map[string]string{}
		}
		if _, said := e.Raw["agent"]; !said {
			e.Raw["agent"] = e.Actor.Value
		}
	}
}

// mountOTLP puts the OTLP/HTTP-JSON traces endpoint beside the console, on
// the same port and outside its session middleware, the way the agent
// interface is mounted: it answers a bearer credential, not a cookie.
//
// A push proves itself with the credential a feed's would (a sealed token
// from the store, compared in constant time — made with `aertun connect
// secret inbound-otlp`), is mapped by the same machinery anything else
// that arrives is (the otel/genai source), and is written to the store
// before the answer says it was, then read by the rules at once like every
// other delivery. GenAI spans carry prompt and completion content; that is
// dropped at the boundary and only its length survives (internal/otlp).
// What is added at the boundary is declared, never inferred: the span's
// actor into the join field, and the tool-label table's labels into
// raw.labels for the tool the span names (both below).
func mountOTLP(mux *http.ServeMux, root string) {
	mux.Handle("/v1/traces", &otlp.Handler{
		Token: func() (string, error) {
			s, err := loadSecrets(root)
			if err != nil {
				return "", err
			}
			return s[otlp.SecretName], nil
		},
		Mapping: func() (source.Source, error) {
			return findSource(root, "otel/genai")
		},
		Store: func(events []telemetry.Event) (int, error) {
			otelCarriesTheJoinName(events)
			// The labels are read per push and a broken table refuses it:
			// the spans go back to the exporter as unstored rather than in
			// as unlabelled, because a chain that quietly lost its legs is
			// recoverable in triage and a table nobody was told was broken
			// is not.
			labels, err := loadToolLabels(root)
			if err != nil {
				return 0, err
			}
			otelCarriesTheToolLabels(events, labels)
			stored := 0
			err = withSpool(root, func(sp *spool.Spool) error {
				into, err := sp.AppendBatch(events)
				stored = len(into)
				if err != nil {
					return err
				}
				// The store is already held here, so the rules run over
				// what has just arrived the way they do for a feed's
				// worker: a push that waited for a timer is a push a quiet
				// hour never checks.
				detectInServer(root, sp)
				return nil
			})
			return stored, err
		},
		// The feeds' own figure: far above anything a collector sends and
		// far below what fills a disk.
		Limit: feedRate,
	})
}

// -- the collector endpoint ---------------------------------------------------

// mountCollector puts the endpoint recorder's door beside the console and
// the OTLP one: /v1/collector for the batches, /v1/collector/config for the
// declarative watch pack the collector fetches at startup. Outside the
// session middleware, answering a bearer credential, exactly like every
// other thing that pushes.
//
// The collector is the read-only endpoint agent, and the boundary here is where its evidence
// stops being that program's and becomes this one's. Three properties of
// that boundary are load-bearing enough to be named:
//
// One credential per collector. The X-aertun-Token header names it in the
// sealed store (`aertun connect secret inbound-build01`), the bearer value
// is compared through a digest in constant time the way every push
// credential here is, and revoking one collector's credential is one
// rotation rather than a fleet's.
//
// Signed bodies. The batch is HMAC-SHA256 over the batch id, the send time
// and the body, keyed with that same credential — one provisioned secret,
// not two to drift. The timestamp is refused outside the five-minute window
// every signed delivery here is held to, and the batch id is remembered, so
// the collector's own retry after a lost answer stores nothing twice.
//
// Metadata, not content. What a watched file's record carries is the path,
// the kind, the size, the SHA-256 and the operation — the collector hashes
// content and never ships it, and there is nothing at this boundary that
// could receive it even if it did. Evidence-grade means the fact a key
// changed is here and the key is not.
func mountCollector(mux *http.ServeMux, root string) {
	e := &collectorEndpoint{root: root, now: time.Now, store: (*spool.Spool).AppendBatch}
	mux.Handle("/v1/collector", e)
	mux.Handle("/v1/collector/config", e)
}

// collectorConfigPath is the deployment's watch pack. One file for the
// fleet, written by an operator, served only after it parses as the
// collector's own struct has validated it: a pack this server cannot obey
// is never handed to a collector that then ships the default one and calls
// it deployed.
func collectorConfigPath(root string) string {
	return filepath.Join(root, "collector", "config.json")
}

// collectorBody caps one batch. The collector batches at a few hundred
// records and gzips; four megabytes is far above that and far below what
// fills a disk from outside.
const collectorBody = 4 << 20

// classSystem is OCSF's System Activity class (1011). internal/telemetry
// carries the classes every mapped source needs; a heartbeat is neither a
// file activity nor a process activity, and the arithmetic that makes 1011
// well-formed (category*1000 + index) is the part of OCSF this project
// borrowed on purpose.
const classSystem = telemetry.Class(1011)

type collectorStatus struct {
	Batches int `json:"batches"`
	Records int `json:"records"`
	Stored  int `json:"stored"`
	// Duplicates counts batch ids a retry carried. The collector's own
	// answer-loss semantics make these ordinary, not hostile.
	Duplicates int       `json:"duplicates"`
	Refused    int       `json:"refused"`
	LastAt     time.Time `json:"last_at,omitempty"`
	LastRefuse time.Time `json:"last_refused,omitempty"`
	Why        string    `json:"why,omitempty"`
	Error      string    `json:"error,omitempty"`
}

type collectorEndpoint struct {
	root  string
	now   func() time.Time
	store func(*spool.Spool, []telemetry.Event) ([]string, error)
	seen  inbound.Seen

	mu      sync.Mutex
	status  collectorStatus
	window  rateWindow
	stopped bool
	// partial is what the store took of a batch before it failed, by
	// batch. The collector sends the same signed batch again, and when it
	// maps to the same events those are not stored twice. When it does not
	// (the host mapping changed between the tries, say), the whole batch is
	// stored: twice rather than never. Held in memory and bounded, with the
	// same rule past the bound.
	partial map[string]partialBatch
}

// partialBatch is how many of a batch's events were stored, and their
// print.
type partialBatch struct {
	n     int
	print [sha256.Size]byte
}

// maxPartial bounds the batches remembered as partly stored.
const maxPartial = 1024

// batchPrint is a digest of events as a try mapped them, leaving out when
// they arrived, which a retry changes and nothing else should.
func batchPrint(events []telemetry.Event) [sha256.Size]byte {
	h := sha256.New()
	for _, ev := range events {
		ev.Received = time.Time{}
		b, _ := json.Marshal(ev)
		h.Write(b)
		h.Write([]byte{'\n'})
	}
	return [sha256.Size]byte(h.Sum(nil))
}

func (e *collectorEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !e.allow() {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many deliveries", http.StatusTooManyRequests)
		return
	}
	name, secret, ok := e.authenticate(w, r)
	if !ok {
		return
	}
	if strings.HasSuffix(r.URL.Path, "/config") {
		e.config(w, r, name, secret)
		return
	}
	e.batch(w, r, name, secret)
}

// allow is the feeds' own window, reused for the same reason: far above
// anything one collector legitimately sends, far below what fills a disk.
func (e *collectorEndpoint) allow() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if e.window.start.IsZero() || now.Sub(e.window.start) >= time.Minute {
		e.window = rateWindow{start: now}
	}
	e.window.n++
	return e.window.n <= feedRate
}

// authenticate proves the delivery against the collector's own credential,
// named in the header, before anything else is read.
func (e *collectorEndpoint) authenticate(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	name := r.Header.Get(collector.HeaderToken)
	if !inbound.ValidName(name) {
		e.refused("the delivery names no credential this store could hold")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return "", "", false
	}
	secrets, err := loadSecrets(e.root)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return "", "", false
	}
	secret := secrets[name]
	if secret == "" {
		e.refused("there is no credential " + name + " in the store " +
			"(aertun connect secret " + name + ")")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return "", "", false
	}
	if !inbound.StaticMatches(inbound.BearerOrRaw(r.Header.Get("Authorization")), inbound.Digest(secret)) {
		e.refused("the Authorization header does not hold " + name + "'s credential")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return "", "", false
	}
	return name, secret, true
}

func (e *collectorEndpoint) refused(why string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.status.Refused++
	e.status.LastRefuse = e.now().UTC()
	e.status.Why = why
}

// config answers GET with the deployment's watch pack.
func (e *collectorEndpoint) config(w http.ResponseWriter, r *http.Request, name, secret string) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	b, err := readBounded(collectorConfigPath(e.root), 256<<10)
	if os.IsNotExist(err) {
		http.Error(w, "this server has no collector config; the collector "+
			"will use its cached or built-in pack", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	// Validated with the collector's own rules before it is served, because
	// a pack a collector would refuse is worse than no pack: the collector
	// falls back to defaults silently on some versions and loudly on others.
	if _, err := collector.LoadFile(collectorConfigPath(e.root)); err != nil {
		http.Error(w, "the deployment's collector config is unusable: "+
			err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// batch takes one signed delivery of evidence.
func (e *collectorEndpoint) batch(w http.ResponseWriter, r *http.Request, name, secret string) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, code, why := readCollectorBody(r)
	if code != 0 {
		http.Error(w, why, code)
		return
	}
	// The replay windows: a timestamp outside the tolerance every signed
	// delivery here is held to, then the signature over id, time and body.
	at, err := strconv.ParseInt(r.Header.Get(collector.HeaderTime), 10, 64)
	if err != nil || at <= 0 {
		e.refused("the batch carries no usable time header")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if d := e.now().Sub(time.Unix(at, 0)); d > inbound.Tolerance || d < -inbound.Tolerance {
		e.refused(fmt.Sprintf("the batch is signed %s from now", d.Round(time.Second)))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id := r.Header.Get(collector.HeaderBatch)
	if id == "" || len(id) > 128 {
		e.refused("the batch carries no id")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !collector.VerifyBatch(secret, id, time.Unix(at, 0), body,
		r.Header.Get(collector.HeaderSignature)) {
		e.refused("the batch signature does not match its credential")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// The honest duplicate policy: a batch id is remembered for the day the
	// feeds remember delivery ids, and a repeat is answered as taken without
	// being stored again. The collector retries a batch whenever the answer
	// was lost — a 200 that arrived nowhere — and the retry semantics are
	// the collector's own; this side's job is to make them safe, not to
	// punish them.
	if !e.seen.First(name+":"+id, e.now()) {
		e.mu.Lock()
		e.status.Duplicates++
		e.mu.Unlock()
		writeCollectorAnswer(w, 0, true)
		return
	}
	// From here every refusal forgets the id: a batch that was not stored
	// has to be stored when the collector sends it again.
	key := name + ":" + id
	refuse := func(msg string, code int) {
		e.seen.Forget(key)
		http.Error(w, msg, code)
	}
	var batch collector.Batch
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&batch); err != nil {
		e.refused(err.Error())
		refuse("the body is not a collector batch", http.StatusBadRequest)
		return
	}
	if len(batch.Records) > 10000 {
		refuse("a batch of that many records is not one this collector sends",
			http.StatusRequestEntityTooLarge)
		return
	}
	events, err := e.events(name, batch, e.now().UTC())
	if err != nil {
		e.refused(err.Error())
		refuse(err.Error(), http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	e.status.Batches++
	e.status.Records += len(batch.Records)
	e.status.LastAt = e.now().UTC()
	e.mu.Unlock()
	// What a failed try of this same batch already stored is not stored
	// again, when the same records made the same events.
	e.mu.Lock()
	p, had := e.partial[key]
	e.mu.Unlock()
	skip := 0
	if had && p.n <= len(events) && batchPrint(events[:p.n]) == p.print {
		skip = p.n
	}
	todo := events[skip:]
	stored := 0
	if len(todo) > 0 {
		took := 0
		if serr := withSpool(e.root, func(sp *spool.Spool) error {
			into, aerr := e.store(sp, todo)
			took = len(into)
			if aerr != nil {
				return aerr
			}
			// What arrived is read by the rules at once, the way every
			// other delivery's is: an authorized_keys change that waits
			// for a timer is a change a quiet hour never checks.
			detectInServer(e.root, sp)
			return nil
		}); serr != nil {
			var print [sha256.Size]byte
			if took > 0 {
				print = batchPrint(events[:skip+took])
			}
			e.mu.Lock()
			e.status.Error = serr.Error()
			if took > 0 {
				if _, ok := e.partial[key]; !ok && len(e.partial) >= maxPartial {
					e.partial = nil
				}
				if e.partial == nil {
					e.partial = map[string]partialBatch{}
				}
				e.partial[key] = partialBatch{n: skip + took, print: print}
			}
			e.status.Stored += took
			e.mu.Unlock()
			refuse("the event store did not take the batch; send it again",
				http.StatusServiceUnavailable)
			return
		}
		stored = len(todo)
	}
	e.mu.Lock()
	delete(e.partial, key)
	e.status.Stored += stored
	e.status.Error = ""
	e.mu.Unlock()
	writeCollectorAnswer(w, stored, false)
}

func writeCollectorAnswer(w http.ResponseWriter, stored int, duplicate bool) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"stored": stored, "duplicate": duplicate})
}

// readCollectorBody takes the body, decoding the one compression the OTLP
// endpoint also takes and capping the decompressed size.
func readCollectorBody(r *http.Request) ([]byte, int, string) {
	raw := io.LimitReader(r.Body, collectorBody+1)
	var in io.Reader = raw
	switch strings.ToLower(strings.TrimSpace(
		r.Header.Get("Content-Encoding"))) {
	case "", "identity":
	case "gzip":
		gz, err := gzip.NewReader(raw)
		if err != nil {
			return nil, http.StatusBadRequest, "the body says it is gzip and does not open as gzip"
		}
		defer gz.Close()
		in = gz
	default:
		return nil, http.StatusUnsupportedMediaType, "this endpoint reads identity and gzip bodies only"
	}
	body, err := io.ReadAll(io.LimitReader(in, collectorBody+1))
	if err != nil {
		return nil, http.StatusBadRequest, "the body did not arrive whole"
	}
	if len(body) > collectorBody {
		return nil, http.StatusRequestEntityTooLarge, "the body is larger than this endpoint reads"
	}
	return body, 0, ""
}

// events turns one batch's records into store events. The auditd records
// go through the existing auditd mapping — the same one `aertun collect
// file` uses — so every rule written against auditd/events reads collector
// evidence unchanged; the watch and heartbeat records become events here,
// because no mapping exists for them and inventing one to read three known
// fields through would be ceremony, not reuse.
//
// The watch and heartbeat records are also where the recorder-host to agent
// mapping is read (aertun agent maps, internal/agentreg): once per batch,
// never cached across pushes, so a mapping change is in force on the next
// push and not on some later restart. A mapping that cannot be read refuses
// the batch — the same line the registry draws — because storing evidence
// as though nobody had ever declared anything would silently undo every
// declaration on the file, and the honest failure is the loud one.
//
// Records with a source this endpoint does not know refuse the whole batch:
// a version skew is a deployment error to surface, not half a batch to
// store and half to drop, and the spool's append-only batch is the unit
// either way.
func (e *collectorEndpoint) events(name string, batch collector.Batch, now time.Time) ([]telemetry.Event, error) {
	maps, err := agentMapStore(e.root).Load()
	if err != nil {
		return nil, fmt.Errorf("the recorder-host mapping cannot be read, so "+
			"no collector evidence can be stored against it: %w", err)
	}
	var auditd []any
	var out []telemetry.Event
	for _, rec := range batch.Records {
		switch rec.Source {
		case collector.SourceAuditd:
			auditd = append(auditd, rec.Data)
		case collector.SourceWatch:
			ev, err := collectorWatchEvent(name, rec, now,
				agentreg.AgentsFor(maps, recString(rec.Data, "host")))
			if err != nil {
				return nil, err
			}
			out = append(out, ev)
		case collector.SourceHeartbeat:
			ev, err := collectorHeartbeatEvent(name, rec, now,
				agentreg.AgentsFor(maps, recString(rec.Data, "host")))
			if err != nil {
				return nil, err
			}
			out = append(out, ev)
		default:
			return nil, fmt.Errorf("record %d names source %q, which this "+
				"endpoint does not know; nothing in the batch was stored",
				len(out)+len(auditd)+1, rec.Source)
		}
	}
	if len(auditd) > 0 {
		src, err := findSource(e.root, collector.SourceAuditd)
		if err != nil {
			return nil, err
		}
		aliases, _ := loadAliases(e.root)
		if aliases == nil {
			aliases = map[string]alias{}
		}
		cs := collectStatus{}
		mapped, _ := mapRecords(src, auditd, &cs, aliases, now)
		out = append(out, mapped...)
		if cs.Missed > 0 {
			field, n := cs.Field, cs.Missed
			if field == "" {
				field = "(not a usable event)"
			}
			return nil, fmt.Errorf("%d of %d auditd record(s) did not map; "+
				"%s was missing from %d. Nothing in the batch was stored",
				cs.Missed, len(auditd), field, n)
		}
	}
	return out, nil
}

// declaredAgents writes the operator's host-to-agent declaration into a
// collector event's raw fields. Three honesty rules, and they are the whole
// design:
//
// The event says what the OPERATOR declared, not what the program guessed.
// The collector saw a file change on a host and nothing else; every name
// below is one a person wrote into the mapping beside the registry, and an
// event from a host nobody mapped carries nothing at all — not an empty
// list, not a guessed one.
//
// No actor is invented. The recorder's device id stays the event's only
// who-or-where; stamping an Actor from the declaration would turn "these
// agents run here" into "this agent did it", which is exactly the false
// precision the pack's refusal was refusing.
//
// The closed list travels whole (raw.agents), and the single name a join
// needs (raw.agent) travels only when the list has exactly one entry. A
// host declared to run two agents is not attributed between them — the
// program refuses to choose, which is why the join leg below carries
// nothing for a shared box and says so in its blind.
func declaredAgents(e telemetry.Event, declared []string) telemetry.Event {
	if len(declared) == 0 {
		return e
	}
	if e.Raw == nil {
		e.Raw = map[string]string{}
	}
	e.Raw["agents"] = strings.Join(declared, ",")
	if len(declared) == 1 {
		e.Raw["agent"] = declared[0]
	}
	return e
}

// collectorWatchEvent is one watched-path change as an event. The raw
// fields are the whole of what the collector noticed — path, kind, sha256,
// size, op — plus, when the recorder's host has been mapped to agent(s), the
// names the operator declared there (declaredAgents above).
func collectorWatchEvent(name string, r collector.Record, at time.Time,
	declared []string) (telemetry.Event, error) {
	path := recString(r.Data, "path")
	kind := recString(r.Data, "kind")
	op := recString(r.Data, "op")
	if path == "" {
		return telemetry.Event{}, fmt.Errorf(
			"a watch record names no path, so it is evidence about nothing")
	}
	switch op {
	case collector.OpCreated, collector.OpChanged, collector.OpRemoved:
	default:
		return telemetry.Event{}, fmt.Errorf(
			"a watch record says %q happened; it is created, changed or removed", op)
	}
	if kind == "" {
		kind = collector.KindOther
	}
	when := r.At
	if when.IsZero() {
		when = at
	}
	e := telemetry.Event{
		Time: when.UTC(), Received: at,
		Class: telemetry.ClassFileActivity, Activity: 1,
		Severity: telemetry.SeverityInfo,
		Source:   collector.SourceWatch,
		Message:  fmt.Sprintf("%s %s (%s)", path, op, kind),
		Device:   telemetry.ID{Issuer: "collector", Value: name},
		Raw: map[string]string{"path": path, "kind": kind, "op": op,
			"sha256": recString(r.Data, "sha256"),
			"size":   recString(r.Data, "size"),
			"host":   recString(r.Data, "host")},
	}
	// A watched path that is no longer a regular file has been replaced by
	// something the recorder will not read: said in the message and the
	// fields, and weighed above routine file activity.
	if typ := recString(r.Data, "type"); typ != "" {
		e.Raw["type"] = typ
		e.Message = fmt.Sprintf("%s %s (%s, now a %s)", path, op, kind, typ)
		e.Severity = telemetry.SeverityMedium
	}
	e = declaredAgents(e, declared)
	if e.Raw["sha256"] != "" {
		e.Observables = append(e.Observables, telemetry.Observable{
			Kind: telemetry.ObservableHash, Value: e.Raw["sha256"], Name: "sha256"})
	}
	e.Observables = append(e.Observables, telemetry.Observable{
		Kind: telemetry.ObservableFile, Value: path, Name: "path"})
	if err := e.Validate(); err != nil {
		return telemetry.Event{}, err
	}
	return e, nil
}

// collectorHeartbeatEvent is the recorder's one-minute "still here". The
// missing-heartbeat detection is a rule written against this source, run
// here on the server — a recorder that noticed its own silence would be a
// recorder that judged, and judging is not its job. A mapped host's
// heartbeat carries the declared names too (declaredAgents), so a host's
// liveness and its agents can be asked about in one place.
func collectorHeartbeatEvent(name string, r collector.Record, at time.Time,
	declared []string) (telemetry.Event, error) {
	when := r.At
	if when.IsZero() {
		when = at
	}
	host := recString(r.Data, "host")
	e := telemetry.Event{
		Time: when.UTC(), Received: at,
		Class: classSystem, Activity: 1,
		Severity: telemetry.SeverityInfo,
		Source:   collector.SourceHeartbeat,
		Device:   telemetry.ID{Issuer: "collector", Value: name},
	}
	if host != "" {
		e.Message = fmt.Sprintf("recorder alive on %s", host)
		e.Observables = append(e.Observables, telemetry.Observable{
			Kind: telemetry.ObservableHostname, Value: host, Name: "host"})
	} else {
		e.Message = "recorder alive"
	}
	raw := map[string]string{"host": host}
	for _, k := range []string{"uptime_seconds", "shipped", "dropped",
		"batches", "retries", "quarantined", "version", "go"} {
		if v := recString(r.Data, k); v != "" {
			raw[k] = v
		}
	}
	e.Raw = raw
	e = declaredAgents(e, declared)
	if err := e.Validate(); err != nil {
		return telemetry.Event{}, err
	}
	return e, nil
}

// recString reads a record's field whatever side of JSON it arrived from:
// the collector sends strings, but a body rebuilt through encoding/json
// hands numbers back as float64, and a value that changes type on its way
// through a decoder is a value a rule cannot match.
func recString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return fmt.Sprint(x)
	}
}
