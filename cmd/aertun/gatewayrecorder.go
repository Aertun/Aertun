// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/aertun/aertun/internal/aep"
	"github.com/aertun/aertun/internal/cose"
	"github.com/aertun/aertun/internal/receiptlog"
	"github.com/aertun/aertun/internal/toolpolicy"
)

// gatewayRecorder is what a party standing between agents and the servers
// they call keeps, to receipt each call from the gateway's vantage:
//   - the calls it passed, waiting for their responses;
//   - the refusals it receipted, within each caller's rate;
//   - one writer that numbers, signs and appends its receipts in order.
//
// The agentgateway witness and the MCP proxy are both one.
type gatewayRecorder struct {
	name              string // in what it reports: witness, proxy
	root, dir, issuer string
	log               *receiptlog.Log
	signer            cose.Signer
	allowUnregistered bool
	deadline          time.Duration
	maxPending        int
	refusalBurst      int
	now               func() time.Time

	mu       sync.Mutex
	pending  map[string]pendingCall
	refusals map[string][]time.Time
	stopping bool
	count    recorderStats

	// One writer, in order: the caller is answered at once, and the
	// receipts are numbered in the order they were made. qmu guards the
	// queue's life: a call still finishing when the writer stops must not
	// send on a closed queue.
	qmu     sync.RWMutex
	closed  bool
	queue   chan recorderIssue
	written sync.WaitGroup
	writer  sync.WaitGroup
}

// pendingCall is a call passed on, waiting for its response.
type pendingCall struct {
	receipt aep.Receipt
	since   time.Time
}

// recorderIssue is one receipt to write, and the count it goes to.
type recorderIssue struct {
	receipt aep.Receipt
	at      time.Time
	tally   *int
}

type recorderStats struct{ receipted, refused, unanswered, failed, quiet int }

// Bounds on what one gateway, or whatever reaches it, can make a recorder
// hold or write.
const (
	recorderMaxPending   = 10000
	recorderRefusalBurst = 30 // refusal receipts per caller per minute
	recorderQueue        = 1024
)

func newGatewayRecorder(name, root, dir string, l *receiptlog.Log, signer cose.Signer, issuer string,
	allowUnregistered bool, deadline time.Duration) *gatewayRecorder {
	g := &gatewayRecorder{name: name, root: root, dir: dir, log: l, signer: signer, issuer: issuer,
		allowUnregistered: allowUnregistered, deadline: deadline,
		maxPending: recorderMaxPending, refusalBurst: recorderRefusalBurst, now: time.Now,
		pending: map[string]pendingCall{}, refusals: map[string][]time.Time{},
		queue: make(chan recorderIssue, recorderQueue)}
	g.writer.Add(1)
	go g.write()
	return g
}

func (g *gatewayRecorder) stats() recorderStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.count
}

// issue hands one receipt to the writer. Once the writer has stopped, a
// receipt is counted and reported as one that could not be written.
func (g *gatewayRecorder) issue(r aep.Receipt, at time.Time, tally *int) {
	g.qmu.RLock()
	defer g.qmu.RUnlock()
	if g.closed {
		g.mu.Lock()
		g.count.failed++
		g.mu.Unlock()
		fmt.Fprintf(os.Stderr, "aertun %s: the receipt for %q on %q came after the writer stopped, and was not written\n",
			g.name, r.Tool, r.Target)
		return
	}
	g.written.Add(1)
	g.queue <- recorderIssue{receipt: r, at: at, tally: tally}
}

// write is the writer: it numbers, signs and appends each receipt, and
// counts it, or counts and reports that it could not be written. A witness
// that stays silent about its own failure is not one.
func (g *gatewayRecorder) write() {
	defer g.writer.Done()
	for job := range g.queue {
		err := issueReceipt(g.dir, g.log, g.signer, g.issuer, job.receipt, job.at)
		g.mu.Lock()
		if err != nil {
			g.count.failed++
			fmt.Fprintf(os.Stderr, "aertun %s: the receipt for %q on %q could not be written: %v\n",
				g.name, job.receipt.Tool, job.receipt.Target, err)
		} else {
			*job.tally++
		}
		g.mu.Unlock()
		g.written.Done()
	}
}

// flush waits until every receipt handed to the writer is written.
func (g *gatewayRecorder) flush() { g.written.Wait() }

// close stops the writer once what it holds is written.
func (g *gatewayRecorder) close() {
	g.qmu.Lock()
	g.closed = true
	close(g.queue)
	g.qmu.Unlock()
	g.writer.Wait()
}

// refusal is the kill switch: why the actor named may not act, or "".
// A caller nobody named is refused whatever the flags say: a receipt with
// no actor holds nobody to anything.
func (g *gatewayRecorder) refusal(actor, unnamed string) string {
	if actor == "" {
		return unnamed
	}
	return agentRefusal(g.root, actor, g.allowUnregistered)
}

// receiptRefusal receipts a refused call, within its caller's rate, and
// reports whether it did: a refused agent retrying in a loop must not
// fill the log every party writes to. Past the rate the refusal is
// counted, not receipted.
func (g *gatewayRecorder) receiptRefusal(r aep.Receipt) bool {
	now := g.now()
	g.mu.Lock()
	recent := g.refusals[r.Actor][:0]
	for _, t := range g.refusals[r.Actor] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	receipt := len(recent) < g.refusalBurst
	if receipt {
		recent = append(recent, now)
	} else {
		g.count.quiet++
	}
	if len(recent) == 0 {
		delete(g.refusals, r.Actor)
	} else {
		g.refusals[r.Actor] = recent
	}
	g.mu.Unlock()
	if receipt {
		r.Outcome = "refused"
		g.issue(r, now, &g.count.refused)
	}
	return receipt
}

// holds reports whether a call is held under key.
func (g *gatewayRecorder) holds(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.pending[key]
	return ok
}

// hold keeps a call passed on until its response, under key. It says why
// not when the recorder is stopping, already holds as many calls as it
// may, or already holds one under key.
func (g *gatewayRecorder) hold(key string, r aep.Receipt) (stopping, full, taken bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, taken = g.pending[key]
	stopping, full = g.stopping, len(g.pending) >= g.maxPending
	if !stopping && !full && !taken {
		g.pending[key] = pendingCall{receipt: r, since: g.now()}
	}
	return stopping, full, taken
}

// answer receipts the call held under key with the outcome its response
// showed, after the response has gone on. It reports false when no call
// is held under key: one never passed, or one already receipted when its
// deadline ran out.
func (g *gatewayRecorder) answer(key, outcome string) bool {
	g.mu.Lock()
	c, ok := g.pending[key]
	delete(g.pending, key)
	g.mu.Unlock()
	if !ok {
		return false
	}
	c.receipt.Outcome = outcome
	g.issue(c.receipt, g.now(), &g.count.receipted)
	return true
}

// sweep receipts every call whose response has not come by the deadline,
// or every call when all is true, with no outcome: a response may never
// come (an upstream error skips it at agentgateway) and a call may still
// be running, and the recorder cannot tell which.
func (g *gatewayRecorder) sweep(all bool) {
	now := g.now()
	var due []pendingCall
	g.mu.Lock()
	for id, c := range g.pending {
		if all || now.Sub(c.since) >= g.deadline {
			due = append(due, c)
			delete(g.pending, id)
		}
	}
	g.mu.Unlock()
	for _, c := range due {
		g.issue(c.receipt, now, &g.count.unanswered)
	}
}

// stop takes no new call from now on.
func (g *gatewayRecorder) stop() {
	g.mu.Lock()
	g.stopping = true
	g.mu.Unlock()
}

// release forgets the call held under key, unreceipted: it was never
// passed on.
func (g *gatewayRecorder) release(key string) {
	g.mu.Lock()
	delete(g.pending, key)
	g.mu.Unlock()
}

// exactFields reads a JSON object's members by their exact names.
// Decoding into a struct would also match "NAME" or "Name" to a field
// tagged name, and a server matching names exactly would read another
// member than the one examined here: a call examined as one tool and run
// as another.
func exactFields(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '{' {
		return nil, false
	}
	var f map[string]json.RawMessage
	if json.Unmarshal(t, &f) != nil {
		return nil, false
	}
	return f, true
}

// toolOutcome is a tools/call result's outcome: error when it says
// isError, ok otherwise.
func toolOutcome(result json.RawMessage) string {
	var isError bool
	if f, ok := exactFields(result); ok && json.Unmarshal(f["isError"], &isError) == nil && isError {
		return "error"
	}
	return "ok"
}

// sameNamesAsAServer refuses params a server could read otherwise than
// they are read here: two members whose names fold alike at any depth, or
// name, arguments or _meta spelt in another case.
func sameNamesAsAServer(params json.RawMessage) error {
	var whole any
	d := json.NewDecoder(bytes.NewReader(params))
	d.UseNumber()
	if d.Decode(&whole) != nil {
		return nil // not JSON: the caller refuses it as naming no tool
	}
	if err := toolpolicy.CheckNames(whole); err != nil {
		return err
	}
	if f, ok := exactFields(params); ok {
		if spelt, want := foldedName(f, paramsNames); spelt != "" {
			return fmt.Errorf("%q is not %q: the protocol's members are exact, and a server could read the one for the other",
				spelt, want)
		}
	}
	return nil
}
