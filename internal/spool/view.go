// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/telemetry"
)

// Reading by place: how a reader that comes back finds what is new to it.
//
// An arrival time cannot say it. Events are not stored in the order they
// arrived: a collection stamps what it brings with the moment it began and
// stores it when it has it, a delivery whose store was down is stored hours
// after it was taken, and two writers wait for one lock in any order. A
// reader that remembered the latest arrival it had read passed over
// whatever was stored after that with an earlier one, and nothing said so.
//
// Segments are only ever appended to, so how much of each has been read
// does say it.

// Mark is how far a reader has got: the bytes of each segment it has read.
// A nil Mark is a reader that has kept none.
type Mark map[string]int64

// Place is where an event stands: its segment, and the byte it starts at.
type Place struct {
	Segment string
	At      int64
}

// Has reports whether what stands at p has been read.
func (m Mark) Has(p Place) bool { return p.At < m[p.Segment] }

// Wanted is what one reader still wants of a store: what is past its Mark,
// or, with no Mark, what arrived at Since or later, everything when that is
// zero too.
type Wanted struct {
	Past  Mark
	Since time.Time
}

// Wants reports whether the event at p, which arrived at received, is one.
func (w Wanted) Wants(p Place, received time.Time) bool {
	if w.Past != nil {
		return !w.Past.Has(p)
	}
	return w.Since.IsZero() || !received.Before(w.Since)
}

// View is the store as it stood at one moment. What is stored later is not
// in it, so a reader that has read a View to its end is at View.Mark, and
// at no other place.
type View struct {
	s    *Spool
	segs []Segment
	ends Mark
}

// View takes the store as it stands. It waits for a writer that is storing
// something, and holds none up while the View is read.
func (s *Spool) View() (*View, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	v := &View{s: s, segs: s.Segments(), ends: Mark{}}
	last := len(s.idx.Segments) - 1
	for i, seg := range s.idx.Segments {
		end := seg.Bytes
		// A writer that was cut off after its lines and before its index
		// left lines the index does not count. They may be all there is of
		// those events, and once another segment follows nobody takes them
		// out again. In the last segment somebody still may.
		if i < last && !seg.Sealed() {
			if st, serr := os.Stat(filepath.Join(s.dir, seg.Name)); serr == nil && st.Size() > end {
				end = st.Size()
			}
		}
		v.ends[seg.Name] = end
	}
	return v, nil
}

// Mark is the place of a reader that has read all of v.
func (v *View) Mark() Mark {
	out := make(Mark, len(v.ends))
	for name, end := range v.ends {
		out[name] = end
	}
	return out
}

// Trust is m without the places that cannot have been reached in the files
// as they are now: past a file's end, or in the middle of a line. Such a
// segment is not the one that was read but an older copy put back, or one
// that lines nobody counted were taken out of since. It is read again from
// its start, for counting something twice is better than passing it over.
func (v *View) Trust(m Mark) Mark {
	if m == nil {
		return nil
	}
	out := make(Mark, len(m))
	for name, at := range m {
		if _, held := v.ends[name]; !held || at == 0 || v.s.endsLine(name, at) {
			out[name] = at
		}
	}
	return out
}

// endsLine reports whether a place in a segment is where its file ends, or
// one of its lines. The file is asked and not the index, which does not know
// of the lines a writer that was cut off left behind. A file that cannot be
// looked at says nothing against the place: were it wanted from its start, a
// file that was read and then deleted would stop every run after it.
func (s *Spool) endsLine(name string, at int64) bool {
	f, err := os.Open(filepath.Join(s.dir, name))
	if err != nil {
		return true
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || at == st.Size() {
		return true
	}
	var last [1]byte
	_, err = f.ReadAt(last[:], at-1) // fails past its end
	return err == nil && last[0] == '\n'
}

// placed is an event and where it stands.
type placed struct {
	at Place
	ev telemetry.Event
}

// Read calls fn for every event of v that at least one of the readers
// wants, once, in the order Range has: each reader asks its own Wants
// whether the event is one of its.
func (v *View) Read(readers []Wanted, fn func(Place, telemetry.Event) error) error {
	var reads []func(func(placed) error) error
	for _, seg := range v.segs {
		wanted := false
		for _, r := range readers {
			if r.Past != nil {
				wanted = wanted || r.Past[seg.Name] < v.ends[seg.Name]
			} else {
				wanted = wanted || seg.arrivedIn(r.Since, time.Time{})
			}
		}
		if wanted {
			reads = append(reads, v.wantedIn(seg, readers))
		}
	}
	return inOrder(reads, func(p placed) error { return fn(p.at, p.ev) })
}

// wantedIn is one segment's part of a Read. Like arrivalsIn it depends on
// nothing but what it is given, so it can run beside the others'.
func (v *View) wantedIn(seg Segment, readers []Wanted) func(func(placed) error) error {
	return func(emit func(placed) error) error {
		start, err := v.startOf(seg, readers)
		if err != nil {
			return err
		}
		return v.lines(seg, start, func(at int64, line []byte) error {
			p := placed{at: Place{Segment: seg.Name, At: at}}
			if err := json.Unmarshal(line, &p.ev); err != nil {
				return fmt.Errorf("%s at byte %d: %w", seg.Name, at, err)
			}
			for _, r := range readers {
				if r.Wants(p.at, p.ev.Received) {
					return emit(p)
				}
			}
			return nil
		})
	}
}

// startOf is the first byte of a segment any of the readers wants: past a
// mark, or where the sidecar says an arrival time begins.
func (v *View) startOf(seg Segment, readers []Wanted) (int64, error) {
	start := v.ends[seg.Name]
	for _, r := range readers {
		var from int64
		switch {
		case r.Past != nil:
			from = r.Past[seg.Name]
		case !seg.arrivedIn(r.Since, time.Time{}):
			continue
		default:
			var err error
			if from, err = v.s.arrivalByte(seg, r.Since, start); err != nil {
				return 0, err
			}
		}
		start = min(start, from)
	}
	return start, nil
}

// arrivalByte is a byte of the segment before which nothing arrived at from
// or later: 0 unless a sealed segment's sidecar can say better, and none
// when it says that nothing did.
func (s *Spool) arrivalByte(seg Segment, from time.Time, none int64) (int64, error) {
	if from.IsZero() || !seg.Sealed() {
		return 0, nil
	}
	st, err := os.Stat(filepath.Join(s.dir, seg.Name))
	if os.IsNotExist(err) {
		return 0, missingSegment(seg.Name)
	}
	if err != nil {
		return 0, err
	}
	if st.Size() != seg.Bytes {
		return 0, nil
	}
	sc := s.sidecarOf(seg)
	if sc == nil {
		return 0, nil
	}
	defer sc.close()
	if !sc.sorted {
		return 0, nil
	}
	off, _, ok := sc.firstAtOrAfter(from)
	if !ok {
		return none, nil
	}
	return int64(off), nil
}

// lines calls fn for every line of a segment from byte from, which is where
// one starts, to the end the View has of it, with the byte it starts at. A
// sealed segment is read to its end and strictly, as scanEvents reads it.
func (v *View) lines(seg Segment, from int64, fn func(at int64, line []byte) error) error {
	f, err := os.Open(filepath.Join(v.s.dir, seg.Name))
	if os.IsNotExist(err) {
		return missingSegment(seg.Name)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return err
	}
	var r io.Reader = f
	split := bufio.ScanLines
	if !seg.Sealed() {
		r = io.LimitReader(f, v.ends[seg.Name]-from)
		split = wholeLines
	}
	pos, at := from, from
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), MaxLine)
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		n, token, err := split(data, atEOF)
		if n > 0 {
			at = pos
			pos += int64(n)
		}
		return n, token, err
	})
	for sc.Scan() {
		if line := sc.Bytes(); strings.TrimSpace(string(line)) != "" {
			if err := fn(at, line); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}
