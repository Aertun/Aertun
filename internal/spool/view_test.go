// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/telemetry"
)

func numbered(n int, received time.Time) telemetry.Event {
	return telemetry.Event{Source: "test/view", Class: telemetry.ClassAPIActivity,
		Actor: telemetry.ID{Issuer: "test", Value: "somebody"}, Message: fmt.Sprint(n),
		Time: received.Add(-time.Second), Received: received}
}

func readAll(t *testing.T, v *View, want ...Wanted) []string {
	t.Helper()
	var got []string
	if err := v.Read(want, func(_ Place, e telemetry.Event) error {
		got = append(got, e.Message)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

// TestAReaderByPlaceReadsEveryEventOnce.
//
// Events with arrival times in no order are stored by two writers in batches
// of any size, rolling, released and sealed as it comes, with old segments
// deleted now and then. A reader that comes back at any moment reads every
// event exactly once.
func TestAReaderByPlaceReadsEveryEventOnce(t *testing.T) {
	deleted := 0
	defer func() {
		if deleted == 0 {
			t.Error("no old segment was ever deleted, so that was not tried")
		}
	}()
	for seed := range uint64(8) {
		rnd := rand.New(rand.NewPCG(seed, 7))
		dir := t.TempDir()
		now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
		opt := Options{SegmentBytes: 2000, Keep: 72 * time.Hour, Now: func() time.Time { return now }}
		if seed%2 == 1 {
			// Deleted for want of room, on the day they were written.
			opt.Cap = 6000
		}
		open := func() *Spool {
			s, err := Open(dir, opt)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		writers := []*Spool{open(), open()}
		reader := open()
		seen := map[string]int{}
		mark := Mark{}
		read := func() {
			v, err := reader.View()
			if err != nil {
				t.Fatal(err)
			}
			if trusted := v.Trust(mark); !maps.Equal(trusted, mark) {
				t.Errorf("seed %d: a place it was at is not trusted: %v, %v", seed, mark, trusted)
			}
			if err := v.Read([]Wanted{{Past: mark}}, func(p Place, e telemetry.Event) error {
				if mark.Has(p) {
					t.Errorf("seed %d: %v was read before", seed, p)
				}
				seen[e.Message]++
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			mark = v.Mark()
		}
		n := 0
		for range 100 {
			now = now.Add(time.Duration(rnd.IntN(60)) * time.Minute)
			wr := writers[rnd.IntN(2)]
			switch rnd.IntN(8) {
			case 0:
				if err := wr.Seal(); err != nil {
					t.Fatal(err)
				}
			case 1:
				if err := wr.Release(); err != nil {
					t.Fatal(err)
				}
			case 2:
				read()
				// All of it was read, so nothing deleted now is unread.
				if p := reader.Retain(); !p.Empty() {
					n, err := reader.Apply(p)
					if err != nil {
						t.Fatal(err)
					}
					deleted += n
				}
			case 3, 4:
				read()
			default:
				var batch []telemetry.Event
				for range 1 + rnd.IntN(6) {
					n++
					batch = append(batch, numbered(n, now.Add(-time.Duration(rnd.IntN(2000))*time.Minute)))
				}
				if _, err := wr.AppendBatch(batch); err != nil {
					t.Fatal(err)
				}
			}
		}
		read()
		for i := 1; i <= n; i++ {
			if seen[fmt.Sprint(i)] != 1 {
				t.Fatalf("seed %d: event %d of %d was read %d times", seed, i, n, seen[fmt.Sprint(i)])
			}
		}
	}
}

// A View is one moment: a reader that has read it to its end has read what
// its Mark says, whatever was stored while it read.
func TestAViewHoldsNothingStoredAfterIt(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s, err := Open(t.TempDir(), Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	put := func(n int) {
		if _, err := s.Append(numbered(n, now)); err != nil {
			t.Fatal(err)
		}
	}
	put(1)
	first, err := s.View()
	if err != nil {
		t.Fatal(err)
	}
	put(2)
	if got := readAll(t, first, Wanted{}); !slices.Equal(got, []string{"1"}) {
		t.Errorf("the view reads %v", got)
	}
	if err := s.Seal(); err != nil {
		t.Fatal(err)
	}
	put(3)
	if got := readAll(t, first, Wanted{}); !slices.Equal(got, []string{"1"}) {
		t.Errorf("once its segment is sealed the view reads %v", got)
	}
	next, err := s.View()
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, next, Wanted{Past: first.Mark()}); !slices.Equal(got, []string{"2", "3"}) {
		t.Errorf("past the first view: %v", got)
	}
}

// Lines a writer wrote and then took back, its index not saved, were never
// stored: a reader that had read them would have been past what the next
// writer puts in their place.
func TestLinesTheIndexDoesNotCountAreNotReadYet(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	s, err := Open(dir, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(numbered(1, now)); err != nil {
		t.Fatal(err)
	}
	if err := s.Release(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, s.Segments()[0].Name)
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Cut off between its lines and its index.
	if err := os.WriteFile(path, append(slices.Clone(stored), stored...), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := s.View()
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, v, Wanted{Past: Mark{}}); len(got) != 1 {
		t.Errorf("read %v while they may still be taken back", got)
	}
	mark := v.Mark()
	// The writer never came back, and another began a segment of its own.
	if _, err := s.Append(numbered(2, now)); err != nil {
		t.Fatal(err)
	}
	if v, err = s.View(); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, v, Wanted{Past: mark}); !slices.Equal(got, []string{"1", "2"}) {
		t.Errorf("read %v, not what was left behind and what followed", got)
	}
}

// One pass for several readers gives each what it would have read alone.
func TestOneReadServesReadersAtDifferentPlaces(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 9))
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s, err := Open(t.TempDir(), Options{SegmentBytes: 3000, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	var marks []Mark
	for i := range 200 {
		at := now.Add(time.Duration(i) * time.Minute)
		if i%3 == 0 {
			at = at.Add(-time.Duration(rnd.IntN(600)) * time.Minute)
		}
		if _, err := s.Append(numbered(i, at)); err != nil {
			t.Fatal(err)
		}
		if i%23 == 0 {
			v, err := s.View()
			if err != nil {
				t.Fatal(err)
			}
			marks = append(marks, v.Mark())
		}
	}
	v, err := s.View()
	if err != nil {
		t.Fatal(err)
	}
	for range 60 {
		readers := []Wanted{{Past: marks[rnd.IntN(len(marks))]}, {Since: now.Add(time.Duration(rnd.IntN(260)-40) * time.Minute)},
			{Past: marks[rnd.IntN(len(marks))]}}
		if rnd.IntN(10) == 0 {
			readers[1] = Wanted{}
		}
		together := make([][]string, len(readers))
		if err := v.Read(readers, func(p Place, e telemetry.Event) error {
			some := false
			for i, r := range readers {
				if r.Wants(p, e.Received) {
					some = true
					together[i] = append(together[i], e.Message)
				}
			}
			if !some {
				t.Errorf("%v is wanted by none", p)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for i, r := range readers {
			if alone := readAll(t, v, r); !slices.Equal(alone, together[i]) {
				t.Fatalf("reader %d (%+v) read %v alone and %v with the others", i, r.Since, alone, together[i])
			}
		}
		var ranged []string
		if err := s.Range(readers[1].Since, time.Time{}, func(e telemetry.Event) error {
			ranged = append(ranged, e.Message)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ranged, together[1]) {
			t.Fatalf("by arrival it read %v, and Range %v", together[1], ranged)
		}
	}
}

// A reader keeps its place by the segment's name, so no name is given twice:
// not after the only segment there was is deleted, and not by a store begun
// again the same day.
func TestASegmentsNameIsNotGivenAgain(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	given := map[string]bool{}
	for range 3 {
		s, err := Open(t.TempDir(), Options{Cap: 1, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		for i := range 4 {
			if _, err := s.Append(numbered(i, now)); err != nil {
				t.Fatal(err)
			}
			if err := s.Seal(); err != nil {
				t.Fatal(err)
			}
			name := s.Segments()[0].Name
			if given[name] {
				t.Fatalf("%s was given twice", name)
			}
			given[name] = true
			if n, err := s.Apply(s.Retain()); err != nil || n != 1 {
				t.Fatalf("deleted %d: %v", n, err)
			}
		}
	}
}

// An older copy of the store put back ends before what was read of it. What
// is written to it from then on stands where something else was read.
func TestAPlaceTheStoreCannotBeAtIsNotTrusted(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	put := func(ns ...int) *View {
		s, err := Open(dir, Options{Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for _, n := range ns {
			if _, err := s.Append(numbered(n, now)); err != nil {
				t.Fatal(err)
			}
		}
		v, err := s.View()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	put(1)
	copied := filepath.Join(t.TempDir(), "copy")
	if err := os.CopyFS(copied, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	read := put(2, 3, 4).Mark()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(dir, os.DirFS(copied)); err != nil {
		t.Fatal(err)
	}
	v := put(5)
	if got := readAll(t, v, Wanted{Past: v.Trust(read)}); !slices.Contains(got, "5") {
		t.Errorf("after an older copy was put back it reads %v", got)
	}
	if v.Trust(nil) != nil {
		t.Error("a reader that kept no place has one")
	}
}

// An older copy put back may have grown past the old place, and then that is
// in the middle of a line. A segment whose uncounted lines were read is still
// the one that was read, though it ends before them when it is last again.
func TestAPlaceIsHeldAgainstTheFileItself(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, content string
		counted, at   int64
		trusted       bool
	}{
		{"where a line ends", "aa\nbbbb\nc\n", 10, 8, true},
		{"in the middle of a line", "aa\nbbbb\nc\n", 10, 5, false},
		{"at its start", "aa\n", 3, 0, true},
		{"at its end", "aa\nbbbb\n", 8, 8, true},
		{"at the end of what is not counted", "aa\nbbbb\n", 3, 8, true},
		{"at the end of half a line", "aa\nbb", 3, 5, true},
		{"past its end", "aa\n", 3, 8, false},
	} {
		s, err := Open(t.TempDir(), Options{Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.dir, "x.jsonl"), []byte(c.content), 0o600); err != nil {
			t.Fatal(err)
		}
		v := &View{s: s, ends: Mark{"x.jsonl": c.counted}}
		got := v.Trust(Mark{"x.jsonl": c.at, "gone.jsonl": 7})
		if _, held := got["x.jsonl"]; held != c.trusted || got["gone.jsonl"] != 7 {
			t.Errorf("%s: %v", c.name, got)
		}
		// A file that is gone speaks against no place in it.
		if err := os.Remove(filepath.Join(s.dir, "x.jsonl")); err != nil {
			t.Fatal(err)
		}
		if got := v.Trust(Mark{"x.jsonl": c.at}); got["x.jsonl"] != c.at {
			t.Errorf("%s, once the file is gone: %v", c.name, got)
		}
	}
}
