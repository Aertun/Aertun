// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

// Package deadletter keeps the records a source's mapping refused, so a
// mapping that broke can be fixed and what it missed read again.
//
// # Why whole records
//
// A mapping usually stops matching because the source changed shape: a
// field renamed, moved or emptied. Keeping only the fields the old mapping
// read would keep exactly the part that no longer helps, and the fixed
// mapping, reading the new name, would find nothing. So a record is kept
// as it arrived, with three things done to it first: any value the secret
// detector recognises is masked, a record over MaxRecord is not kept (it
// is counted), and the store is bounded per source by count and by age.
// A connector's records reach here already cut to the fields its manifest
// declares; a pushed feed's are what the sender sent.
//
// # What is counted
//
// Every refusal is counted by source and day, including the ones not kept,
// and the counts outlive the records, so the source-quality ledger can say
// how much of a day's arrivals a mapping turned away long after the
// records themselves are gone.
package deadletter

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/aertun/aertun/internal/atomicfile"
	"github.com/aertun/aertun/internal/secret"
)

// Bounds.
const (
	MaxRecord    = 64 << 10
	MaxPerSource = 1000
	// MaxAge is as far back as a revocation proof may ask: a record let go
	// sooner is one it can no longer ask whether it names somebody.
	MaxAge = 90 * 24 * time.Hour
	// CountDays is how long the daily counts are kept.
	CountDays = 120
)

// Entry is one refused record.
type Entry struct {
	At      time.Time       `json:"at"`
	Source  string          `json:"source"`
	Missing []string        `json:"missing"`
	Record  json.RawMessage `json:"record"`
}

// Store is the dead letters under one directory.
type Store struct{ Dir string }

type counts struct {
	Source string `json:"source"`
	// Refused counts refusals by UTC day; Kept the records kept; Dropped
	// those not kept or later trimmed.
	Refused map[string]int `json:"refused"`
	Dropped int            `json:"dropped"`
	// Taken counts, by the day each was refused, the records a replay has
	// since stored as events.
	Taken map[string]int `json:"taken,omitempty"`
	// Lost is when each record came that is counted in Refused and was not
	// kept, for as many as there is room for: a day is too coarse to say
	// whether one came before a stop or after it.
	Lost []time.Time `json:"lost,omitempty"`
	// Pruned is the last day whose counts were let go.
	Pruned string `json:"pruned,omitempty"`
}

// lose counts a record that came at a time and was not kept.
func (c *counts) lose(at time.Time) {
	c.Dropped++
	if len(c.Lost) >= MaxPerSource {
		c.Lost = c.Lost[1:]
	}
	c.Lost = append(c.Lost, at.UTC())
}

func (s Store) base(source string) string {
	sum := sha256.Sum256([]byte(source))
	return filepath.Join(s.Dir, hex.EncodeToString(sum[:8]))
}

// keyID is an AWS access key's id. The detector takes it for a sign that a
// secret is near, and it is not one: the event store keeps it with every
// call, and a record of a stopped user's session that nothing else names it
// by was masked past recognising.
var keyID = regexp.MustCompile(`^(AKIA|ASIA)[0-9A-Z]{16}$`)

// mask replaces what the secret detector recognises in every string.
func mask(v any) any {
	switch x := v.(type) {
	case string:
		// The detector looks for one kind of secret after another, so what it
		// finds is in no order, and two kinds may find the same words.
		spans := slices.DeleteFunc(secret.Spans(x), func(sp [2]int) bool { return keyID.MatchString(x[sp[0]:sp[1]]) })
		if len(spans) == 0 {
			return x
		}
		slices.SortFunc(spans, func(a, b [2]int) int { return cmp.Compare(a[0], b[0]) })
		var b bytes.Buffer
		at := 0
		for _, sp := range spans {
			if sp[0] >= at {
				b.WriteString(x[at:sp[0]])
				b.WriteString("[secret]")
			}
			at = max(at, sp[1])
		}
		b.WriteString(x[at:])
		return b.String()
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = mask(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = mask(e)
		}
		return out
	}
	return v
}

// Refused is one record a mapping turned away, and why. A nil Record is one
// that never arrived whole and is only known to have been sent.
type Refused struct {
	Record  any
	Missing []string
}

// Add keeps refused records for a source, counts them, and trims the
// source's store to its bounds.
func (s Store) Add(source string, refused []Refused, now time.Time) error {
	if len(refused) == 0 {
		return nil
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	base := s.base(source)
	unlock, err := atomicfile.Lock(base + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	c, err := s.loadCounts(source)
	if err != nil {
		return err
	}
	entries, err := s.read(base + ".jsonl")
	if err != nil {
		return err
	}
	day := now.UTC().Format("2006-01-02")
	for _, r := range refused {
		c.Refused[day]++
		body, err := json.Marshal(mask(r.Record))
		if err != nil || len(body) > MaxRecord || r.Record == nil {
			c.lose(now)
			continue
		}
		entries = append(entries, Entry{At: now.UTC(), Source: source, Missing: r.Missing, Record: body})
	}
	// Bounded by age, then by count, oldest first.
	cut := 0
	for cut < len(entries) && now.Sub(entries[cut].At) > MaxAge {
		cut++
	}
	if over := len(entries) - cut - MaxPerSource; over > 0 {
		cut += over
	}
	for _, e := range entries[:cut] {
		c.lose(e.At)
	}
	entries = entries[cut:]
	for d := range c.Refused {
		if t, err := time.Parse("2006-01-02", d); err != nil || now.Sub(t) > CountDays*24*time.Hour {
			delete(c.Refused, d)
			delete(c.Taken, d)
			c.Pruned = max(c.Pruned, d)
		}
	}
	if err := s.write(base+".jsonl", entries); err != nil {
		return err
	}
	return s.saveCounts(source, c)
}

func (s Store) loadCounts(source string) (counts, error) {
	c := counts{Source: source, Refused: map[string]int{}}
	b, err := os.ReadFile(s.base(source) + ".json")
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("the dead-letter counts for %s: %w", source, err)
	}
	if c.Source != source {
		return c, fmt.Errorf("the dead-letter counts at %s belong to %s", s.base(source), c.Source)
	}
	if c.Refused == nil {
		c.Refused = map[string]int{}
	}
	return c, nil
}

func (s Store) saveCounts(source string, c counts) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(s.base(source)+".json", b, 0o600)
}

func (s Store) read(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), MaxRecord*2)
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

func (s Store) write(path string, entries []Entry) error {
	var b bytes.Buffer
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return atomicfile.Write(path, b.Bytes(), 0o600)
}

// Summary is one source's dead letters.
type Summary struct {
	Source  string         `json:"source"`
	Held    int            `json:"held"`
	Dropped int            `json:"dropped"`
	Refused map[string]int `json:"refused"`
	// Missing counts the paths the held records lacked, commonest first.
	Missing []PathCount `json:"missing"`
	Oldest  time.Time   `json:"oldest,omitzero"`
}

// PathCount is a path and how many held records lacked it.
type PathCount struct {
	Path  string `json:"path"`
	Count int    `json:"count"`
}

// Sources lists every source with dead letters or counts.
func (s Store) Sources() ([]Summary, error) {
	files, err := filepath.Glob(filepath.Join(s.Dir, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []Summary
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var c counts
		if err := json.Unmarshal(b, &c); err != nil || c.Source == "" {
			return nil, fmt.Errorf("%s is not dead-letter counts", f)
		}
		sum, err := s.Summary(c.Source)
		if err != nil {
			return nil, err
		}
		out = append(out, sum)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out, nil
}

// Summary describes one source's dead letters.
func (s Store) Summary(source string) (Summary, error) {
	c, err := s.loadCounts(source)
	if err != nil {
		return Summary{}, err
	}
	entries, err := s.read(s.base(source) + ".jsonl")
	if err != nil {
		return Summary{}, err
	}
	out := Summary{Source: source, Held: len(entries), Dropped: c.Dropped, Refused: c.Refused}
	paths := map[string]int{}
	for i, e := range entries {
		if i == 0 {
			out.Oldest = e.At
		}
		for _, p := range e.Missing {
			paths[p]++
		}
	}
	for p, n := range paths {
		out.Missing = append(out.Missing, PathCount{p, n})
	}
	sort.Slice(out.Missing, func(i, j int) bool {
		if out.Missing[i].Count != out.Missing[j].Count {
			return out.Missing[i].Count > out.Missing[j].Count
		}
		return out.Missing[i].Path < out.Missing[j].Path
	})
	return out, nil
}

// Replay offers every held record of a source to try, which says whether
// it has now been taken; the ones taken are removed and the rest kept.
func (s Store) Replay(source string, try func(Entry) (bool, error)) (taken, left int, err error) {
	base := s.base(source)
	unlock, err := atomicfile.Lock(base + ".lock")
	if err != nil {
		return 0, 0, err
	}
	defer unlock()
	entries, err := s.read(base + ".jsonl")
	if err != nil {
		return 0, 0, err
	}
	c, err := s.loadCounts(source)
	if err != nil {
		return 0, 0, err
	}
	// What was taken is an event now, and no longer a record nobody read.
	defer func() {
		if taken > 0 {
			err = errors.Join(err, s.saveCounts(source, c))
		}
	}()
	var keep []Entry
	for i, e := range entries {
		ok, err := try(e)
		if err != nil {
			// Stop where it failed: what was taken is removed, the rest kept.
			keep = append(keep, entries[i:]...)
			if werr := s.write(base+".jsonl", keep); werr != nil {
				return taken, len(keep), werr
			}
			return taken, len(keep), err
		}
		if ok {
			taken++
			if c.Taken == nil {
				c.Taken = map[string]int{}
			}
			c.Taken[e.At.UTC().Format(time.DateOnly)]++
		} else {
			keep = append(keep, e)
		}
	}
	return taken, len(keep), s.write(base+".jsonl", keep)
}

// Unsettled is what a source sent in [from, to) that nobody has read: how
// many of the records still held about names, and how many were refused on
// those days and are neither held nor since stored — too large to keep,
// trimmed, or purged — which nobody can now ask. A period older than the
// counts reach is one more: whether anything was refused then is forgotten.
func (s Store) Unsettled(source string, from, to time.Time, names func(string) bool) (named, gone int, err error) {
	c, err := s.loadCounts(source)
	if err != nil {
		return 0, 0, err
	}
	entries, err := s.read(s.base(source) + ".jsonl")
	if err != nil {
		return 0, 0, err
	}
	held := map[string]int{}
	for _, at := range c.Lost {
		held[at.UTC().Format(time.DateOnly)]++
		if !at.Before(from) && at.Before(to) {
			gone++
		}
	}
	for _, e := range entries {
		held[e.At.UTC().Format(time.DateOnly)]++
		if !e.At.Before(from) && e.At.Before(to) && names(string(e.Record)) {
			named++
		}
	}
	first, last := from.UTC().Format(time.DateOnly), to.UTC().Format(time.DateOnly)
	if first <= c.Pruned {
		gone++
	}
	for day, n := range c.Refused {
		if day >= first && day <= last {
			gone += max(0, n-c.Taken[day]-held[day])
		}
	}
	return named, gone, nil
}

// Began is when records first started being kept here, zero when they never
// have been. What was refused before then left no more than a count elsewhere.
func (s Store) Began() (time.Time, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, "began"))
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, string(bytes.TrimSpace(b)))
}

// Begin says records are kept from now, once.
func (s Store) Begin(now time.Time) error {
	if at, err := s.Began(); err != nil || !at.IsZero() {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(s.Dir, "began"), []byte(now.UTC().Format(time.RFC3339Nano)+"\n"), 0o600)
}

// Purge removes a source's held records; its counts stay.
func (s Store) Purge(source string) (int, error) {
	base := s.base(source)
	unlock, err := atomicfile.Lock(base + ".lock")
	if err != nil {
		return 0, err
	}
	defer unlock()
	entries, err := s.read(base + ".jsonl")
	if err != nil {
		return 0, err
	}
	return len(entries), s.write(base+".jsonl", nil)
}
