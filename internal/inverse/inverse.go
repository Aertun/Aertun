// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

// Package inverse is how an MCP tool's call is undone: a spec per server
// saying, for each tool, how completely it can be undone, what to read
// before the call so that it can be, and the calls that undo it.
//
// The only moment a call's prior state exists is before the call. So the
// spec names captures: calls to the same server's read tools, made by the
// proxy just before it forwards the call, whose results the undo reads.
// The undo's arguments come from the call's own arguments, its result, the
// captures, or constants, and are resolved once the call has answered, so
// they name the real ids it made. A result is read as its text, its text
// as JSON, or its structured content, as the source says.
//
// A posture says how completely, ranked as revoco ranks them: unknown, then
// irreversible, compensable, reversible and idempotent. Unknown ranks
// lowest on purpose: a tool nobody has classified is worse than one known
// to be one-way. A compensable undo must name its residue, what survives
// it; an idempotent tool changes nothing and has nothing to undo; and a
// capture that fails degrades the call to the spec's degraded posture.
package inverse

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/aertun/aertun/internal/jcs"
)

// Format names a spec file.
const Format = "aertun/inverse/v1"

// MaxSpec bounds a spec file.
const MaxSpec = 1 << 20

// Posture is how completely a call can be undone.
type Posture string

const (
	Unknown      Posture = "unknown"
	Irreversible Posture = "irreversible"
	Compensable  Posture = "compensable"
	Reversible   Posture = "reversible"
	Idempotent   Posture = "idempotent"
)

var ranks = map[Posture]int{Unknown: 0, Irreversible: 1, Compensable: 2, Reversible: 3, Idempotent: 4}

// Rank orders postures; an unknown spelling ranks with Unknown.
func (p Posture) Rank() int { return ranks[p] }

// Undoable is whether an undo path exists: compensable or reversible.
func (p Posture) Undoable() bool { return p == Compensable || p == Reversible }

// Spec is one server's tools and how each is undone.
type Spec struct {
	Format string          `json:"format"`
	Target string          `json:"target"` // the server, as the proxy's --target names it
	Tools  map[string]Tool `json:"tools"`
}

// Tool is how one tool's call is undone.
type Tool struct {
	Posture  Posture   `json:"posture"`
	Degraded Posture   `json:"degraded,omitempty"` // when a capture fails; irreversible if unsaid
	Capture  []Capture `json:"capture,omitempty"`
	Undo     []Step    `json:"undo,omitempty"`
	// Observe are the reads a drill compares before the call and after its
	// undo, when the captures do not show all the call changes (a move
	// changes two paths); the captures otherwise.
	Observe []Capture `json:"observe,omitempty"`
	Residue string    `json:"residue,omitempty"` // what survives the undo: required when compensable
	OneShot bool      `json:"one_shot,omitempty"`
	Notes   string    `json:"notes,omitempty"`
}

// Capture is a read made before the call, named for the undo to use.
type Capture struct {
	As   string            `json:"as"`
	Tool string            `json:"tool"`
	Args map[string]string `json:"args"` // name to source
}

// Step is one call of an undo, its arguments by their sources.
type Step struct {
	Tool string            `json:"tool"`
	Args map[string]string `json:"args"`
}

var (
	nameRE   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-/]{0,127}$`)
	sourceRE = regexp.MustCompile(`^(call|result|capture)(\.[^.\s]+)*$`)
)

// Parse reads a spec file strictly, and checks it says something coherent.
func Parse(b []byte) (*Spec, error) {
	if len(b) > MaxSpec {
		return nil, fmt.Errorf("an inverse spec is at most %d bytes", MaxSpec)
	}
	var s Spec
	if err := jcs.DecodeStrict(b, &s); err != nil {
		return nil, err
	}
	if s.Format != Format {
		return nil, fmt.Errorf("the file is %q, not %s", s.Format, Format)
	}
	if s.Target == "" {
		return nil, errors.New("the spec names no target")
	}
	if len(s.Tools) == 0 {
		return nil, errors.New("the spec names no tools")
	}
	for _, name := range sortedNames(s.Tools) {
		if err := s.Tools[name].check(name); err != nil {
			return nil, err
		}
	}
	return &s, nil
}

func (t Tool) check(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("%q is not a tool's name", name)
	}
	if _, ok := ranks[t.Posture]; !ok {
		return fmt.Errorf("%s: the posture %q is not one of unknown, irreversible, compensable, reversible, idempotent", name, t.Posture)
	}
	if t.Degraded != "" {
		if _, ok := ranks[t.Degraded]; !ok {
			return fmt.Errorf("%s: the degraded posture %q is not a posture", name, t.Degraded)
		}
		if t.Degraded.Rank() > t.Posture.Rank() {
			return fmt.Errorf("%s: degraded (%s) cannot be more recoverable than the posture (%s)", name, t.Degraded, t.Posture)
		}
	}
	switch {
	case t.Posture.Undoable() && len(t.Undo) == 0:
		return fmt.Errorf("%s: a %s tool names its undo", name, t.Posture)
	case !t.Posture.Undoable() && len(t.Undo) > 0:
		return fmt.Errorf("%s: a %s tool has no undo to name", name, t.Posture)
	case t.Posture == Compensable && strings.TrimSpace(t.Residue) == "":
		return fmt.Errorf("%s: a compensable tool names its residue, what its undo cannot put back", name)
	case t.Posture == Idempotent && len(t.Capture) > 0:
		return fmt.Errorf("%s: an idempotent tool changes nothing, so there is nothing to capture", name)
	}
	seen := map[string]bool{}
	for _, c := range t.Capture {
		if !nameRE.MatchString(c.As) || seen[c.As] {
			return fmt.Errorf("%s: a capture's name %q is not a name, or is used twice", name, c.As)
		}
		seen[c.As] = true
		if !nameRE.MatchString(c.Tool) {
			return fmt.Errorf("%s: capture %s names no tool", name, c.As)
		}
		for arg, src := range c.Args {
			if err := checkSource(src, seen, false); err != nil {
				return fmt.Errorf("%s: capture %s, argument %s: %w", name, c.As, arg, err)
			}
		}
	}
	seenObserve := map[string]bool{}
	for _, o := range t.Observe {
		if !nameRE.MatchString(o.As) || seenObserve[o.As] || !nameRE.MatchString(o.Tool) {
			return fmt.Errorf("%s: an observe read %q is not a name, is used twice, or names no tool", name, o.As)
		}
		seenObserve[o.As] = true
		for arg, src := range o.Args {
			if err := checkSource(src, nil, false); err != nil || strings.HasPrefix(src, "capture.") {
				return fmt.Errorf("%s: observe %s, argument %s: reads only the call's arguments or constants", name, o.As, arg)
			}
		}
	}
	for i, st := range t.Undo {
		if !nameRE.MatchString(st.Tool) {
			return fmt.Errorf("%s: undo step %d names no tool", name, i+1)
		}
		for arg, src := range st.Args {
			if err := checkSource(src, seen, true); err != nil {
				return fmt.Errorf("%s: undo step %d, argument %s: %w", name, i+1, arg, err)
			}
		}
	}
	return nil
}

// checkSource: call.P, result.P (after the call only), capture.NAME.P for a
// capture made before, or const:JSON.
func checkSource(src string, captures map[string]bool, afterCall bool) error {
	if v, ok := strings.CutPrefix(src, "const:"); ok {
		if !json.Valid([]byte(v)) {
			return fmt.Errorf("%q is not a constant written as JSON", src)
		}
		return nil
	}
	if !sourceRE.MatchString(src) {
		return fmt.Errorf("%q is not call.PATH, result.PATH, capture.NAME.PATH or const:JSON", src)
	}
	parts := strings.Split(src, ".")
	switch parts[0] {
	case "result":
		if !afterCall {
			return fmt.Errorf("%q: a capture is made before the call, so it has no result to read", src)
		}
	case "capture":
		if len(parts) < 2 || !captures[parts[1]] {
			return fmt.Errorf("%q names no capture made before it", src)
		}
	}
	return nil
}

func sortedNames(m map[string]Tool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Digest is the SHA-256 of the tool's spec in its canonical form: what a
// drill proved, and what a journal entry was undone by.
func (t Tool) Digest() string {
	b, err := jcs.Marshal(t)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Values are what a source is read from.
type Values struct {
	Call     any            // the call's arguments
	Result   any            // its result's value (ResultValue)
	Captures map[string]any // each capture's result's value
}

// Resolve reads one source.
func (v Values) Resolve(src string) (any, error) {
	if c, ok := strings.CutPrefix(src, "const:"); ok {
		var out any
		if err := json.Unmarshal([]byte(c), &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	parts := strings.Split(src, ".")
	var cur any
	switch parts[0] {
	case "call":
		cur = v.Call
	case "result":
		cur = v.Result
	case "capture":
		if len(parts) < 2 {
			return nil, fmt.Errorf("%s names no capture", src)
		}
		c, ok := v.Captures[parts[1]]
		if !ok {
			return nil, fmt.Errorf("capture %s was not made", parts[1])
		}
		cur, parts = c, parts[1:]
	default:
		return nil, fmt.Errorf("%s is not a source", src)
	}
	for _, p := range parts[1:] {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[p]
			if !ok {
				return nil, fmt.Errorf("%s: there is no %q", src, p)
			}
			cur = next
		case []any:
			i, err := strconv.Atoi(p)
			if err != nil || i < 0 || i >= len(node) {
				return nil, fmt.Errorf("%s: %q is not an index of the list", src, p)
			}
			cur = node[i]
		default:
			return nil, fmt.Errorf("%s: %q is read from something that is not an object or a list", src, p)
		}
	}
	return cur, nil
}

// Args resolves a call's arguments from their sources, or says which
// could not be.
func (v Values) Args(sources map[string]string) (map[string]any, []string) {
	out := map[string]any{}
	var missing []string
	for _, name := range sortedKeys(sources) {
		val, err := v.Resolve(sources[name])
		if err != nil {
			missing = append(missing, name+": "+err.Error())
			continue
		}
		out[name] = val
	}
	return out, missing
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ResultValue is what a tool's result says, for a source to read, under
// three names a spec chooses between: "structured", its
// structuredContent; "text", its first text content as it is; and
// "json", that text read as JSON, when it is JSON. A source says which
// (result.text, result.json.id, capture.prior.structured.content), so
// a file whose content happens to be JSON is still read as its text. A
// result that is an error has no value.
func ResultValue(result json.RawMessage) (any, error) {
	var r struct {
		IsError    bool            `json:"isError"`
		Structured json.RawMessage `json:"structuredContent"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(result, &r); err != nil {
		return nil, fmt.Errorf("the result is not a tool's result: %w", err)
	}
	if r.IsError {
		return nil, errors.New("the tool answered with an error")
	}
	out := map[string]any{}
	if len(r.Structured) > 0 && string(r.Structured) != "null" {
		var v any
		if err := json.Unmarshal(r.Structured, &v); err != nil {
			return nil, err
		}
		out["structured"] = v
	}
	for _, c := range r.Content {
		if c.Type != "text" {
			continue
		}
		out["text"] = c.Text
		var v any
		if json.Unmarshal([]byte(c.Text), &v) == nil {
			out["json"] = v
		}
		break
	}
	return out, nil
}

// Planned is one undo step with its arguments resolved.
type Planned struct {
	Tool string         `json:"tool"`
	Args map[string]any `json:"args"`
}

// Plan resolves a tool's undo once its call has answered: the steps, or
// the arguments that could not be resolved, which leave it with no undo.
func (t Tool) Plan(v Values) ([]Planned, []string) {
	var out []Planned
	var missing []string
	for i, st := range t.Undo {
		args, m := v.Args(st.Args)
		for _, x := range m {
			missing = append(missing, fmt.Sprintf("step %d (%s), %s", i+1, st.Tool, x))
		}
		out = append(out, Planned{Tool: st.Tool, Args: args})
	}
	if len(missing) > 0 {
		return nil, missing
	}
	return out, nil
}

// Effective is the posture a call ends with: the spec's, or its degraded
// one when a capture failed or the undo could not be resolved.
func (t Tool) Effective(captureFailed, unresolved bool) Posture {
	if (captureFailed || unresolved) && t.Posture.Undoable() {
		if t.Degraded != "" {
			return t.Degraded
		}
		return Irreversible
	}
	return t.Posture
}
