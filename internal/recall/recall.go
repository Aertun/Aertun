// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: Apache-2.0

// Package recall plans and certifies a recall: a grant of authority taken
// back with everything delegated from it, and what was done under it put
// back as far as anything here can put it back.
//
// The plan is pure:
//   - the revocations are the subtree's live agents, consents and tokens;
//   - the undo steps come from the guarded calls' snapshots, per project
//     root: the oldest tree snapshot under the grant (the tree before its
//     first change), then each file kept by a snapshot older than that,
//     the oldest of each path;
//   - every action under the grant is listed, covered when it stayed on
//     this machine and the snapshot its own guarded call took before it
//     (paired by session and the digest of its arguments) is put back, and
//     standing exposure otherwise: what reached a remote, a registry or a
//     server is not undone by restoring a tree.
//
// A call already put back, by an undo or an earlier recall, is not put
// back again, and after the steps are carried out, Settle says which
// actions are put back by the steps done, not the steps planned.
//
// The certificate is a DSSE in-toto statement, signed with both halves of
// a dual key as every signed document here is, in its own context, so that
// an auditor who trusts the key can check offline what was revoked, what
// was put back and what was not.
package recall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/jcs"
	"github.com/aertun/aertun/internal/lineage"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/proof"
)

const (
	// Format names a recall certificate file.
	Format = "aertun/recall/v1"
	// PredicateType is the in-toto predicate a certificate carries.
	PredicateType = "https://aertun.github.io/recall/v1"
	// Context is the signing context: a recall's signature is never
	// another document's.
	Context = "aertun/recall/v1"
	// MaxCertificate bounds a certificate read back.
	MaxCertificate = 16 << 20
)

// TreeNote is said in every certificate that restored a tree.
const TreeNote = "a tree is restored to before the grant's first change in it, so a change anyone else made there " +
	"since is reverted too; each tree was snapshotted first, and the snapshot is named, so that can be put back"

// Snap is what the store knows of one snapshot.
type Snap struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"` // tree or files
	Root   string    `json:"root"`
	At     time.Time `json:"at"`
	Paths  []string  `json:"paths,omitempty"` // files: the files it keeps
	Digest string    `json:"digest"`          // as the audit log holds it
	// Complete is whether it holds everything its call could change.
	Complete bool `json:"complete"`
}

// Undo is one step of putting back.
type Undo struct {
	Snapshot string    `json:"snapshot"`
	Digest   string    `json:"digest"`
	Kind     string    `json:"kind"`
	Root     string    `json:"root"`
	At       time.Time `json:"at"` // the moment it puts back
	Paths    []string  `json:"paths,omitempty"`
	Why      string    `json:"why"`
	// What it did, once done.
	Done     bool     `json:"done"`
	Before   string   `json:"before,omitempty"` // the snapshot taken first, which undoes this step
	Restored int      `json:"restored"`
	Removed  int      `json:"removed"`
	Problems []string `json:"problems,omitempty"`
}

// Revocation is one grant taken back.
type Revocation struct {
	Node   string `json:"node"`
	Kind   string `json:"kind"`
	Done   bool   `json:"done"`
	Detail string `json:"detail,omitempty"`
}

// Item is one action under the grant, and whether this recall puts back
// what it changed.
type Item struct {
	Index   int       `json:"index"` // in the receipt log
	At      time.Time `json:"at"`
	Issuer  string    `json:"issuer"`
	Vantage string    `json:"vantage"`
	Tool    string    `json:"tool"`
	Target  string    `json:"target"`
	Outcome string    `json:"outcome,omitempty"`
	Covered bool      `json:"covered"`
	Why     string    `json:"why"`
}

// Plan is a recall before it is done.
type Plan struct {
	Node    string       `json:"node"`
	Subtree []string     `json:"subtree"`
	Revoke  []Revocation `json:"revoke"`
	Undo    []Undo       `json:"undo"`
	Actions []Item       `json:"actions"`
}

// Make plans the recall of n, from the snapshots the store holds for its
// guarded calls (by id).
func Make(n *lineage.Node, snaps map[string]Snap) Plan {
	p := Plan{Node: n.ID}
	lineage.Walk(n, func(m *lineage.Node, _ int) {
		p.Subtree = append(p.Subtree, m.ID)
		switch m.Kind {
		case lineage.Agent, lineage.Consent, lineage.Token:
			if !m.Revoked {
				p.Revoke = append(p.Revoke, Revocation{Node: m.ID, Kind: string(m.Kind)})
			}
		}
	})
	actions, guarded := lineage.Under(n)
	p.Undo = undoSteps(guarded, snaps)
	p.Actions = cover(actions, guarded, snaps, restoredBy(p.Undo, func(Undo) bool { return true }))
	return p
}

// Settle, once the steps are carried out, says again which actions are put
// back, counting only the steps done, and returns the snapshots whose
// calls' changes are now put back: those a later recall leaves alone.
func (p *Plan) Settle(n *lineage.Node, snaps map[string]Snap) []string {
	actions, guarded := lineage.Under(n)
	r := restoredBy(p.Undo, func(u Undo) bool { return u.Done })
	p.Actions = cover(actions, guarded, snaps, r)
	var out []string
	for _, g := range guarded {
		if s, ok := snaps[g.Snapshot]; ok && pending(g) && r.holds(s) {
			out = append(out, s.ID)
		}
	}
	sort.Strings(out)
	return out
}

// pending is a guarded call whose changes nothing has put back yet.
func pending(g lineage.Guarded) bool { return !g.Undone && g.Recalled == nil }

// undoSteps: per root, the oldest tree snapshot under the grant, then each
// file kept by an older files snapshot, the oldest of each path; files
// outside every restored tree, the oldest of each path. A call already put
// back, by an undo or an earlier recall, is not put back again: that would
// revert what was done since.
func undoSteps(guarded []lineage.Guarded, snaps map[string]Snap) []Undo {
	trees := map[string]Snap{} // root to its oldest tree snapshot
	files := map[string]Snap{} // path to its oldest files snapshot
	for _, g := range guarded {
		s, ok := snaps[g.Snapshot]
		if !ok || !pending(g) {
			continue
		}
		switch s.Kind {
		case "tree":
			if t, seen := trees[s.Root]; !seen || s.At.Before(t.At) {
				trees[s.Root] = s
			}
		case "files":
			for _, path := range s.Paths {
				if f, seen := files[path]; !seen || s.At.Before(f.At) {
					files[path] = s
				}
			}
		}
	}
	var out []Undo
	for _, root := range sortedKeys(trees) {
		t := trees[root]
		out = append(out, Undo{Snapshot: t.ID, Digest: t.Digest, Kind: "tree", Root: root, At: t.At,
			Why: "the tree as it was before the grant's first change in it"})
	}
	// A file's oldest snapshot is needed unless a restored tree holding it
	// is older still.
	byTree := restored{trees: map[string]time.Time{}}
	for root, t := range trees {
		byTree.trees[root] = t.At
	}
	bySnap := map[string][]string{}
	for _, path := range sortedKeys(files) {
		f := files[path]
		if byTree.under(path, f.At) {
			continue // the tree put it back as it was before
		}
		bySnap[f.ID] = append(bySnap[f.ID], path)
	}
	for _, id := range sortedKeys(bySnap) {
		s := snaps[id]
		out = append(out, Undo{Snapshot: id, Digest: s.Digest, Kind: "files", Root: s.Root, At: s.At, Paths: bySnap[id],
			Why: "each file as it was before the grant first wrote it"})
	}
	return out
}

// restored is what a set of steps puts back: each tree's root, and each
// file, with the moment it goes back to.
type restored struct {
	trees map[string]time.Time
	files map[string]time.Time
}

func restoredBy(steps []Undo, counts func(Undo) bool) restored {
	r := restored{trees: map[string]time.Time{}, files: map[string]time.Time{}}
	for _, u := range steps {
		if !counts(u) {
			continue
		}
		switch u.Kind {
		case "tree":
			r.trees[u.Root] = u.At
		case "files":
			for _, p := range u.Paths {
				r.files[p] = u.At
			}
		}
	}
	return r
}

// under: a restored tree holding path goes back to t or earlier.
func (r restored) under(path string, t time.Time) bool {
	for root, at := range r.trees {
		if within(path, root) && !at.After(t) {
			return true
		}
	}
	return false
}

// holds: everything s kept goes back to s's moment or earlier, so whatever
// its call changed among them is put back.
func (r restored) holds(s Snap) bool {
	switch s.Kind {
	case "tree":
		return r.under(s.Root, s.At)
	case "files":
		for _, p := range s.Paths {
			if at, ok := r.files[p]; !(ok && !at.After(s.At)) && !r.under(p, s.At) {
				return false
			}
		}
		return len(s.Paths) > 0
	}
	return false
}

func within(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/") || strings.HasPrefix(path, root+`\`)
}

// cover lists every action under the grant, and whether r puts back what
// it changed. An action seen from the agent's side is paired with its own
// guarded call, by its session and the digest of its arguments, which the
// receipt and the guarded record both hold; it is put back when that call
// stayed on this machine and the snapshot taken before it, holding all it
// could change, is restored. Anything else is standing exposure: what
// reached a remote, a registry or a server is not undone by a snapshot.
func cover(actions []lineage.Action, guarded []lineage.Guarded, snaps map[string]Snap, r restored) []Item {
	var out []Item
	for _, a := range actions {
		it := Item{Index: a.Index, At: a.At, Issuer: a.Issuer, Vantage: a.Vantage, Tool: a.Tool, Target: a.Target,
			Outcome: a.Outcome, Why: "it reached " + a.Target + ": nothing on this machine puts that back"}
		if a.Vantage == "agent" {
			it.Covered, it.Why = agentSide(a, guarded, snaps, r)
		}
		out = append(out, it)
	}
	return out
}

func agentSide(a lineage.Action, guarded []lineage.Guarded, snaps map[string]Snap, r restored) (bool, string) {
	g, ok := pair(a, guarded)
	if !ok {
		return false, "the guard took no snapshot before it, judging it changed nothing here; what it read or sent is not taken back"
	}
	s, kept := snaps[g.Snapshot]
	switch {
	case g.Reach != "local":
		return false, "its reach is " + g.Reach + ": it can change what no snapshot here holds"
	case g.Recalled != nil:
		return true, "put back already, by the recall at " + g.Recalled.UTC().Format(time.RFC3339)
	case g.Undone:
		return true, "put back already, by aertun hook undo " + g.Snapshot
	case !kept:
		return false, "no snapshot of it is left to put it back by"
	case !s.Complete:
		return false, "the snapshot before it does not hold all it could change"
	case r.holds(s):
		return true, "put back to snapshot " + s.ID + " or before"
	}
	return false, "the step that puts back snapshot " + s.ID + " was not done"
}

// pair finds an action's own guarded call: the latest one before it in its
// session with the same arguments and tool. A tool reached over MCP is
// named mcp__SERVER__TOOL to the hook and TOOL in the receipt.
func pair(a lineage.Action, guarded []lineage.Guarded) (lineage.Guarded, bool) {
	var best lineage.Guarded
	found := false
	for _, g := range guarded {
		if g.Args == "" || g.Args != a.Args || g.Agent+"/"+g.Session != a.Grant || g.Session == "" || g.At.After(a.At) ||
			(g.Tool != a.Tool && !strings.HasSuffix(g.Tool, "__"+a.Tool)) {
			continue
		}
		if !found || g.At.After(best.At) {
			best, found = g, true
		}
	}
	return best, found
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Certificate is a recall done: what was revoked, put back, and not.
type Certificate struct {
	Format string    `json:"format"`
	At     time.Time `json:"at"`
	By     string    `json:"by"`     // who recalled
	Issuer string    `json:"issuer"` // the party signing, a URI
	Why    string    `json:"why"`
	Plan
	Note string `json:"note,omitempty"`
}

// Standing counts the actions this recall does not put back.
func (c *Certificate) Standing() int {
	n := 0
	for _, it := range c.Actions {
		if !it.Covered {
			n++
		}
	}
	return n
}

type subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type statement struct {
	Type          string      `json:"_type"`
	Subject       []subject   `json:"subject"`
	PredicateType string      `json:"predicateType"`
	Predicate     Certificate `json:"predicate"`
}

// signed is a statement as it is read back: the predicate kept as the bytes
// that were signed, since the subject is the digest of exactly those.
type signed struct {
	Type          string          `json:"_type"`
	Subject       []subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

type envelopeFile struct {
	Format   string         `json:"format"`
	Envelope proof.Envelope `json:"envelope"`
}

// digest is the SHA-256 of a predicate's RFC 8785 canonical form: the
// subject's digest, which binds the statement to exactly this recall.
func digest(predicate []byte) (string, error) {
	b, err := jcs.Canonicalize(predicate)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Seal signs c with both halves of k into a certificate file.
func Seal(c Certificate, k *pack.Key) ([]byte, error) {
	c.Format = Format
	// An empty list is written [], never null: one spelling for each value.
	c.Subtree, c.Revoke, c.Undo, c.Actions = orEmpty(c.Subtree), orEmpty(c.Revoke), orEmpty(c.Undo), orEmpty(c.Actions)
	predicate, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	d, err := digest(predicate)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(statement{Type: proof.StatementType,
		Subject:       []subject{{Name: "recall:" + c.Node, Digest: map[string]string{"sha256": d}}},
		PredicateType: PredicateType, Predicate: c})
	if err != nil {
		return nil, err
	}
	env, err := proof.SealIn(payload, Context, k)
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(envelopeFile{Format: Format, Envelope: *env}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// Verify checks a certificate file against a trusted key, as
// spec/recall/v1 says a verifier must: both signatures in the recall
// context, the statement's kind, its one subject the digest of the
// predicate as signed, and every member of every object one the format
// defines, by its exact name.
func Verify(b []byte, pub pack.KeyPublic) (*Certificate, error) {
	if len(b) > MaxCertificate {
		return nil, fmt.Errorf("a certificate is at most %d bytes", MaxCertificate)
	}
	var f envelopeFile
	if err := jcs.DecodeStrict(b, &f); err != nil {
		return nil, fmt.Errorf("not a recall certificate: %w", err)
	}
	if f.Format != Format {
		return nil, fmt.Errorf("the file is %q, not %s", f.Format, Format)
	}
	payload, err := proof.OpenIn(&f.Envelope, Context, pub)
	if err != nil {
		return nil, err
	}
	var st signed
	if err := jcs.DecodeStrict(payload, &st); err != nil {
		return nil, fmt.Errorf("the statement: %w", err)
	}
	if st.Type != proof.StatementType || st.PredicateType != PredicateType {
		return nil, errors.New("the statement is not a recall certificate")
	}
	var c Certificate
	if err := jcs.DecodeStrict(st.Predicate, &c); err != nil {
		return nil, fmt.Errorf("the certificate: %w", err)
	}
	if c.Format != Format {
		return nil, errors.New("the statement is not a recall certificate")
	}
	d, err := digest(st.Predicate)
	if err != nil {
		return nil, err
	}
	if len(st.Subject) != 1 || st.Subject[0].Name != "recall:"+c.Node || len(st.Subject[0].Digest) != 1 ||
		st.Subject[0].Digest["sha256"] != d {
		return nil, errors.New("the statement's subject is not the recall it carries")
	}
	return &c, nil
}
