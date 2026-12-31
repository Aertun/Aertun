// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

// Package reversibility is a signed index of what makes undo trustworthy
// across deployments: inverse specs (how a server's tools are undone),
// drill attestations (that an undo was proved), and policy packs. The
// index names each file by its path and SHA-256 and says what kind of
// thing it is; it is a sealed file in its own context, so a deployment
// that trusts the registry's key installs exactly the files the registry
// signed, each checked as its kind.
package reversibility

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/inverse"
	"github.com/aertun/aertun/internal/jcs"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/proof"
	"github.com/aertun/aertun/internal/toolpolicy"
)

const (
	// Format names an index file, and is its signing context.
	Format = "aertun/registry/v1"
	// PredicateType is the in-toto predicate an index carries.
	PredicateType = "https://aertun.github.io/registry/v1"
	// MaxIndex bounds an index read back; MaxFile, a file it names.
	MaxIndex = 4 << 20
	MaxFile  = 1 << 20
	// MaxEntries bounds the files one index names.
	MaxEntries = 10000
)

// The kinds of file an index names.
const (
	KindInverse = "inverse"
	KindDrill   = "drill"
	KindPolicy  = "policy"
)

// Entry is one file the index names.
type Entry struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"` // slash-separated, under the registry's root
	SHA256 string `json:"sha256"`
	Target string `json:"target,omitempty"` // inverse and drill: the server
	Tool   string `json:"tool,omitempty"`   // drill: the tool proved
	Name   string `json:"name,omitempty"`   // policy: its name
}

// Index is a registry's signed list.
type Index struct {
	Format  string    `json:"format"`
	Name    string    `json:"name"` // the registry, a URI
	At      time.Time `json:"at"`
	Issuer  string    `json:"issuer"`
	Entries []Entry   `json:"entries"`
}

var safePath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._\-]*(/[A-Za-z0-9][A-Za-z0-9._\-]*)*\.json$`)

// validPath is a path an index may name: relative, slash-separated, no
// step out or hidden name, a JSON file.
func validPath(p string) bool {
	return len(p) <= 512 && safePath.MatchString(p) && path.Clean(p) == p && !strings.Contains(p, "..")
}

// Classify says what a file is, by reading it as each kind: an inverse
// spec, a drill attestation (its format; its signature is the driller's,
// checked with the driller's key), or a policy.
func Classify(b []byte) (Entry, error) {
	var probe struct {
		Format string `json:"format"`
	}
	json.Unmarshal(b, &probe)
	sum := sha256.Sum256(b)
	e := Entry{SHA256: hex.EncodeToString(sum[:])}
	switch probe.Format {
	case inverse.Format:
		s, err := inverse.Parse(b)
		if err != nil {
			return e, err
		}
		e.Kind, e.Target = KindInverse, s.Target
	case inverse.DrillFormat:
		a, err := readDrillUnverified(b)
		if err != nil {
			return e, err
		}
		e.Kind, e.Target, e.Tool = KindDrill, a.Target, a.Tool
	default:
		p, err := toolpolicy.Parse(b)
		if err != nil {
			return e, fmt.Errorf("not an inverse spec, a drill attestation or a policy: %w", err)
		}
		e.Kind, e.Name = KindPolicy, p.Name
	}
	return e, nil
}

// readDrillUnverified reads an attestation's predicate without its
// signature, for the index to describe it; installing one checks nothing
// more than that the file is the one the registry signed.
func readDrillUnverified(b []byte) (*inverse.Attestation, error) {
	var f struct {
		Format   string         `json:"format"`
		Envelope proof.Envelope `json:"envelope"`
	}
	if err := jcs.DecodeStrict(b, &f); err != nil {
		return nil, err
	}
	payload, err := base64.StdEncoding.DecodeString(f.Envelope.Payload)
	if err != nil {
		return nil, err
	}
	var st struct {
		Predicate json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(payload, &st); err != nil {
		return nil, err
	}
	var a inverse.Attestation
	if err := jcs.DecodeStrict(st.Predicate, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// Build indexes every JSON file under dir.
func Build(dir, name, issuer string, at time.Time) (*Index, error) {
	idx := &Index{Format: Format, Name: name, At: at.UTC(), Issuer: issuer, Entries: []Entry{}}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != dir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".json") || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !validPath(rel) {
			return fmt.Errorf("%s: a registry names files by plain relative paths", rel)
		}
		b, err := readBounded(p)
		if err != nil {
			return err
		}
		e, err := Classify(b)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		e.Path = rel
		idx.Entries = append(idx.Entries, e)
		if len(idx.Entries) > MaxEntries {
			return fmt.Errorf("more than %d files", MaxEntries)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(idx.Entries, func(i, j int) bool { return idx.Entries[i].Path < idx.Entries[j].Path })
	return idx, nil
}

func readBounded(p string) ([]byte, error) {
	b, err := proof.ReadBounded(p, MaxFile)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return b, nil
}

// Seal signs an index with both halves of k.
func Seal(idx *Index, k *pack.Key) ([]byte, error) {
	idx.Format = Format
	return proof.SealFile(Format, Format, PredicateType, "registry:"+idx.Name, idx, k)
}

// Verify checks an index file against the registry's key.
func Verify(b []byte, pub pack.KeyPublic) (*Index, error) {
	if len(b) > MaxIndex {
		return nil, fmt.Errorf("an index is at most %d bytes", MaxIndex)
	}
	name, raw, err := proof.OpenFile(b, Format, Format, PredicateType, pub)
	if err != nil {
		return nil, err
	}
	var idx Index
	if err := jcs.DecodeStrict(raw, &idx); err != nil {
		return nil, fmt.Errorf("the index: %w", err)
	}
	if idx.Format != Format || name != "registry:"+idx.Name {
		return nil, errors.New("the statement is not this registry's index")
	}
	if len(idx.Entries) > MaxEntries {
		return nil, fmt.Errorf("the index names more than %d files", MaxEntries)
	}
	seen := map[string]bool{}
	for _, e := range idx.Entries {
		if !validPath(e.Path) || seen[e.Path] {
			return nil, fmt.Errorf("the index names %q, which is not a plain relative path, or names it twice", e.Path)
		}
		seen[e.Path] = true
		switch e.Kind {
		case KindInverse, KindDrill, KindPolicy:
		default:
			return nil, fmt.Errorf("%s: the kind %q is not one an index names", e.Path, e.Kind)
		}
	}
	return &idx, nil
}

// Check holds the files under dir to the index: each there, its digest
// the one signed, and read as the kind the index says.
func Check(idx *Index, dir string) []string {
	var problems []string
	for _, e := range idx.Entries {
		b, err := readBounded(filepath.Join(dir, filepath.FromSlash(e.Path)))
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		got, err := Classify(b)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: %v", e.Path, err))
		case got.SHA256 != e.SHA256:
			problems = append(problems, fmt.Sprintf("%s is not the file the registry signed", e.Path))
		case got.Kind != e.Kind:
			problems = append(problems, fmt.Sprintf("%s is a %s, and the index says %s", e.Path, got.Kind, e.Kind))
		}
	}
	return problems
}
