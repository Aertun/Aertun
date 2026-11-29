// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: Apache-2.0

package recall

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/proof"
)

// update rewrites spec/recall/v1/vectors from the generator below. Without
// it the generator must reproduce them byte for byte: both halves of the
// key sign deterministically, so a vector that changes is a format that
// changed.
var update = flag.Bool("update", false, "rewrite spec/recall/v1/vectors")

const vectorDir = "../../spec/recall/v1/vectors"

// Vector is one published test: a certificate file, the key it is checked
// against, and whether a verifier must accept it.
type Vector struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Valid       bool           `json:"valid"`
	PublicKey   pack.KeyPublic `json:"public_key"`
	Certificate string         `json:"certificate"`
}

func vectorKey(t *testing.T, seed byte) *pack.Key {
	t.Helper()
	k, err := pack.NewKey(bytes.Repeat([]byte{seed}, 32), bytes.Repeat([]byte{seed + 1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// sealed signs a statement payload in a context into a certificate file.
func sealed(t *testing.T, payload []byte, context string, k *pack.Key) string {
	t.Helper()
	env, err := proof.SealIn(payload, context, k)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(envelopeFile{Format: Format, Envelope: *env}, "", "  ")
	return string(b) + "\n"
}

// statementFor is a statement over predicate with the subject given.
func statementFor(t *testing.T, node, sum string, predicate []byte) []byte {
	t.Helper()
	b, err := json.Marshal(signed{Type: proof.StatementType,
		Subject:       []subject{{Name: "recall:" + node, Digest: map[string]string{"sha256": sum}}},
		PredicateType: PredicateType, Predicate: predicate})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// generateVectors builds every vector from fixed keys and a fixed recall:
// the session of the plan's demonstration, carried out.
func generateVectors(t *testing.T) []Vector {
	t.Helper()
	k, other := vectorKey(t, 0x71), vectorKey(t, 0x73)
	n, _ := forest().Resolve("watcher")
	p := Make(n, Held{Snaps: snaps})
	for i := range p.Revoke {
		p.Revoke[i].Done, p.Revoke[i].Detail = true, "revoked"
	}
	for i := range p.Undo {
		p.Undo[i].Done, p.Undo[i].Before, p.Undo[i].Restored = true, fmt.Sprintf("before-%d", i), 3
	}
	p.Settle(n, Held{Snaps: snaps})
	c := Certificate{Format: Format, At: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC), By: "dana@acme.example",
		Issuer: "https://aertun.example", Why: "prompt-injected via a poisoned issue", Plan: p, Note: TreeNote}
	good, err := Seal(c, k)
	if err != nil {
		t.Fatal(err)
	}
	predicate, _ := json.Marshal(c)
	sum, _ := digest(predicate)
	pub := k.PublicKey()

	var file envelopeFile
	json.Unmarshal(good, &file)
	oneSig := file
	oneSig.Envelope.Signatures = oneSig.Envelope.Signatures[:1]
	oneSigText, _ := json.MarshalIndent(oneSig, "", "  ")

	changed := file
	payload, _ := base64.StdEncoding.DecodeString(file.Envelope.Payload)
	changed.Envelope.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(payload,
		[]byte(`"covered":false`), []byte(`"covered":true `), 1))
	changedText, _ := json.MarshalIndent(changed, "", "  ")

	otherC := c
	otherC.Why = "routine"
	otherPredicate, _ := json.Marshal(otherC)
	otherSum, _ := digest(otherPredicate)

	extra := bytes.Replace(predicate, []byte(`{"format"`), []byte(`{"approved":true,"format"`), 1)
	extraSum, _ := digest(extra)
	upper := bytes.Replace(predicate, []byte(`"covered":false`), []byte(`"Covered":false`), 1)
	upperSum, _ := digest(upper)
	dup := bytes.Replace(predicate, []byte(`{"format"`), []byte(`{"why":"routine","format"`), 1)

	return []Vector{
		{"certificate", "A recall carried out: the agent and its token revoked, the tree and a file outside it put " +
			"back, three actions standing. Signed with both halves in the recall context.", true, pub, string(good)},
		{"other-key", "The same certificate, checked against a key that did not sign it.", false, other.PublicKey(),
			string(good)},
		{"one-signature", "The certificate with its ML-DSA-65 signature removed: both halves are required.", false,
			pub, string(oneSigText) + "\n"},
		{"changed-action", "A standing action rewritten as put back after signing.", false, pub,
			string(changedText) + "\n"},
		{"other-context", "A valid statement signed in the proof context, not the recall context.", false, pub,
			sealed(t, statementFor(t, c.Node, sum, predicate), proof.Context, k)},
		{"subject-mismatch", "Signed by the trusted key, but its subject is the digest of another recall.", false, pub,
			sealed(t, statementFor(t, c.Node, otherSum, predicate), Context, k)},
		{"unknown-member", "Signed, with a subject that matches, but the certificate carries a member the format " +
			"does not define.", false, pub, sealed(t, statementFor(t, c.Node, extraSum, extra), Context, k)},
		{"member-case", "Signed, with a subject that matches, but one member's name is spelt in another case.", false,
			pub, sealed(t, statementFor(t, c.Node, upperSum, upper), Context, k)},
		{"duplicate-member", "Signed, but the certificate names one member twice, so readers could disagree on " +
			"its value.", false, pub, sealed(t, statementFor(t, c.Node, sum, dup), Context, k)},
	}
}

// Each invalid vector is refused for its own reason.
var vectorRefusedFor = map[string]string{
	"other-key":        "signed by the trusted key",
	"one-signature":    "carries no ML-DSA-65 signature",
	"changed-action":   "does not verify",
	"other-context":    "signed by the trusted key",
	"subject-mismatch": "subject is not the recall",
	"unknown-member":   `member "approved"`,
	"member-case":      `member "Covered"`,
	"duplicate-member": "twice",
}

func TestTheRecallVectors(t *testing.T) {
	vectors := generateVectors(t)
	if *update {
		if err := os.MkdirAll(vectorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		old, _ := filepath.Glob(filepath.Join(vectorDir, "*.json"))
		for _, f := range old {
			os.Remove(f)
		}
	}
	for i, v := range vectors {
		_, err := Verify([]byte(v.Certificate), v.PublicKey)
		switch want, pinned := vectorRefusedFor[v.Name]; {
		case v.Valid && err != nil:
			t.Errorf("%s is valid and was refused: %v", v.Name, err)
		case !v.Valid && !pinned:
			t.Errorf("%s: no reason pinned", v.Name)
		case !v.Valid && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%s: refused with %v, not for %q", v.Name, err, want)
		}
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		b = append(b, '\n')
		path := filepath.Join(vectorDir, fmt.Sprintf("%02d-%s.json", i+1, v.Name))
		if *update {
			if err := os.WriteFile(path, b, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v (go test ./internal/recall -run TestTheRecallVectors -update writes them)", err)
		}
		if !bytes.Equal(got, b) {
			t.Errorf("%s: the published vector is not what the format now produces", path)
		}
	}
	files, _ := filepath.Glob(filepath.Join(vectorDir, "*.json"))
	if len(files) != len(vectors) {
		t.Errorf("%d vector files and %d vectors", len(files), len(vectors))
	}
}
