// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package proof

// A sealed file is a signed document of its own kind, in the form recall
// certificates and drill attestations share: {"format": F, "envelope": E},
// E a DSSE envelope signed with both halves of a dual key in the kind's own
// context, its payload an in-toto statement whose one subject carries the
// SHA-256 of the predicate's RFC 8785 form, as signed. Every object in it
// is read strictly (jcs.DecodeStrict), so a verifier in another language
// reads the same document.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aertun/aertun/internal/jcs"
	"github.com/aertun/aertun/internal/pack"
)

type sealedFile struct {
	Format   string   `json:"format"`
	Envelope Envelope `json:"envelope"`
}

type sealedSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type sealedStatement struct {
	Type          string          `json:"_type"`
	Subject       []sealedSubject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// predicateDigest is the SHA-256 of a predicate's canonical form.
func predicateDigest(raw []byte) (string, error) {
	c, err := jcs.Canonicalize(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}

// SealFile signs predicate as a document of kind format, its statement's
// one subject named subject.
func SealFile(format, context, predicateType, subject string, predicate any, k *pack.Key) ([]byte, error) {
	raw, err := json.Marshal(predicate)
	if err != nil {
		return nil, err
	}
	d, err := predicateDigest(raw)
	if err != nil {
		return nil, err
	}
	payload, err := StatementFor(predicateType, subject, d, raw)
	if err != nil {
		return nil, err
	}
	return SealPayload(format, context, payload, k)
}

// SealPayload signs a statement already written, as a document of kind
// format: for a test vector that must be wrong in a way SealFile would not
// write.
func SealPayload(format, context string, payload []byte, k *pack.Key) ([]byte, error) {
	env, err := SealIn(payload, context, k)
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(sealedFile{Format: format, Envelope: *env}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// StatementFor writes the statement SealFile would sign, with the subject
// digest given: for a test vector.
func StatementFor(predicateType, subject, digest string, predicate []byte) ([]byte, error) {
	return json.Marshal(sealedStatement{Type: StatementType,
		Subject:       []sealedSubject{{Name: subject, Digest: map[string]string{"sha256": digest}}},
		PredicateType: predicateType, Predicate: predicate})
}

// PredicateDigest is the digest a sealed file's subject carries for a
// predicate as written.
func PredicateDigest(raw []byte) (string, error) { return predicateDigest(raw) }

// OpenFile checks a document of kind format against a trusted key: both
// signatures in context, the statement's kind, and that its one subject
// carries the digest of the predicate it signs. It returns the subject's
// name and the predicate as signed, for the caller to read strictly.
func OpenFile(b []byte, format, context, predicateType string, pub pack.KeyPublic) (string, json.RawMessage, error) {
	var f sealedFile
	if err := jcs.DecodeStrict(b, &f); err != nil {
		return "", nil, fmt.Errorf("not a %s file: %w", format, err)
	}
	if f.Format != format {
		return "", nil, fmt.Errorf("the file is %q, not %s", f.Format, format)
	}
	payload, err := OpenIn(&f.Envelope, context, pub)
	if err != nil {
		return "", nil, err
	}
	var st sealedStatement
	if err := jcs.DecodeStrict(payload, &st); err != nil {
		return "", nil, fmt.Errorf("the statement: %w", err)
	}
	if st.Type != StatementType || st.PredicateType != predicateType {
		return "", nil, fmt.Errorf("the statement is not a %s", format)
	}
	d, err := predicateDigest(st.Predicate)
	if err != nil {
		return "", nil, err
	}
	if len(st.Subject) != 1 || len(st.Subject[0].Digest) != 1 || st.Subject[0].Digest["sha256"] != d {
		return "", nil, errors.New("the statement's subject is not the predicate it signs")
	}
	return st.Subject[0].Name, st.Predicate, nil
}
