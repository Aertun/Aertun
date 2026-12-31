// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package inverse

// A drill proves an undo on a canary: the state read, the call made, the
// state read again, the undo run, and the state read a third time. It
// passes when the last reading is the first. A forward call that changes
// nothing the reads see proves nothing, and says so rather than passing
// (revoco's finding: "the only one whose failure mode is a passing
// test"). The result is signed as a drill attestation, in its own
// context, and names the tool's spec by its digest: a changed spec is an
// undrilled one.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/jcs"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/proof"
)

const (
	// DrillFormat names a drill attestation file, and is its signing
	// context.
	DrillFormat = "aertun/drill/v1"
	// DrillPredicate is the in-toto predicate an attestation carries.
	DrillPredicate = "https://aertun.github.io/drill/v1"
	// MaxAttestation bounds an attestation read back.
	MaxAttestation = 1 << 20
)

// The results a drill can have.
const (
	DrillPass         = "pass"
	DrillFail         = "fail"
	DrillNoOp         = "no-op"         // the call changed nothing the reads see
	DrillNotDrillable = "not-drillable" // nothing to prove, or nothing to read it by
)

// Caller calls tools: a Client, or a test's server.
type Caller interface {
	CallTool(name string, args map[string]any) (json.RawMessage, error)
}

// DrillResult is what a drill found.
type DrillResult struct {
	Result   string `json:"result"`
	Why      string `json:"why"`
	StepsRun int    `json:"steps_run"`
}

// Drill runs one tool's call with args on a canary, then its undo, and
// compares what the reads see before and after.
func Drill(c Caller, name string, t Tool, args map[string]any) DrillResult {
	if !t.Posture.Undoable() {
		posture := string(t.Posture)
		if posture == "" {
			posture = string(Unknown)
		}
		article := "a "
		if strings.ContainsAny(posture[:1], "aeiou") {
			article = "an "
		}
		return DrillResult{Result: DrillNotDrillable, Why: article + posture + " tool has no undo to prove"}
	}
	reads := t.Observe
	if len(reads) == 0 {
		reads = t.Capture
	}
	if len(reads) == 0 {
		return DrillResult{Result: DrillNotDrillable, Why: "nothing reads the state it changes: give the tool observe reads"}
	}
	v := Values{Call: args, Captures: map[string]any{}}
	before, err := observe(c, reads, v)
	if err != nil {
		return DrillResult{Result: DrillFail, Why: "the state could not be read first: " + err.Error()}
	}
	for _, cp := range t.Capture {
		cargs, missing := v.Args(cp.Args)
		if len(missing) > 0 {
			return DrillResult{Result: DrillFail, Why: fmt.Sprintf("capture %s: %v", cp.As, missing)}
		}
		res, err := c.CallTool(cp.Tool, cargs)
		if err != nil {
			return DrillResult{Result: DrillFail, Why: fmt.Sprintf("capture %s (%s): %v", cp.As, cp.Tool, err)}
		}
		if v.Captures[cp.As], err = ResultValue(res); err != nil {
			return DrillResult{Result: DrillFail, Why: fmt.Sprintf("capture %s: %v", cp.As, err)}
		}
	}
	res, err := c.CallTool(name, args)
	if err != nil {
		return DrillResult{Result: DrillFail, Why: "the call itself failed: " + err.Error()}
	}
	after, err := observe(c, reads, v)
	if err != nil {
		return DrillResult{Result: DrillFail, Why: "the state could not be read after the call: " + err.Error()}
	}
	if after == before {
		return DrillResult{Result: DrillNoOp, Why: "the call changed nothing the reads see, so the drill proves nothing: " +
			"give it a canary it changes"}
	}
	if v.Result, err = ResultValue(res); err != nil {
		return DrillResult{Result: DrillFail, Why: err.Error()}
	}
	steps, missing := t.Plan(v)
	if len(missing) > 0 {
		return DrillResult{Result: DrillFail, Why: fmt.Sprintf("the undo could not be resolved: %v", missing)}
	}
	ran := 0
	for _, st := range steps {
		if _, err := c.CallTool(st.Tool, st.Args); err != nil {
			return DrillResult{Result: DrillFail, Why: fmt.Sprintf("the undo's %s failed: %v", st.Tool, err), StepsRun: ran}
		}
		ran++
	}
	final, err := observe(c, reads, v)
	if err != nil {
		return DrillResult{Result: DrillFail, Why: "the state could not be read after the undo: " + err.Error(), StepsRun: ran}
	}
	if final != before {
		return DrillResult{Result: DrillFail, Why: "the state after the undo is not the state before the call", StepsRun: ran}
	}
	return DrillResult{Result: DrillPass, Why: "the state after the undo is the state before the call", StepsRun: ran}
}

// observe makes the reads and returns what they saw, canonical. A read
// the server answers with an error is a state too (a file not there),
// recorded as that and not its message; a read that gets no answer is not.
func observe(c Caller, reads []Capture, v Values) (string, error) {
	seen := map[string]any{}
	for _, r := range reads {
		args, missing := v.Args(r.Args)
		if len(missing) > 0 {
			return "", fmt.Errorf("%s: %v", r.As, missing)
		}
		res, err := c.CallTool(r.Tool, args)
		switch {
		case err != nil && res == nil:
			return "", fmt.Errorf("%s (%s): %w", r.As, r.Tool, err)
		case err != nil:
			seen[r.As] = map[string]any{"error": true}
		default:
			val, err := ResultValue(res)
			if err != nil {
				return "", err
			}
			seen[r.As] = val
		}
	}
	b, err := jcs.Marshal(seen)
	return string(b), err
}

// Attestation is a drill's signed account.
type Attestation struct {
	Format     string    `json:"format"`
	At         time.Time `json:"at"`
	FreshUntil time.Time `json:"fresh_until"` // past it, the undo is not counted as drilled
	By         string    `json:"by"`
	Issuer     string    `json:"issuer"`
	Target     string    `json:"target"`
	Tool       string    `json:"tool"`
	Spec       string    `json:"spec_sha256"` // the tool's spec it proved (Tool.Digest)
	Posture    Posture   `json:"posture"`
	Server     string    `json:"server,omitempty"` // as the server named itself
	DrillResult
}

// SealDrill signs an attestation with both halves of k.
func SealDrill(a Attestation, k *pack.Key) ([]byte, error) {
	a.Format = DrillFormat
	return proof.SealFile(DrillFormat, DrillFormat, DrillPredicate, "drill:"+a.Target+"#"+a.Tool, a, k)
}

// VerifyDrill checks an attestation file against a trusted key.
func VerifyDrill(b []byte, pub pack.KeyPublic) (*Attestation, error) {
	if len(b) > MaxAttestation {
		return nil, fmt.Errorf("an attestation is at most %d bytes", MaxAttestation)
	}
	name, raw, err := proof.OpenFile(b, DrillFormat, DrillFormat, DrillPredicate, pub)
	if err != nil {
		return nil, err
	}
	var a Attestation
	if err := jcs.DecodeStrict(raw, &a); err != nil {
		return nil, fmt.Errorf("the attestation: %w", err)
	}
	if a.Format != DrillFormat || name != "drill:"+a.Target+"#"+a.Tool {
		return nil, errors.New("the statement is not this drill's attestation")
	}
	return &a, nil
}
