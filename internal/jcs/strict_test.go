// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package jcs

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type inner struct {
	Done  bool   `json:"done"`
	Note  string `json:"note,omitempty"`
	Count int    `json:"count,omitempty"`
}

type base struct {
	Node string `json:"node"`
}

type outer struct {
	base
	At    time.Time        `json:"at"`
	Steps []inner          `json:"steps"`
	ByID  map[string]inner `json:"by_id"`
	Raw   json.RawMessage  `json:"raw"`
}

func TestDecodeStrictReadsOnlyWhatTheFormatDefines(t *testing.T) {
	var o outer
	ok := `{"node":"n","at":"2026-11-29T09:00:00Z","steps":[{"done":true}],"by_id":{"a":{"done":false,"note":"x"}},"raw":{"Anything":1}}`
	if err := DecodeStrict([]byte(ok), &o); err != nil || o.Node != "n" || !o.Steps[0].Done || o.ByID["a"].Note != "x" {
		t.Fatalf("%+v %v", o, err)
	}
	rest := `"at":"2026-11-29T09:00:00Z","by_id":{},"raw":1`
	for doc, want := range map[string]string{
		`{"node":"n","Node":"m","steps":[],` + rest + `}`:                    `has a member "Node"`,
		`{"node":"n","steps":[{"Done":true}],` + rest + `}`:                  `steps[0] has a member "Done"`,
		`{"node":"n","steps":[{}],` + rest + `}`:                             `steps[0] has no member "done"`,
		`{"node":"n","steps":[],"at":"x","by_id":{"a":{"extra":1}},"raw":1}`: `by_id.a has a member "extra"`,
		`{"steps":[],` + rest + `}`:                                          `has no member "node"`,
		`{"node":"n","node":"m"}`:                                            "twice",
		`{"node":"n"} {}`:                                                    "after the JSON text",
		`{"node":"n","steps":{"done":true}}`:                                 "steps is not an array",
		`{"node":"\ud800"}`:                                                  "surrogate",
	} {
		var o outer
		if err := DecodeStrict([]byte(doc), &o); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", doc, err, want)
		}
	}
}
