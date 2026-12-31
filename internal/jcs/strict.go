// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package jcs

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"time"
)

var (
	rawType  = reflect.TypeOf(json.RawMessage(nil))
	timeType = reflect.TypeOf(time.Time{})
)

// DecodeStrict decodes one JSON text into v as a verifier in another
// language reads it. The text must be one this package canonicalises, so
// two members of the same name, a lone surrogate or trailing text are
// refused. And every member name, at any depth, must be byte-equal to the
// json tag of a field in the type it lands in: encoding/json alone would
// read "Done" as done and pass an unknown member by, and a document read
// one way here and another way elsewhere is two documents under one
// signature. A member whose field is not omitempty must be there: the
// encoder always writes one, so a document without it was not written by
// this format. An integer must be one every reader holds exactly, within
// I-JSON's 2^53-1. A json.RawMessage field takes any value, for the caller
// to read itself.
func DecodeStrict(b []byte, v any) error {
	if _, err := Canonicalize(b); err != nil {
		return err
	}
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		return err
	}
	if err := exact(doc, reflect.TypeOf(v), ""); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// exact checks doc's member names against t, recursively.
func exact(doc any, t reflect.Type, at string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if doc == nil || t == rawType || t == timeType {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := doc.(map[string]any)
		if !ok {
			return fmt.Errorf("%s is not an object", where(at))
		}
		fields := map[string]field{}
		members(t, fields)
		for k, val := range obj {
			f, ok := fields[k]
			if !ok {
				return fmt.Errorf("%s has a member %q this format does not define (names are exact)", where(at), k)
			}
			if err := exact(val, f.t, at+"."+k); err != nil {
				return err
			}
		}
		for _, k := range sortedNames(fields) {
			if _, ok := obj[k]; !ok && fields[k].required {
				return fmt.Errorf("%s has no member %q", where(at), k)
			}
		}
	case reflect.Slice, reflect.Array:
		arr, ok := doc.([]any)
		if !ok {
			return fmt.Errorf("%s is not an array", where(at))
		}
		for i, val := range arr {
			if err := exact(val, t.Elem(), fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		// An integer is one every reader holds exactly: I-JSON's range (RFC
		// 7493 section 2.2), not whatever a 64-bit field would take.
		f, ok := doc.(float64)
		if !ok || f != math.Trunc(f) || math.Abs(f) > 1<<53-1 {
			return fmt.Errorf("%s is not an integer of at most 2^53-1", where(at))
		}
	case reflect.Map:
		obj, ok := doc.(map[string]any)
		if !ok {
			return fmt.Errorf("%s is not an object", where(at))
		}
		for k, val := range obj {
			if err := exact(val, t.Elem(), at+"."+k); err != nil {
				return err
			}
		}
	}
	return nil
}

type field struct {
	t        reflect.Type
	required bool
}

// members collects a struct's json names, with an embedded struct's
// fields promoted as encoding/json promotes them.
func members(t reflect.Type, into map[string]field) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		required := !strings.Contains(","+opts+",", ",omitempty,")
		switch {
		case tag == "-" || (!f.IsExported() && !f.Anonymous):
		case f.Anonymous && tag == "" && f.Type.Kind() == reflect.Struct:
			members(f.Type, into)
		case tag != "":
			into[tag] = field{f.Type, required}
		default:
			into[f.Name] = field{f.Type, required}
		}
	}
}

func sortedNames(m map[string]field) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func where(at string) string {
	if at == "" {
		return "the document"
	}
	return strings.TrimPrefix(at, ".")
}
