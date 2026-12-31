// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package toolpolicy

// Conditions: a small predicate language over a call's arguments, built
// from plain JSON, with nothing in it that runs:
//
//	{"field": "amount", "op": "lt", "value": 500}
//	{"field": "path", "op": "startswith", "value": "/etc"}
//	{"all": [...]}  {"any": [...]}  {"not": {...}}
//
// field is a dotted path into the arguments ("filters.region"). The ops
// are eq ne lt le gt ge in not_in contains startswith endswith regex
// exists. A field that is not there satisfies only exists: absent data
// never matches by accident. A value of the wrong type for its op fails
// the condition, it does not fail the call.
//
// The comparisons are mcp-gate's, written down:
//   - lt, le, gt and ge compare numbers. A boolean is not one. A string
//     is read as a number the way Python's float() reads it (spaces
//     around it, _ between digits, any script's decimal digits), because
//     a server written in Python may read it so, and a deny rule must see
//     the number the server will act on.
//   - eq and ne compare JSON values: a number equals a number of the same
//     value, never a string; true equals 1 and false 0, as in Python,
//     where a server may read either for the other.
//   - in and not_in take a list (is the field one of these?) or a string
//     (is the field, a string, inside it?).
//   - contains asks whether the field (a list, a string or an object)
//     holds the value as an element, a substring or a member name.
//   - startswith, endswith and regex read the field as text: a string, a
//     number as it was written, True, False or None as Python writes
//     them, and a list or an object as its JSON (Python's str() would
//     quote differently, but a pattern inside an element is found).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type condition interface {
	eval(args map[string]any) bool
}

type allOf []condition

func (c allOf) eval(args map[string]any) bool {
	for _, p := range c {
		if !p.eval(args) {
			return false
		}
	}
	return true
}

type anyOf []condition

func (c anyOf) eval(args map[string]any) bool {
	for _, p := range c {
		if p.eval(args) {
			return true
		}
	}
	return false
}

type not struct{ inner condition }

func (c not) eval(args map[string]any) bool { return !c.inner.eval(args) }

type comparison struct {
	path  []string
	op    string
	value any
	re    *regexp.Regexp
}

func parseCondition(raw json.RawMessage, depth int) (condition, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("conditions nest more than %d deep", MaxDepth)
	}
	var m map[string]json.RawMessage
	if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] != '{' || json.Unmarshal(t, &m) != nil {
		return nil, errors.New("a condition is an object")
	}
	for _, k := range []string{"all", "any"} {
		list, ok := m[k]
		if !ok {
			continue
		}
		if len(m) != 1 {
			return nil, fmt.Errorf("%q stands alone in its condition, not beside %s", k, others(m, k))
		}
		var parts []json.RawMessage
		if err := json.Unmarshal(list, &parts); err != nil || len(parts) == 0 {
			return nil, fmt.Errorf("%q is a list of one or more conditions", k)
		}
		var out []condition
		for _, p := range parts {
			c, err := parseCondition(p, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		if k == "all" {
			return allOf(out), nil
		}
		return anyOf(out), nil
	}
	if inner, ok := m["not"]; ok {
		if len(m) != 1 {
			return nil, fmt.Errorf(`"not" stands alone in its condition, not beside %s`, others(m, "not"))
		}
		c, err := parseCondition(inner, depth+1)
		if err != nil {
			return nil, err
		}
		return not{c}, nil
	}
	return parseComparison(m)
}

func parseComparison(m map[string]json.RawMessage) (condition, error) {
	for k := range m {
		if k != "field" && k != "op" && k != "value" {
			return nil, fmt.Errorf("a condition is all, any, not, or field and op with a value; %q is none of these", k)
		}
	}
	var field, op string
	if json.Unmarshal(m["field"], &field) != nil || json.Unmarshal(m["op"], &op) != nil {
		return nil, errors.New("a comparison has a field and an op, both strings")
	}
	path, err := fieldPath(field)
	if err != nil {
		return nil, err
	}
	c := &comparison{path: path, op: op}
	raw, hasValue := m["value"]
	if op == "exists" {
		if hasValue {
			return nil, errors.New("exists takes no value")
		}
		return c, nil
	}
	if !hasValue {
		return nil, fmt.Errorf("%s needs a value", op)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&c.value); err != nil {
		return nil, err
	}
	switch op {
	case "eq", "ne", "contains":
	case "lt", "le", "gt", "ge":
		n, ok := c.value.(json.Number)
		if f, err := n.Float64(); !ok || err != nil || math.IsInf(f, 0) {
			return nil, fmt.Errorf("%s compares with a finite number", op)
		}
	case "in", "not_in":
		switch c.value.(type) {
		case []any, string:
		default:
			return nil, fmt.Errorf("%s takes a list, or a string", op)
		}
	case "startswith", "endswith":
		if _, ok := c.value.(string); !ok {
			return nil, fmt.Errorf("%s takes a string", op)
		}
	case "regex":
		s, ok := c.value.(string)
		if !ok || len(s) > MaxPattern {
			return nil, fmt.Errorf("regex takes a pattern of at most %d bytes", MaxPattern)
		}
		if c.re, err = regexp.Compile(s); err != nil {
			return nil, fmt.Errorf("the pattern %q is not one Go's RE2 reads: %v", s, err)
		}
	default:
		return nil, fmt.Errorf("%q is not an op; they are eq ne lt le gt ge in not_in contains "+
			"startswith endswith regex exists", op)
	}
	return c, nil
}

// others names the members of m other than k.
func others(m map[string]json.RawMessage, k string) string {
	var ks []string
	for o := range m {
		if o != k {
			ks = append(ks, strconv.Quote(o))
		}
	}
	sort.Strings(ks)
	return strings.Join(ks, ", ")
}

// fieldPath splits a dotted path: names, each one or more characters.
func fieldPath(s string) ([]string, error) {
	if err := text("a field", s, maxName); err != nil {
		return nil, err
	}
	parts := strings.Split(s, ".")
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("the field %q has an empty name in it", s)
		}
	}
	return parts, nil
}

// resolve walks a dotted path through objects, finding each name as a
// server that folds case would (names.go).
func resolve(path []string, args map[string]any) (any, bool) {
	var cur any = args
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if _, cur, ok = lookup(m, p); !ok {
			return nil, false
		}
	}
	return cur, true
}

func (c *comparison) eval(args map[string]any) bool {
	actual, found := resolve(c.path, args)
	if c.op == "exists" || !found {
		return found
	}
	switch c.op {
	case "eq":
		return equal(actual, c.value)
	case "ne":
		return !equal(actual, c.value)
	case "lt", "le", "gt", "ge":
		a, ok := number(actual)
		v, _ := number(c.value)
		if !ok || math.IsNaN(a) {
			return false
		}
		switch c.op {
		case "lt":
			return a < v
		case "le":
			return a <= v
		case "gt":
			return a > v
		}
		return a >= v
	case "in", "not_in":
		in, ok := member(actual, c.value)
		return ok && in == (c.op == "in")
	case "contains":
		in, ok := member(c.value, actual)
		return ok && in
	case "startswith", "endswith", "regex":
		s, ok := asText(actual)
		if !ok {
			return false
		}
		switch c.op {
		case "startswith":
			return strings.HasPrefix(s, c.value.(string))
		case "endswith":
			return strings.HasSuffix(s, c.value.(string))
		}
		return c.re.MatchString(s)
	}
	return false
}

// member says whether x is in container: an element of a list, a
// substring of a string (x a string too), or a member name of an object.
// It is false, false when the question has no answer for these types.
func member(x, container any) (in, ok bool) {
	switch c := container.(type) {
	case []any:
		for _, e := range c {
			if equal(x, e) {
				return true, true
			}
		}
		return false, true
	case string:
		s, isText := x.(string)
		return isText && strings.Contains(c, s), isText
	case map[string]any:
		s, isText := x.(string)
		if !isText {
			return false, false
		}
		_, in := c[s]
		return in, true
	}
	return false, false
}

func asText(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return string(x), true
	case bool:
		if x {
			return "True", true
		}
		return "False", true
	case nil:
		return "None", true
	}
	// Without HTML escaping: a pattern for <script> must find <script>.
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(v)
	return strings.TrimSuffix(b.String(), "\n"), err == nil
}

// number reads a JSON number, or a string Python's float() would read.
func number(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(string(x), 64)
		return f, err == nil || errors.Is(err, strconv.ErrRange)
	case string:
		return pyFloat(x)
	}
	return 0, false
}

// pyFloat reads s as Python's float() does: spaces around it, a single _
// between two digits, inf and nan. Go would also read hexadecimal, which
// Python does not, so that is refused.
func pyFloat(s string) (float64, bool) {
	s = asciiDigits(strings.TrimSpace(s))
	if s == "" || strings.ContainsAny(s, "xX") {
		return 0, false
	}
	if strings.Contains(s, "_") {
		for i := 0; i < len(s); i++ {
			if s[i] == '_' && (i == 0 || i == len(s)-1 || !digit(s[i-1]) || !digit(s[i+1])) {
				return 0, false
			}
		}
		s = strings.ReplaceAll(s, "_", "")
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil || errors.Is(err, strconv.ErrRange)
}

func digit(b byte) bool { return b >= '0' && b <= '9' }

// asciiDigits writes every decimal digit, of any script, as its ASCII
// digit: Python's float() reads "５０００" and "٥٠٠٠" as 5000. Unicode's
// decimal digits come in runs of ten from zero, so a digit's value is its
// distance from the start of its run, modulo ten.
func asciiDigits(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return r > 0x7f && unicode.Is(unicode.Nd, r) }) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r <= 0x7f || !unicode.Is(unicode.Nd, r) {
			return r
		}
		for _, rg := range unicode.Nd.R16 {
			if rune(rg.Lo) <= r && r <= rune(rg.Hi) {
				return '0' + (r-rune(rg.Lo))%10
			}
		}
		for _, rg := range unicode.Nd.R32 {
			if rune(rg.Lo) <= r && r <= rune(rg.Hi) {
				return '0' + (r-rune(rg.Lo))%10
			}
		}
		return r
	}, s)
}

// equal compares two JSON values as decoded with UseNumber. Two integers
// written without a fraction or an exponent compare exactly, as written;
// other numbers compare as doubles.
func equal(a, b any) bool {
	if x, ok := a.(bool); ok {
		if y, ok := b.(json.Number); ok {
			return boolNumber(x, y)
		}
	}
	if y, ok := b.(bool); ok {
		if x, ok := a.(json.Number); ok {
			return boolNumber(y, x)
		}
	}
	switch x := a.(type) {
	case json.Number:
		y, ok := b.(json.Number)
		if !ok {
			return false
		}
		if integer(string(x)) && integer(string(y)) {
			// JSON writes an integer one way, except zero, which may be -0.
			return string(x) == string(y) || (isZero(string(x)) && isZero(string(y)))
		}
		fx, ex := strconv.ParseFloat(string(x), 64)
		fy, ey := strconv.ParseFloat(string(y), 64)
		return ex == nil && ey == nil && fx == fy
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case nil:
		return b == nil
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !equal(x[i], y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			w, ok := y[k]
			if !ok || !equal(v, w) {
				return false
			}
		}
		return true
	}
	return false
}

func integer(s string) bool { return !strings.ContainsAny(s, ".eE") }

// boolNumber is Python's True == 1 and False == 0.
func boolNumber(b bool, n json.Number) bool {
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil {
		return false
	}
	if b {
		return f == 1
	}
	return f == 0
}

func isZero(s string) bool { return s == "0" || s == "-0" }
