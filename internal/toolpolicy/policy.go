// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

// Package toolpolicy decides what happens to one MCP tool call: the
// ruleset a firewall would have, for an agent's actions. The model is
// mcp-gate's (github.com/rsh1k/mcp-gate), ported, with the decisions its
// tests pin kept.
//
// A policy is an ordered list of rules and a default. The first rule that
// matches a call decides it; when none does, the default does, and that
// should be deny. A rule matches on:
//   - the tool, by globs (* and ?);
//   - the agent, by globs over its registered name;
//   - a condition over the call's arguments (condition.go), with no
//     code in it;
//   - a budget: a running total of one argument across the session's
//     calls, which stops the rule matching once this call would take it
//     past its limit, so a later rule, or the default, decides instead;
//   - a threat score over the arguments (threat.go), at or past a floor.
//
// It decides one of four effects: allow, deny, require_approval (refused
// here and now, answered as needing approval), or redact (forwarded with
// named argument fields masked).
//
// Where this departs from mcp-gate, it is stricter:
//   - The policy is JSON, read strictly. Unknown fields are refused, so
//     are duplicate members, and so is an empty list where mcp-gate
//     would read "*". A misspelt `tool` key would otherwise make a rule
//     match every tool.
//   - require_roles is refused. Aertun's agent registry holds names,
//     not roles, and the agents globs say who a rule is for.
//   - Patterns are Go's RE2, compiled when the policy loads, which keeps
//     a match linear in its input.
//   - A budget's amount must be a finite number, zero or more. In
//     mcp-gate a negative amount passed the rule and lowered the running
//     total, and "nan" counted as zero and then made the total NaN, which
//     no limit stops again. Either now stops the rule matching.
package toolpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/aertun/aertun/internal/jcs"
)

// Effect is what is done with a call.
type Effect string

const (
	Allow           Effect = "allow"
	Deny            Effect = "deny"
	RequireApproval Effect = "require_approval"
	Redact          Effect = "redact"
)

// DefaultRule is the rule a decision names when no rule matched.
const DefaultRule = "__default__"

// Redacted is what a redacted argument's value becomes.
const Redacted = "***REDACTED***"

// Bounds on a policy.
const (
	MaxPolicy      = 1 << 20 // bytes
	MaxRules       = 1000
	MaxDepth       = 32 // nested all, any and not
	MaxPattern     = 1024
	maxName        = 256
	maxReason      = 1024
	maxObligations = 32
	maxThreatFloor = 1000000
)

// Policy is a parsed, checked policy. Evaluating it cannot fail.
type Policy struct {
	Name    string
	Version string
	Default Effect
	Rules   []Rule
}

// Rule is one rule of a policy.
type Rule struct {
	ID          string
	Effect      Effect
	Reason      string
	Obligations map[string]string

	tools, agents []string
	postures      []string  // the postures it is for (inverse specs); none: every call
	when          condition // nil matches every call
	budget        *budget
	redact        []string
	threatFloor   int
	hasFloor      bool
}

type budget struct {
	key   string
	field []string // nil when it counts calls: each counts one
	limit float64
}

// Call is one tool call, as the policy sees it.
type Call struct {
	Tool  string
	Agent string
	Args  map[string]any // as DecodeArgs reads them
	// Posture is how completely the call can be undone, as the server's
	// inverse spec declares it: unknown when nothing declares it.
	Posture string
}

// Postures are those an inverse spec declares (internal/inverse).
var Postures = []string{"unknown", "irreversible", "compensable", "reversible", "idempotent"}

// Decision is what the policy decided for a call, and why.
type Decision struct {
	Effect      Effect
	Rule        string
	Reason      string
	Redact      []string          // the dotted paths a redact masks
	Obligations map[string]string // the rule's, for whoever acts on it
	Threat      Scan              // the arguments' threat scan
}

// Session holds the running totals budgets are counted in. One session
// decides one call at a time: Decide and then Commit, for each call, in
// order.
type Session struct{ totals map[string]float64 }

// NewSession starts a session with every total at zero.
func NewSession() *Session { return &Session{totals: map[string]float64{}} }

// Load reads and parses the policy at path.
func Load(path string) (*Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxPolicy+1))
	if err != nil {
		return nil, err
	}
	p, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Parse reads a policy, refusing anything it does not understand.
func Parse(b []byte) (*Policy, error) {
	if len(b) > MaxPolicy {
		return nil, fmt.Errorf("the policy is over %d bytes", MaxPolicy)
	}
	// The canonical form is computed only to refuse what it refuses: two
	// members of one name, which encoding/json would quietly read as the
	// last, and text that is not one JSON value.
	if _, err := jcs.Canonicalize(b); err != nil {
		return nil, fmt.Errorf("the policy is not one strict JSON document: %w", err)
	}
	if t := bytes.TrimSpace(b); len(t) == 0 || t[0] != '{' {
		return nil, errors.New("the policy is a JSON object")
	}
	var raw struct {
		Name    string            `json:"name"`
		Version json.RawMessage   `json:"version"`
		Default string            `json:"default_effect"`
		Rules   []json.RawMessage `json:"rules"`
	}
	if err := strict(b, &raw); err != nil {
		return nil, fmt.Errorf("the policy: %w", err)
	}
	p := &Policy{Name: "unnamed-policy", Version: "0", Default: Deny}
	if raw.Name != "" {
		if err := text("name", raw.Name, maxName); err != nil {
			return nil, err
		}
		p.Name = raw.Name
	}
	if len(raw.Version) > 0 {
		v, err := version(raw.Version)
		if err != nil {
			return nil, err
		}
		p.Version = v
	}
	if raw.Default != "" {
		e := Effect(raw.Default)
		if e != Allow && e != Deny && e != RequireApproval {
			return nil, fmt.Errorf("default_effect is allow, deny or require_approval, not %q", raw.Default)
		}
		p.Default = e
	}
	if len(raw.Rules) > MaxRules {
		return nil, fmt.Errorf("the policy has %d rules, more than %d", len(raw.Rules), MaxRules)
	}
	seen := map[string]bool{}
	for i, rr := range raw.Rules {
		r, err := parseRule(rr, i)
		if err != nil {
			return nil, err
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("two rules are named %q", r.ID)
		}
		seen[r.ID] = true
		p.Rules = append(p.Rules, r)
	}
	return p, nil
}

func parseRule(b json.RawMessage, i int) (Rule, error) {
	var raw struct {
		ID           string            `json:"id"`
		Effect       string            `json:"effect"`
		Tools        json.RawMessage   `json:"tools"`
		Agents       json.RawMessage   `json:"agents"`
		RequireRoles json.RawMessage   `json:"require_roles"`
		When         json.RawMessage   `json:"when"`
		Budget       json.RawMessage   `json:"budget"`
		Postures     json.RawMessage   `json:"postures"`
		Redact       json.RawMessage   `json:"redact_fields"`
		ThreatFloor  json.RawMessage   `json:"min_threat_score"`
		Reason       string            `json:"reason"`
		Obligations  map[string]string `json:"obligations"`
	}
	if t := bytes.TrimSpace(b); len(t) == 0 || t[0] != '{' {
		return Rule{}, fmt.Errorf("rule %d is not an object", i)
	}
	if err := strict(b, &raw); err != nil {
		return Rule{}, fmt.Errorf("rule %d: %w", i, err)
	}
	r := Rule{ID: raw.ID, Effect: Effect(raw.Effect), Reason: raw.Reason}
	if r.ID == "" {
		r.ID = fmt.Sprintf("rule-%d", i)
	}
	if err := text("a rule id", r.ID, maxName); err != nil {
		return Rule{}, err
	}
	if strings.HasPrefix(r.ID, "__") {
		return Rule{}, fmt.Errorf("rule %q: ids beginning __ are kept for decisions no rule made", r.ID)
	}
	fail := func(format string, a ...any) (Rule, error) {
		return Rule{}, fmt.Errorf("rule %q: %s", r.ID, fmt.Sprintf(format, a...))
	}
	switch r.Effect {
	case Allow, Deny, RequireApproval, Redact:
	default:
		return fail("effect is allow, deny, require_approval or redact, not %q", raw.Effect)
	}
	if len(raw.RequireRoles) > 0 {
		return fail("require_roles has nothing to match here: the agent registry holds names, not " +
			"roles, so name the agents the rule is for in agents")
	}
	var err error
	if r.tools, err = globs(raw.Tools); err != nil {
		return fail("tools: %v", err)
	}
	if r.agents, err = globs(raw.Agents); err != nil {
		return fail("agents: %v", err)
	}
	if len(raw.Postures) > 0 {
		if r.postures, err = strings1(raw.Postures); err != nil {
			return fail("postures: %v", err)
		}
		for _, p := range r.postures {
			if !slices.Contains(Postures, p) {
				return fail("postures: %q is not one of %s", p, strings.Join(Postures, ", "))
			}
		}
	}
	if len(raw.When) > 0 {
		if r.when, err = parseCondition(raw.When, 0); err != nil {
			return fail("when: %v", err)
		}
	}
	if len(raw.Budget) > 0 {
		if r.budget, err = parseBudget(raw.Budget); err != nil {
			return fail("budget: %v", err)
		}
	}
	if len(raw.Redact) > 0 {
		fields, err := strings1(raw.Redact)
		if err != nil {
			return fail("redact_fields: %v", err)
		}
		for _, f := range fields {
			if _, err := fieldPath(f); err != nil {
				return fail("redact_fields: %v", err)
			}
		}
		r.redact = fields
	}
	switch {
	case r.Effect == Redact && len(r.redact) == 0:
		return fail("a redact rule needs redact_fields")
	case r.Effect != Redact && len(r.redact) > 0:
		return fail("redact_fields is for a redact rule; on this one it would do nothing")
	}
	if len(raw.ThreatFloor) > 0 {
		n, err := wholeNumber(raw.ThreatFloor)
		if err != nil || n < 0 || n > maxThreatFloor {
			return fail("min_threat_score is a whole number from 0 to %d", maxThreatFloor)
		}
		r.threatFloor, r.hasFloor = int(n), true
	}
	if err := text("a reason", r.Reason, maxReason); r.Reason != "" && err != nil {
		return fail("%v", err)
	}
	if len(raw.Obligations) > maxObligations {
		return fail("more than %d obligations", maxObligations)
	}
	for k, v := range raw.Obligations {
		if text("an obligation", k, maxName) != nil || text("an obligation", v, maxReason) != nil {
			return fail("an obligation is a name and a value, each short text")
		}
	}
	r.Obligations = raw.Obligations
	return r, nil
}

func parseBudget(b json.RawMessage) (*budget, error) {
	var raw struct {
		Key   string          `json:"key"`
		Field string          `json:"field"`
		Count bool            `json:"count"`
		Limit json.RawMessage `json:"limit"`
	}
	if t := bytes.TrimSpace(b); len(t) == 0 || t[0] != '{' {
		return nil, errors.New("a budget is an object with key, field (or count) and limit")
	}
	if err := strict(b, &raw); err != nil {
		return nil, err
	}
	if err := text("its key", raw.Key, maxName); err != nil {
		return nil, err
	}
	var field []string
	switch {
	case raw.Count && raw.Field != "":
		return nil, errors.New("a budget sums a field or counts calls (count), not both")
	case !raw.Count:
		var err error
		if field, err = fieldPath(raw.Field); err != nil {
			return nil, err
		}
	}
	limit, err := literalNumber(raw.Limit)
	if err != nil || limit < 0 || math.IsInf(limit, 0) {
		return nil, errors.New("its limit is a finite number, zero or more")
	}
	return &budget{key: raw.Key, field: field, limit: limit}, nil
}

// Decide is the decision for c: the first rule that matches, or the
// default.
func (p *Policy) Decide(c Call, s *Session) Decision {
	scan := ScanArgs(c.Args)
	for i := range p.Rules {
		r := &p.Rules[i]
		if !r.matches(c, s, scan) {
			continue
		}
		reason := r.Reason
		if reason == "" {
			reason = "matched rule " + r.ID
		}
		return Decision{Effect: r.Effect, Rule: r.ID, Reason: reason, Redact: r.redact,
			Obligations: r.Obligations, Threat: scan}
	}
	return Decision{Effect: p.Default, Rule: DefaultRule,
		Reason: "no rule matched; default " + string(p.Default), Threat: scan}
}

func (r *Rule) matches(c Call, s *Session, scan Scan) bool {
	if !anyGlob(r.tools, c.Tool) || !anyGlob(r.agents, c.Agent) {
		return false
	}
	if len(r.postures) > 0 {
		posture := c.Posture
		if posture == "" {
			posture = "unknown"
		}
		if !slices.Contains(r.postures, posture) {
			return false
		}
	}
	if r.hasFloor && scan.Score < r.threatFloor {
		return false
	}
	if r.when != nil && !r.when.eval(c.Args) {
		return false
	}
	if r.budget != nil {
		add, ok := r.budget.amount(c.Args)
		if !ok || s.totals[r.budget.key]+add > r.budget.limit {
			return false
		}
	}
	return true
}

// amount is what a call adds to the budget: nothing when the field is
// absent, and not a call the budget can count (false) when the field is
// not a finite number, zero or more.
func (b *budget) amount(args map[string]any) (float64, bool) {
	if b.field == nil {
		return 1, true
	}
	v, found := resolve(b.field, args)
	if !found {
		return 0, true
	}
	f, ok := number(v)
	if !ok || f < 0 || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, false
	}
	return f, true
}

// Commit counts a call that went ahead under d against the budget of the
// rule that decided it. Call it once the call is forwarded, so a budget
// counts what was done, not what was asked.
func (p *Policy) Commit(c Call, d Decision, s *Session) {
	if d.Rule == DefaultRule {
		return
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.ID != d.Rule || r.budget == nil {
			continue
		}
		if add, ok := r.budget.amount(c.Args); ok {
			s.totals[r.budget.key] += add
		}
		return
	}
}

// DecodeArgs reads a call's arguments: a JSON object, or nothing, which is
// an empty one. Two members of one name are refused, so are two whose
// names differ only in case (names.go), and so is anything that is not
// strict JSON, so the arguments the policy reads are the ones a parser
// downstream reads too.
func DecodeArgs(raw json.RawMessage) (map[string]any, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return map[string]any{}, nil
	}
	if t[0] != '{' {
		return nil, errors.New("the arguments are a JSON object")
	}
	if _, err := jcs.Canonicalize(t); err != nil {
		return nil, fmt.Errorf("the arguments: %w", err)
	}
	var args map[string]any
	d := json.NewDecoder(bytes.NewReader(t))
	d.UseNumber()
	if err := d.Decode(&args); err != nil {
		return nil, fmt.Errorf("the arguments: %w", err)
	}
	if err := CheckNames(args); err != nil {
		return nil, fmt.Errorf("the arguments: %w", err)
	}
	return args, nil
}

// RedactArgs is a copy of args with each dotted path that is there masked.
// A path that is not there is passed over: masking what is absent is not
// an error.
func RedactArgs(args map[string]any, fields []string) map[string]any {
	out, _ := deepCopy(args).(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	for _, f := range fields {
		path, err := fieldPath(f)
		if err != nil {
			continue
		}
		cur := out
		for _, part := range path[:len(path)-1] {
			_, v, _ := lookup(cur, part)
			next, ok := v.(map[string]any)
			if !ok {
				cur = nil
				break
			}
			cur = next
		}
		if cur == nil {
			continue
		}
		// Found as a folding server would find it: "BCC" is masked too.
		if k, _, ok := lookup(cur, path[len(path)-1]); ok {
			cur[k] = Redacted
		}
	}
	return out
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = deepCopy(e)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = deepCopy(e)
		}
		return l
	}
	return v
}

// strict decodes b into v, refusing members v does not declare by their
// exact names.
func strict(b []byte, v any) error {
	if err := exactMembers(b, v); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	d.UseNumber()
	return d.Decode(v)
}

func text(what, v string, max int) error {
	if v == "" || len(v) > max || !utf8.ValidString(v) || strings.ContainsFunc(v, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) {
		return fmt.Errorf("%s is 1 to %d bytes of text with no control characters", what, max)
	}
	return nil
}

func version(raw json.RawMessage) (string, error) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, text("version", s, maxName)
	}
	var n json.Number
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&n) == nil && n != "" {
		return string(n), nil
	}
	return "", errors.New("version is a string or a number")
}

// literalNumber reads a JSON number written as one: a number in quotes is
// text, as everywhere else in a policy.
func literalNumber(raw json.RawMessage) (float64, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || !(t[0] == '-' || (t[0] >= '0' && t[0] <= '9')) {
		return 0, errors.New("not a number")
	}
	return strconv.ParseFloat(string(t), 64)
}

func wholeNumber(raw json.RawMessage) (int64, error) {
	if t := bytes.TrimSpace(raw); len(t) == 0 || !(t[0] == '-' || (t[0] >= '0' && t[0] <= '9')) {
		return 0, errors.New("not a number")
	}
	var n json.Number
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&n); err != nil {
		return 0, err
	}
	return n.Int64()
}

// strings1 reads a string, or a list of one or more strings.
func strings1(raw json.RawMessage) ([]string, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, errors.New("a string, or a list of strings, not null")
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return nil, errors.New("a string, or a list of strings")
	}
	if len(list) == 0 {
		return nil, errors.New("an empty list matches nothing; name at least one, or \"*\"")
	}
	return list, nil
}

// globs reads tool or agent globs: "*" when absent.
func globs(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return []string{"*"}, nil
	}
	list, err := strings1(raw)
	if err != nil {
		return nil, err
	}
	for _, g := range list {
		if g == "" || len(g) > maxName || !utf8.ValidString(g) {
			return nil, fmt.Errorf("a glob is 1 to %d bytes of text", maxName)
		}
		if strings.ContainsAny(g, `[]\`) {
			return nil, fmt.Errorf("%q: the wildcards are * and ? alone", g)
		}
	}
	return list, nil
}

func anyGlob(globs []string, s string) bool {
	for _, g := range globs {
		if glob(g, s) {
			return true
		}
	}
	return false
}

// glob matches s against a pattern in which * is any run of characters,
// ? is one, and everything else is itself: fnmatch's case-sensitive
// matching, without its brackets.
func glob(pattern, s string) bool {
	p, t := []rune(pattern), []rune(s)
	pi, ti, star, mark := 0, 0, -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ti
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case star >= 0:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
