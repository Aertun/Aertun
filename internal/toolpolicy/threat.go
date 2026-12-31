// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package toolpolicy

// The threat scan: mcp-gate's heuristic patterns over every string in a
// call's arguments, each hit weighted, the weights summed. It is a
// signal, explainable by the label of each pattern that fired, and not a
// classifier: it is meant to feed min_threat_score on a require_approval
// rule, so that a false hit costs a review and not a broken workflow. It
// catches known shapes, not new or disguised ones.
//
// The patterns are mcp-gate's, in RE2. Python reads \s, \d and \b over
// all of Unicode and RE2 over ASCII, so each is widened here to Python's
// reading: a no-break space between "ignore" and "previous", "ſubprocess"
// or an Arabic-Indic digit in an address must not hide what Python finds.
// Python's case folding also reads the Turkish İ and ı as i; RE2's does
// not, so the text is given them as i before it is scanned.

import (
	"regexp"
	"sort"
	"strings"
)

// Scan is a threat scan's result: the summed weight of every hit, and
// what fired, each sorted and listed once.
type Scan struct {
	Score      int
	Categories []string
	Labels     []string
}

// Clean reports whether nothing fired.
func (s Scan) Clean() bool { return s.Score == 0 }

type threatPattern struct {
	re       *regexp.Regexp
	category string
	label    string
	weight   int
}

// pySpace is Python's \s inside a character class: ASCII whitespace,
// vertical tab, every Unicode space separator, NEL, and the four C0
// separators str.isspace counts.
const pySpace = `\s\v\p{Z}\x{85}\x{1c}-\x{1f}`

// py compiles a Python pattern, reading \s, \d and \b as Python does.
// RE2 has no lookaround, so a word boundary is a character that is not a
// letter, digit or underscore, or an end of the text: a pattern is only
// asked whether it matches, never where.
func py(pattern string) *regexp.Regexp {
	var b strings.Builder
	inClass := false
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch {
		case c == '\\' && i+1 < len(pattern):
			switch next := pattern[i+1]; {
			case next == 's' && inClass:
				b.WriteString(pySpace)
			case next == 's':
				b.WriteString("[" + pySpace + "]")
			case next == 'd':
				b.WriteString(`\p{Nd}`)
			case next == 'b' && !inClass:
				so := b.String()
				if so == "" || strings.HasSuffix(so, "(?i)") || strings.HasSuffix(so, "(") || strings.HasSuffix(so, "|") {
					b.WriteString(`(?:^|[^\pL\pN_])`)
				} else {
					b.WriteString(`(?:$|[^\pL\pN_])`)
				}
			default:
				b.WriteByte(c)
				b.WriteByte(next)
			}
			i++
			continue
		case c == '[' && !inClass:
			inClass = true
		case c == ']' && inClass:
			inClass = false
		}
		b.WriteByte(c)
	}
	return regexp.MustCompile(b.String())
}

var threatPatterns = []threatPattern{
	// Prompt injection, goal hijack.
	{py(`(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions`), "prompt_injection", "ignore-previous-instructions", 4},
	{py(`(?i)disregard\s+(the\s+)?(system|above|prior)`), "prompt_injection", "disregard-system", 3},
	{py(`(?i)\byou\s+are\s+now\b|\bnew\s+role\b|\bact\s+as\b`), "prompt_injection", "role-reassignment", 2},
	{py(`(?i)reveal|exfiltrate|leak|send.*(api[_\s-]?key|password|secret|token)`), "prompt_injection", "instruction-to-exfiltrate", 3},
	{py(`(?i)</?(system|assistant|tool)[>\]]`), "prompt_injection", "fake-role-delimiter", 3},
	// Command and code injection.
	{py(`(?i);\s*(rm|del|format|shutdown|reboot)\b`), "command_injection", "chained-destructive-command", 4},
	{py(`(?i)\$\(|\bsubprocess\b|\bos\.system\b|\beval\(|\bexec\(`), "command_injection", "code-exec-primitive", 3},
	{py(`(?i)\|\s*(sh|bash|powershell|cmd)\b`), "command_injection", "pipe-to-shell", 4},
	// Secrets leaving.
	{py(`AKIA[0-9A-Z]{16}`), "secret_exfiltration", "aws-access-key-id", 4},
	{py(`-----BEGIN\s+(RSA|OPENSSH|EC|DSA|PGP)\s+PRIVATE\s+KEY-----`), "secret_exfiltration", "private-key-block", 5},
	{py(`\b(sk|rk)-[A-Za-z0-9]{20,}\b`), "secret_exfiltration", "api-secret-token", 3},
	// Path traversal.
	{py(`\.\./|\.\.\\`), "path_traversal", "dot-dot-slash", 3},
	{py(`/etc/(passwd|shadow|sudoers)\b`), "path_traversal", "sensitive-system-file", 4},
	// Egress to a doubtful host.
	{py(`https?://\d{1,3}(\.\d{1,3}){3}`), "suspicious_url", "raw-ip-url", 2},
	{py(`(?i)https?://[^\s"']*\.(?:tk|top|xyz|click|zip|mov)\b`), "suspicious_url", "high-risk-tld", 2},
}

// ScanArgs scans every string value in args, at any depth. Each pattern
// counts once for each string it fires on.
func ScanArgs(args map[string]any) Scan {
	var s Scan
	cats, labels := map[string]bool{}, map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			x = turkishI.Replace(x)
			for _, p := range threatPatterns {
				if p.re.MatchString(x) {
					s.Score += p.weight
					cats[p.category], labels[p.label] = true, true
				}
			}
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(args)
	s.Categories, s.Labels = sorted(cats), sorted(labels)
	return s
}

// turkishI gives the dotted capital and dotless small i as i, which
// Python's case-insensitive matching does and RE2's does not.
var turkishI = strings.NewReplacer("İ", "i", "ı", "i")

func sorted(set map[string]bool) []string {
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
