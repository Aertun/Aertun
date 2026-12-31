// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"strings"
)

// simple is one command as the shell will run it.
type simple struct {
	words    []string  // quoting removed, line continuations joined
	writes   []string  // files its redirects write
	pipeTo   bool      // its output is the next command's input
	heredocs []heredoc // the heredocs it reads
	subs     []string  // the commands its command substitutions run
}

// heredoc is a heredoc's body. With an unquoted delimiter the shell
// expands the body, and a command substitution in it runs.
type heredoc struct {
	body   string
	expand bool
}

// parse reads a command line as a POSIX shell would split it: into simple
// commands at ; & && || | |& ( ) and newlines, each into words with their
// quoting removed, the files its redirects write, and the heredocs it
// reads. It returns the text with every heredoc body taken out, for
// matching against what runs. It reports false when the quoting does not
// close, or uses a form it does not read ($'...'), so the caller cannot be
// told what runs.
//
// A heredoc is found by the tokenizer: << unquoted, outside a comment, and
// its body is the lines after the line it is on, up to its delimiter. A
// << inside quotes or a comment is not one, and hides nothing.
//
// Nothing is expanded here. Expansions that run commands are found by the
// caller; a $VAR in a path is expanded by the path check.
func parse(text string) (cmds []simple, stripped string, ok bool) {
	type pending struct {
		delim  string
		tabs   bool // <<- strips leading tabs
		quoted bool
		cmd    int // index the command it belongs to will have
	}
	var (
		cur     simple
		word    strings.Builder
		inWord  bool
		quoted  bool // the word in progress has quoting in it
		target  = 0  // 0 a command word next; 1 a file written; 2 a word to skip; 3 a heredoc delimiter
		tabs    bool
		waiting []pending
		spans   [][2]int // heredoc bodies, as rune offsets, terminators included
	)
	endWord := func() {
		if !inWord {
			return
		}
		w := word.String()
		word.Reset()
		inWord = false
		switch target {
		case 1:
			cur.writes = append(cur.writes, w)
		case 0:
			cur.words = append(cur.words, w)
		case 3:
			waiting = append(waiting, pending{delim: w, tabs: tabs, quoted: quoted, cmd: len(cmds)})
		}
		quoted = false
		target = 0
	}
	endCmd := func() {
		endWord()
		if len(cur.words) > 0 || len(cur.writes) > 0 || len(cur.heredocs) > 0 || len(cur.subs) > 0 {
			cmds = append(cmds, cur)
		}
		cur = simple{}
		target = 0
	}
	attach := func(p pending, body string) {
		h := heredoc{body: body, expand: !p.quoted}
		switch {
		case p.cmd < len(cmds):
			cmds[p.cmd].heredocs = append(cmds[p.cmd].heredocs, h)
		default:
			cur.heredocs = append(cur.heredocs, h)
		}
	}
	r := []rune(text)
	for i := 0; i < len(r); i++ {
		c := r[i]
		switch {
		case c == '\\':
			if i+1 < len(r) {
				i++
				if r[i] != '\n' { // a line continuation joins the lines
					word.WriteRune(r[i])
					inWord = true
				}
			}
			continue
		case c == '\'':
			j := i + 1
			for j < len(r) && r[j] != '\'' {
				j++
			}
			if j == len(r) {
				return nil, "", false
			}
			word.WriteString(string(r[i+1 : j]))
			inWord, quoted, i = true, true, j
		case c == '"':
			j := i + 1
			for ; j < len(r) && r[j] != '"'; j++ {
				if r[j] == '\\' && j+1 < len(r) && strings.ContainsRune("\"\\$`\n", r[j+1]) {
					j++
					if r[j] != '\n' {
						word.WriteRune(r[j])
					}
					continue
				}
				// Expansions run inside double quotes too.
				if end, sub, ok := expansion(r, j); ok {
					if end < 0 {
						return nil, "", false
					}
					word.WriteString(string(r[j : end+1]))
					if sub != "" {
						cur.subs = append(cur.subs, sub)
					}
					j = end
					continue
				}
				word.WriteRune(r[j])
			}
			if j == len(r) {
				return nil, "", false
			}
			inWord, quoted, i = true, true, j
		case c == '$' && i+1 < len(r) && r[i+1] == '\'':
			// $'...': quoting with C escapes, decoded as the shell decodes it.
			end, text, ok := ansiC(r, i+2)
			if !ok {
				return nil, "", false
			}
			word.WriteString(text)
			inWord, quoted, i = true, true, end
		case c == '$' || c == '`':
			// A command substitution or arithmetic stays inside its word,
			// whose value the shell builds at run time; the command it
			// runs is kept to be classified, and a << in it is no heredoc.
			end, sub, ok := expansion(r, i)
			if !ok {
				word.WriteRune(c)
				inWord = true
				continue
			}
			if end < 0 {
				return nil, "", false
			}
			word.WriteString(string(r[i : end+1]))
			if sub != "" {
				cur.subs = append(cur.subs, sub)
			}
			inWord, i = true, end
			continue
		case c == '(' && !inWord && i+1 < len(r) && r[i+1] == '(':
			// (( ... )): arithmetic. It opens no heredoc, and runs only the
			// command substitutions in it, which are kept.
			end := matchParen(r, i)
			if end < 0 {
				return nil, "", false
			}
			cur.subs = append(cur.subs, substitutions(r[i+2:end])...)
			i = end
			continue
		case c == '#' && !inWord:
			for i+1 < len(r) && r[i+1] != '\n' {
				i++
			}
		case c == ' ' || c == '\t':
			endWord()
		case c == '\n':
			endCmd()
			// The heredocs opened on this line: their bodies follow it.
			for _, p := range waiting {
				from := i + 1
				var body strings.Builder
				j := i + 1
				for j < len(r) {
					k := j
					for k < len(r) && r[k] != '\n' {
						k++
					}
					line := string(r[j:k])
					cmp := line
					if p.tabs {
						cmp = strings.TrimLeft(line, "\t")
					}
					j = k + 1
					if cmp == p.delim {
						break
					}
					body.WriteString(line)
					body.WriteByte('\n')
				}
				attach(p, body.String())
				spans = append(spans, [2]int{from, min(j, len(r))})
				i = j - 1
			}
			waiting = nil
			continue
		case c == ';' || c == '(' || c == ')':
			endCmd()
		case c == '|':
			cur.pipeTo = true
			if i+1 < len(r) && r[i+1] == '|' {
				cur.pipeTo = false // || is not a pipe
			}
			endCmd()
			if i+1 < len(r) && (r[i+1] == '|' || r[i+1] == '&') {
				i++
				c = r[i]
			}
		case c == '&':
			if i+1 < len(r) && r[i+1] == '>' { // &> and &>>: both streams to a file
				endWord()
				i++
				if i+1 < len(r) && r[i+1] == '>' {
					i++
				}
				target = 1
				continue
			}
			endCmd()
			if i+1 < len(r) && r[i+1] == '&' {
				i++
			}
		case c == '>' || c == '<':
			// A word of digits right before is the descriptor, not an argument.
			if inWord && !quoted && isDigits(word.String()) {
				word.Reset()
				inWord = false
			} else {
				endWord()
			}
			next := func(s string) bool {
				if i+len(s) < len(r) && string(r[i+1:i+1+len(s)]) == s {
					i += len(s)
					return true
				}
				return false
			}
			switch {
			case c == '>' && next("&"):
				// >&2 duplicates a descriptor; >&file writes the file.
				j := i + 1
				for j < len(r) && r[j] >= '0' && r[j] <= '9' {
					j++
				}
				if j < len(r) && r[j] == '-' {
					j++
				}
				if j > i+1 && (j == len(r) || strings.ContainsRune(" \t\n;&|()<>", r[j])) {
					i = j - 1
					target = 0
				} else {
					target = 1
				}
			case c == '>':
				if !next(">") {
					next("|")
				}
				target = 1
			case next("<<"): // <<< a word to read
				target = 2
			case next("<"): // << or <<-: a heredoc, and its delimiter next
				tabs = next("-")
				target = 3
			case next("&"): // <&3 duplicates
				target = 2
			case next(">"): // <> opens for writing too
				target = 1
			default:
				target = 2
			}
			continue
		default:
			word.WriteRune(c)
			inWord = true
		}
	}
	endCmd()
	for _, p := range waiting { // a heredoc opened on the last line, with no body
		attach(p, "")
	}
	if len(cur.heredocs) > 0 {
		cmds = append(cmds, cur)
	}
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		b.WriteString(string(r[last:sp[0]]))
		last = sp[1]
	}
	b.WriteString(string(r[min(last, len(r)):]))
	return cmds, b.String(), true
}

// expansion finds a command substitution or arithmetic at r[i]: $( ),
// $(( )), $[ ] or a backquote. It returns the index of its last rune and,
// for a command substitution, the command it runs; ok is false when there
// is none at i, and end is -1 when it does not close.
func expansion(r []rune, i int) (end int, sub string, ok bool) {
	switch {
	case r[i] == '`':
		for j := i + 1; j < len(r); j++ {
			if r[j] == '\\' {
				j++
				continue
			}
			if r[j] == '`' {
				return j, string(r[i+1 : j]), true
			}
		}
		return -1, "", true
	case r[i] != '$' || i+1 >= len(r):
		return 0, "", false
	case r[i+1] == '(':
		end := matchParen(r, i+1)
		if end < 0 {
			return -1, "", true
		}
		if i+2 < len(r) && r[i+2] == '(' {
			// $(( )): arithmetic, whose command substitutions still run.
			return end, strings.Join(substitutions(r[i+3:end]), "\n"), true
		}
		return end, string(r[i+2 : end]), true
	case r[i+1] == '[':
		for j := i + 2; j < len(r); j++ {
			if r[j] == ']' {
				return j, "", true
			}
		}
		return -1, "", true
	}
	return 0, "", false
}

// substitutions are the commands the command substitutions in r run.
func substitutions(r []rune) []string {
	var out []string
	for j := 0; j < len(r); j++ {
		if end, sub, ok := expansion(r, j); ok && end > j {
			if sub != "" {
				out = append(out, sub)
			}
			j = end
		}
	}
	return out
}

// ansiC decodes a $'...' word from r[i], just past its opening quote: the
// index of its closing quote, and the text. \n, \t and the other C escapes,
// \xHH, \NNN octal, \uHHHH, \UHHHHHHHH and \cX are decoded.
func ansiC(r []rune, i int) (end int, text string, ok bool) {
	var b strings.Builder
	for j := i; j < len(r); j++ {
		c := r[j]
		if c == '\'' {
			return j, b.String(), true
		}
		if c != '\\' || j+1 >= len(r) {
			b.WriteRune(c)
			continue
		}
		j++
		switch e := r[j]; e {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'e', 'E':
			b.WriteByte(0x1b)
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case 'c':
			if j+1 < len(r) {
				j++
				b.WriteRune(r[j] & 0x1f)
			}
		case 'x', 'u', 'U':
			max := map[rune]int{'x': 2, 'u': 4, 'U': 8}[e]
			n, k := 0, 0
			for k < max && j+1 < len(r) && isHex(r[j+1]) {
				j++
				n = n*16 + hexVal(r[j])
				k++
			}
			if k == 0 {
				b.WriteRune('\\')
				b.WriteRune(e)
			} else if e == 'x' {
				b.WriteByte(byte(n))
			} else {
				b.WriteRune(rune(n))
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			n, k := int(e-'0'), 1
			for k < 3 && j+1 < len(r) && r[j+1] >= '0' && r[j+1] <= '7' {
				j++
				n = n*8 + int(r[j]-'0')
				k++
			}
			b.WriteByte(byte(n))
		default: // \\ \' \" \? and anything else: the character itself
			b.WriteRune(e)
		}
	}
	return -1, "", false
}

func isHex(c rune) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexVal(c rune) int {
	switch {
	case c >= 'a':
		return int(c-'a') + 10
	case c >= 'A':
		return int(c-'A') + 10
	}
	return int(c - '0')
}

// matchParen is the index of the parenthesis closing the one at open,
// past quotes and escapes, or -1.
func matchParen(r []rune, open int) int {
	depth := 0
	for k := open; k < len(r); k++ {
		switch r[k] {
		case '\\':
			k++
		case '\'':
			for k++; k < len(r) && r[k] != '\''; k++ {
			}
		case '"':
			for k++; k < len(r) && r[k] != '"'; k++ {
				if r[k] == '\\' {
					k++
				}
			}
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return k
			}
		}
	}
	return -1
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
