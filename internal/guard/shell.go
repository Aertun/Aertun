// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

// Package guard decides what a coding agent's tool call can be taken back
// from, and keeps what it needs to take it back: irredux's guard
// (github.com/rsh1k/irredux), ported.
//
// The question is not whether a call looks dangerous. It is whether a
// snapshot of the working tree, taken first, can undo it. `rm -rf build/`
// looks alarming and is recoverable once something took a copy;
// `curl -X POST .../charge` looks routine and nothing recalls it. So a
// shell command sorts by what escapes the snapshot:
//
//   - ReadOnly: it changes nothing. No snapshot, no prompt.
//   - Local: it changes the working tree and nothing else. The snapshot
//     makes it reversible, whatever it was.
//   - Unknown: the text does not say. It is snapshotted, not prompted:
//     an agent runs hundreds of commands, and a guard that asks about
//     every unrecognised one is switched off within the hour.
//   - Escapes: it reaches past the tree: the network, a remote, a
//     registry, a cloud account, another machine, a path outside the
//     root, git's own store. No snapshot helps, and these are the calls a
//     person is asked about.
//
// A compound command is as severe as its worst part. The command is read
// as a shell reads it: tokenized with its quoting, operators, redirects
// and heredocs (parse.go), each command matched as it will run, with its
// quotes off and the tool's global options out, so `git -C . push` and
// `"git" push` are the push they are. Where the text cannot be read
// statically ($(...), backquotes, eval), the command is at least Unknown,
// and every other check still runs. Variables are expanded, those the
// command sets itself included, and a path through one that cannot be
// read counts as outside. A command run from a string (sh -c, watch, trap,
// git -c core.fsmonitor=...) or fed to an interpreter by a heredoc is
// classified too.
package guard

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Reach is how far a command's effects extend beyond the working tree.
type Reach int

const (
	ReadOnly Reach = iota
	Local
	// Unknown ranks below Escapes: an unclassified command is more likely
	// a local build step than an outbound payment, and the snapshot covers
	// the local case.
	Unknown
	Escapes
)

func (r Reach) String() string {
	return [...]string{"read_only", "local", "unknown", "escapes"}[r]
}

// Verdict is what a command can be taken back from.
type Verdict struct {
	Reach    Reach
	Why      string // a sentence the reader can act on; empty when nothing needs saying
	Snapshot bool   // whether a snapshot must be taken before it runs
	// Removes is whether it removes or overwrites a file: rm, mv, a
	// redirect, sed -i and the like. Where no snapshot can be taken, these
	// are the calls worth a question.
	Removes bool
	// Git is whether it changes the state of the repository at the root:
	// a commit, a reset, a checkout, a branch, the index. A snapshot holds
	// all it may change only with git's state beside the tree.
	Git bool
}

// The sentences each reach is explained by, when nothing more particular
// is known.
const (
	whyLocal    = "changes the working tree; snapshotted first"
	whyUnknown  = "not recognised, so it is snapshotted rather than predicted"
	whyOpaque   = "cannot be read statically, so it is snapshotted rather than predicted"
	whyOutside  = "writes outside the directory being snapshotted, so a local undo would not reach it"
	whyVariable = "names a path through a variable whose value cannot be read here, so where it writes is not known"
	whyGit      = "changes git's own store (.git), which no snapshot holds"
	whyAway     = "moves out of the directory being snapshotted, so what it then writes a local undo would not reach"
	whyCode     = "runs code given to it, which cannot be read here"
	whyCodePath = "runs code that names a path outside the directory being snapshotted"
)

// finding is the worst reach found so far, and why, and whether anything
// found removes or overwrites a file.
type finding struct {
	reach   Reach
	why     string
	removes bool
	git     bool // it changes the state of the repository at the root
}

func (f *finding) raise(r Reach, why string) {
	if r > f.reach || (r == f.reach && f.why == "") {
		f.reach, f.why = r, why
	}
}

func (f *finding) add(g finding) {
	f.raise(g.reach, g.why)
	f.removes = f.removes || g.removes
	f.git = f.git || g.git
}

// readOnlyCommands cannot change anything as they are called here. A
// wrong entry lets a writing command run with no snapshot, the one
// failure here that loses data, so the list is short, and each command
// irredux listed that writes or runs something has a rule of its own.
var readOnlyCommands = set(
	"basename", "cat", "cksum", "column", "comm", "cut", "date", "df", "diff", "dirname", "du", "echo",
	"false", "grep", "egrep", "fgrep", "head", "hostname", "id", "jq", "less", "ls", "md5sum", "more",
	"nl", "od", "printenv", "printf", "ps", "pwd", "readlink", "realpath", "seq", "sha1sum",
	"sha256sum", "sha512sum", "sleep", "stat", "tail", "test", "[", "top", "tr", "true", "type", "uname",
	"wc", "whereis", "which", "who", "whoami", "yes",
	// Builtins that bind a variable or change the shell's own state.
	"read", "local", "declare", "typeset", "set", "unset", "shift", "export", "return", "break",
	"continue", "exit", "alias", "let", "getopts",
	// Read or print, from irredux's measured unknowns.
	"cmp", "dig", "expr", "host", "join", "locale", "look", "nproc", "ping", "pgrep",
	"strings", "tty", "uuidgen", "wait",
)

// harmlessSink are files a redirect may write that hold nothing to undo.
var harmlessSink = set("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/1", "/dev/fd/2")

var navigation = set("cd", "pushd", "popd", "dirs")

// shellKeywords lead a command without being it.
var shellKeywords = set("do", "done", "if", "then", "elif", "else", "fi", "while", "until", "esac",
	"function", "{", "}", "!", "[[", "]]")

// shells run a command given as a string with -c.
var shells = set("sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "busybox")

// interpreters run code they are given: on standard input, in a heredoc,
// or inline with -c or -e. Code in another language cannot be read here.
var interpreters = set("node", "nodejs", "deno", "bun", "perl", "ruby", "php", "lua", "Rscript", "osascript",
	"pwsh", "powershell", "psql", "mysql", "mariadb", "sqlite3", "mongosh", "mongo", "redis-cli", "tclsh",
	"expect", "julia", "swift", "groovy", "scala", "irb")

func isInterpreter(name string) bool {
	return interpreters[name] || strings.HasPrefix(name, "python") || strings.HasPrefix(name, "pypy")
}

// privilege runs as another user, outside anything a snapshot holds.
var privilege = set("sudo", "doas", "pkexec", "su", "runuser")

// riskyVariables, set before a command, change what it runs or loads.
var riskyVariables = set("LESSOPEN", "LESSCLOSE", "PAGER", "MANPAGER", "EDITOR", "VISUAL", "BASH_ENV", "ENV",
	"PATH", "PYTHONSTARTUP", "PYTHONPATH", "PERL5OPT", "PERL5LIB", "RUBYOPT", "NODE_OPTIONS", "PROMPT_COMMAND",
	"IFS", "SHELLOPTS", "BASHOPTS", "SSH_ASKPASS")

func riskyVariable(name string) bool {
	return riskyVariables[name] || strings.HasPrefix(name, "GIT_") || strings.HasPrefix(name, "LD_") ||
		strings.HasPrefix(name, "DYLD_")
}

// Tools whose subcommands decide; an empty set means none is read-only,
// and a subcommand that is not read-only is a write the snapshot covers.
var subcommandTools = map[string]map[string]bool{
	"docker":    set("ps", "images", "inspect", "logs", "version", "info"),
	"podman":    set("ps", "images", "inspect", "logs", "version", "info"),
	"kubectl":   set("get", "describe", "logs", "explain", "version", "top"),
	"npm":       set("ls", "list", "view", "outdated", "why"),
	"pip":       set("list", "show", "freeze", "check"),
	"pip3":      set("list", "show", "freeze", "check"),
	"uv":        set("tree", "version"),
	"cargo":     set("tree", "metadata", "search"),
	"pipx":      set("list"),
	"terraform": set("plan", "show", "validate", "version", "output"),
	"tofu":      set("plan", "show", "validate", "version", "output"),
	"make":      set(), "pytest": set(), "curl": set(), "go": set(),
}

// globalOptions are each tool's options that come before its subcommand
// and take a value of their own: dropped, with the value, when a command
// is matched against the one-way doors, so `kubectl -n prod delete` is a
// delete.
var globalOptions = map[string]map[string]bool{
	"git": set("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix",
		"--exec-path", "--list-cmds"),
	"kubectl": set("-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server",
		"--token", "--as", "--as-group", "--request-timeout", "--certificate-authority", "--client-key",
		"--client-certificate", "-v", "--profile"),
	"oc":        set("-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server", "--token"),
	"helm":      set("-n", "--namespace", "--kube-context", "--kubeconfig", "--registry-config", "--repository-cache"),
	"docker":    set("-H", "--host", "--context", "-c", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"),
	"podman":    set("--url", "--connection", "-c", "--root", "--runroot", "--log-level"),
	"npm":       set("--otp", "--registry", "--prefix", "-w", "--workspace", "--userconfig", "--globalconfig", "--cache", "-C"),
	"pnpm":      set("--otp", "--registry", "--prefix", "-w", "--workspace", "-C", "--dir", "--filter"),
	"yarn":      set("--otp", "--registry", "--cwd", "--cache-folder"),
	"cargo":     set("-Z", "--config", "--manifest-path", "-C", "--color"),
	"gh":        set("-R", "--repo", "--hostname"),
	"pulumi":    set("-s", "--stack", "-C", "--cwd"),
	"terraform": set(), "tofu": set(), "gem": set(), "twine": set(),
}

// escapeRule marks a command that leaves the working tree.
type escapeRule struct {
	re  *regexp.Regexp
	and *regexp.Regexp // a second pattern that must match too, where Python used a lookahead
	why string         // what cannot be undone, not that something is scary
}

func rule(re, why string) escapeRule {
	return escapeRule{re: regexp.MustCompile("(?i)" + re), why: why}
}

// escapeRules are one-way doors. They are matched against each command as
// it will run, and against the whole text without heredoc bodies, since a
// split cannot always be trusted to isolate them: a false positive costs a
// question, a false negative what cannot be had back.
var escapeRules = []escapeRule{
	// Version control, outbound.
	rule(`\bgit\s+push\b.*(--force|--delete|\s-f\b|\s-d\b|\s:)`,
		"force-pushes or deletes a remote ref; anyone who already fetched keeps the old history"),
	rule(`\bgit\s+push\b`, "publishes commits to a remote; a local undo does not retract them"),
	rule(`\bgit\s+(send-email|lfs\s+push|request-pull)\b`, "sends commits to someone else"),
	rule(`\bgit\s+tag\b.*\s-d\b`, "deletes a tag others may already have fetched"),
	// Git's own store: no snapshot holds it.
	rule(`\bgit\s+reflog\s+(expire|delete)\b`, "erases the reflog, the record a lost commit is recovered from"),
	rule(`\bgit\s+branch\b.*(\s-D\b|\s-d\s+(-f|--force)\b|--delete\s+(-f|--force)\b|(-f|--force)\s+(-d|--delete)\b)`,
		"deletes a branch, whose commits no snapshot holds"),
	rule(`\bgit\s+stash\s+(drop|clear)\b`, "discards a stash, which no snapshot holds"),
	rule(`\bgit\s+(gc\b.*--prune|prune\b)`, "prunes the unreachable commits a mistake would be recovered from"),
	rule(`\bgit\s+update-ref\s+(-d|--delete)\b`, "deletes a ref, which no snapshot holds"),
	rule(`\bgit\s+(filter-branch|filter-repo)\b`, "rewrites the repository's history, which no snapshot holds"),
	// Code hosting.
	rule(`\bgh\s+(pr\s+(merge|close|create|edit|comment|review)|issue\s+(create|close|edit|comment|delete)|`+
		`release\s+(create|delete|edit|upload)|repo\s+(delete|create|edit|rename|archive)|`+
		`label\s+(create|delete|edit|clone)|secret\s+(set|delete)|variable\s+(set|delete)|`+
		`workflow\s+(run|enable|disable)|run\s+(cancel|rerun|delete)|ruleset\s+(create|delete|edit)|`+
		`gist\s+(create|edit|delete)|auth\s+(login|logout|refresh|setup-git)|config\s+set)\b`,
		"changes state on GitHub, or this machine's GitHub credentials, outside anything a snapshot restores"),
	rule(`\bgh\s+api\b.*(\s-X\s*(POST|PUT|PATCH|DELETE)|--method[=\s]+(POST|PUT|PATCH|DELETE)|\s-[fF]\s|--field|--raw-field|--input)`,
		"changes state on GitHub through its API"),
	// Package registries: immutable once published.
	rule(`\b(npm|pnpm|yarn)\s+(publish|unpublish|deprecate)\b`, "publishes to npm; registry versions are immutable"),
	rule(`\b(twine\s+upload|uv\s+publish|flit\s+publish|poetry\s+publish)\b`,
		"publishes to PyPI; versions cannot be replaced, only yanked"),
	rule(`\bcargo\s+(publish|yank)\b`, "publishes to crates.io; versions are permanent"),
	rule(`\b(gem\s+(push|yank)|dotnet\s+nuget\s+push|mvn\s+deploy|gradlew?\s+publish)\b`, "publishes a package to a registry"),
	rule(`\b(docker|podman)\s+push\b`, "pushes an image to a registry"),
	rule(`\b(docker|podman)\s+(rm|rmi|(volume|container|image|network)\s+(rm|prune)|system\s+prune)\b`,
		"removes containers, images or volumes the daemon holds, outside the working tree"),
	rule(`\b(docker|podman)[\s-]compose\b.*\b(down\b.*(\s-v\b|--volumes)|rm\b)`,
		"removes containers or volumes the daemon holds, outside the working tree"),
	// Cloud and infrastructure.
	rule(`\b(terraform|tofu)\s+(apply|destroy|import|state\s+(rm|mv|push))\b`, "changes real infrastructure"),
	rule(`\bpulumi\s+(up|destroy|import|refresh|cancel|state\s+delete|stack\s+rm)\b`, "changes real infrastructure"),
	rule(`\b(aws|gcloud|az|gsutil|s3cmd|rclone)\s`, "acts on a cloud account; nothing local reverses it"),
	rule(`\b(kubectl|oc)\s+(apply|create|delete|edit|scale|patch|replace|drain|cordon|uncordon|rollout|set|label|annotate|taint|exec|cp|run|debug)\b`,
		"changes cluster state"),
	rule(`\bhelm\s+(install|upgrade|uninstall|rollback|delete)\b`, "changes cluster state"),
	// Outbound requests with a body or a method that changes something,
	// short options clustered or not.
	{re: regexp.MustCompile(`(?i)\bcurl\b`),
		and: regexp.MustCompile(`(?i)(\s-[a-zA-Z]*X\s*(POST|PUT|PATCH|DELETE)|--request[=\s]+(POST|PUT|PATCH|DELETE)|` +
			`--data|--json|--form|--upload-file|\s-[a-zA-Z]*[dFT])`),
		why: "sends data to a remote service; the request cannot be recalled"},
	rule(`\bwget\b.*(--post-data|--post-file|--method[=\s]+(POST|PUT|PATCH|DELETE)|--body-data|--body-file)`,
		"sends data to a remote service"),
	rule(`\bhttps?\b.*\b(POST|PUT|PATCH|DELETE)\b`, "sends data to a remote service"),
	rule(`\b(nc|ncat|netcat|socat|telnet|ftp|sftp|tftp)\b`, "opens a connection to another machine"),
	rule(`\bssh\s+\S+\s+\S`, "runs a command on another machine, outside this snapshot"),
	rule(`\b(scp|rsync)\b.*\S+:`, "copies to or from another machine"),
	// Messaging: it cannot be unsent.
	rule(`\b(sendmail|mailx?|mutt)\b`, "sends mail; it cannot be unsent"),
	// A database server is not the working tree.
	rule(`\b(psql|mysql|mariadb|sqlcmd|mongosh|mongo|redis-cli|sqlite3)\b.*(\b(DROP|DELETE|TRUNCATE|FLUSHALL|FLUSHDB|ALTER|UPDATE)\b|dropDatabase|\.drop\(|deleteMany|deleteOne|\.remove\()`,
		"changes a database server, which the snapshot does not hold"),
	rule(`\b(dropdb|dropuser)\b`, "drops a database, which the snapshot does not hold"),
	// Privilege puts changes outside the snapshot.
	rule(`\b(sudo|doas|pkexec)\b`, "runs as root; changes outside the working tree are not snapshotted"),
	// Device level.
	rule(`\b(mkfs(\.\w+)?|fdisk|parted|dd)\b`, "writes at the device level"),
	rule(`\bshred\b`, "overwrites data so it cannot be recovered"),
	// Installing system-wide reaches outside the tree.
	rule(`\b(npm|pnpm|yarn)\s+.*(\s-g\b|--global\b)`, "installs system-wide, outside the working tree"),
}

func matchEscape(text string) string {
	for _, r := range escapeRules {
		if r.re.MatchString(text) && (r.and == nil || r.and.MatchString(text)) {
			return r.why
		}
	}
	return ""
}

// opaqueSyntax is shell syntax that runs a command whose text is not here
// to read: command and process substitution.
var opaqueSyntax = regexp.MustCompile(`\$\(|` + "`" + `|[<>]\(`)

// opaqueWords run text the shell builds at run time.
var opaqueWords = set("eval", "source", ".", "exec", "command_not_found_handle")

// Classify sorts a shell command run in root by what a snapshot of root
// cannot undo.
func Classify(command, root string) Verdict { return ClassifyIn(command, root, root) }

// ClassifyIn sorts a shell command run in cwd by what a snapshot of root
// cannot undo: relative paths are read from cwd, and a write to a path
// outside root escapes. With no root, that check is off.
func ClassifyIn(command, cwd, root string) Verdict {
	text := strings.TrimSpace(command)
	if text == "" {
		return Verdict{Reach: ReadOnly}
	}
	at := place{root: resolveRoot(root)}
	if at.root != "" {
		at.cwd = resolveRoot(cwd)
		if at.cwd == "" {
			at.cwd = at.root
		}
	}
	f := classifyText(text, at, vars{}, 0)
	switch f.reach {
	case ReadOnly:
		return Verdict{Reach: ReadOnly}
	case Local:
		if f.why == "" {
			f.why = whyLocal
		}
	case Unknown:
		if f.why == "" {
			f.why = whyUnknown
		}
	}
	return Verdict{Reach: f.reach, Why: f.why, Snapshot: true, Removes: f.removes, Git: f.git}
}

// place is where a command runs, and the root its snapshot covers.
type place struct{ cwd, root string }

// vars are the values a variable may have, set by the command itself; a
// variable with no values known (read from input) is present and empty.
type vars map[string][]string

const maxDepth = 4

func classifyText(text string, at place, v vars, depth int) finding {
	var f finding
	if depth > maxDepth {
		f.raise(Unknown, whyOpaque)
		return f
	}
	cmds, stripped, ok := parse(text)
	if !ok {
		if why := matchEscape(text); why != "" {
			f.raise(Escapes, why)
		}
		f.raise(Unknown, "the quoting does not close, so what runs cannot be read")
		f.add(unparsedFinding(text))
		return f
	}
	if why := matchEscape(stripped); why != "" {
		f.raise(Escapes, why)
	}
	if opaqueSyntax.MatchString(stripped) {
		f.raise(Unknown, whyOpaque)
	}
	away, nested := false, false
	for i, c := range cmds {
		// Each command as it will run, its variables given every value the
		// command gave them, against the one-way doors and the rules that
		// find a verb anywhere in one command.
		for _, words := range expandWords(normalized(c.words), v) {
			line := strings.Join(words, " ")
			if why := matchEscape(line); why != "" {
				f.raise(Escapes, why)
			}
			if why := matchLoose(line); why != "" {
				f.raise(Escapes, why)
			}
		}
		for _, sub := range c.subs {
			f.add(classifyText(sub, at, v, depth+1))
		}
		f.add(simpleFinding(c, at, v, depth))
		f.add(heredocFinding(cmds, i, at, v, depth))
		away = away || navigatesAway(c, at, v)
		nested = nested || entersNestedRepo(c, at, v)
		bind(c, v)
	}
	if nested && f.git && f.reach < Unknown {
		f.raise(Unknown, whyNestedRepo)
	}
	// Once the shell has left the root, a later write lands where the
	// snapshot does not reach.
	if away && f.reach != ReadOnly && f.reach != Escapes {
		f.raise(Escapes, whyAway)
	}
	return f
}

// bind records what a command sets: VAR=value with no command after it,
// export VAR=value, a for loop's variable, and read's, whose value is the
// input's.
func bind(c simple, v vars) {
	w := c.words
	// A value is stored as it expands now, so a later use reads it whole:
	// x=$HOME; rm -rf $x is rm -rf on the home directory.
	setTo := func(a string) {
		name, val, _ := strings.Cut(a, "=")
		name = strings.TrimSuffix(name, "+")
		if vals, ok := expand(val, v); ok {
			v[name] = vals
		} else {
			v[name] = []string{} // built at run time: not readable here
		}
	}
	switch {
	case len(w) > 0 && allAssignments(w):
		for _, a := range w {
			setTo(a)
		}
	case len(w) > 1 && declarers[w[0]]:
		for _, a := range w[1:] {
			if isAssignment(a) {
				setTo(a)
			}
		}
	case len(w) > 2 && (w[0] == "for" || w[0] == "select") && w[2] == "in":
		var vals []string
		for _, word := range w[3:] {
			for _, b := range expandBraces(word) {
				e, ok := expand(b, v)
				if !ok {
					v[w[1]] = []string{}
					return
				}
				vals = append(vals, e...)
			}
		}
		v[w[1]] = vals
	case len(w) > 1 && w[0] == "read":
		for _, a := range w[1:] {
			if !strings.HasPrefix(a, "-") {
				v[a] = []string{}
			}
		}
	}
}

func allAssignments(w []string) bool {
	for _, a := range w {
		if !isAssignment(a) {
			return false
		}
	}
	return true
}

// simpleFinding classifies one command.
func simpleFinding(c simple, at place, v vars, depth int) finding {
	f, movedAway := commandFinding(c, at, v, depth)
	// env -C moved it out of the root: what it writes there is not covered.
	if movedAway && f.reach != ReadOnly && f.reach != Escapes {
		f.raise(Escapes, whyAway)
	}
	return f
}

// commandFinding classifies one command, and reports whether a wrapper
// ran it outside the root.
func commandFinding(c simple, at place, v vars, depth int) (f finding, movedAway bool) {
	for _, w := range c.writes {
		if harmlessSink[w] {
			continue
		}
		f.add(pathFinding(w, at, v, Local, whyLocal, pathMode{surely: true}))
		f.removes = true
	}
	words := c.words
	i := 0
	for i < len(words) && isAssignment(words[i]) {
		f.add(assignmentFinding(words[i], at, v, depth))
		i++
	}
	if i == len(words) {
		return f, false // binds variables, and changes no file; a risky one is raised above
	}
	for i < len(words) && shellKeywords[words[i]] {
		i++
	}
	if i < len(words) && (words[i] == "for" || words[i] == "select" || words[i] == "case") {
		return f, false
	}
	// Wrappers run the command after them, which decides.
	for i < len(words) {
		name := filepath.Base(words[i])
		switch name {
		case "env":
			i++
			for i < len(words) && (strings.HasPrefix(words[i], "-") || isAssignment(words[i])) {
				a := words[i]
				switch {
				case a == "--split-string" || strings.HasPrefix(a, "--split-string="):
					code := strings.TrimPrefix(strings.TrimPrefix(a, "--split-string"), "=")
					if code == "" && i+1 < len(words) {
						code = strings.Join(words[i+1:], " ")
					}
					f.add(classifyText(code, at, v, depth+1))
					return f, movedAway
				case a == "--chdir" || strings.HasPrefix(a, "--chdir="):
					dir := strings.TrimPrefix(strings.TrimPrefix(a, "--chdir"), "=")
					if dir == "" && i+1 < len(words) {
						i++
						dir = words[i]
					}
					movedAway = movedAway || outsideRoot(dir, at, v)
				case a == "--unset":
					i++
				case isAssignment(a):
					f.add(assignmentFinding(a, at, v, depth))
				case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--"):
					// A cluster of short options; S, C and u take a value,
					// the rest of the cluster or the next word.
					for k := 1; k < len(a); k++ {
						if !strings.ContainsRune("SCu", rune(a[k])) {
							continue
						}
						val := a[k+1:]
						if val == "" && i+1 < len(words) {
							i++
							val = words[i]
						}
						switch a[k] {
						case 'S':
							rest := []string{val}
							if i+1 < len(words) {
								rest = append(rest, words[i+1:]...)
							}
							f.add(classifyText(strings.Join(rest, " "), at, v, depth+1))
							return f, movedAway
						case 'C':
							movedAway = movedAway || outsideRoot(val, at, v)
						}
						break
					}
				}
				i++
			}
			continue
		case "nice", "nohup", "time", "stdbuf", "ionice", "chrt", "taskset", "timeout", "command", "builtin":
			i++
			for i < len(words) && strings.HasPrefix(words[i], "-") {
				if words[i] == "-n" || words[i] == "-c" || words[i] == "-s" || words[i] == "-k" {
					i++
				}
				i++
			}
			if name == "timeout" && i < len(words) {
				i++ // the duration
			}
			continue
		case "watch":
			// watch runs its arguments through sh -c, again and again.
			i++
			for i < len(words) && strings.HasPrefix(words[i], "-") {
				if words[i] == "-n" || words[i] == "--interval" {
					i++
				}
				i++
			}
			f.add(classifyText(strings.Join(words[i:], " "), at, v, depth+1))
			return f, movedAway
		case "tmux", "screen":
			// Keys typed into a pane are a command; so is what a new
			// session or window runs, its last word.
			rest := words[i+1:]
			f.raise(Unknown, whyUnknown)
			if hasAny(rest, "send-keys", "send", "stuff") {
				var typed []string
				for _, w := range rest {
					if !strings.HasPrefix(w, "-") && !tmuxKeys[w] {
						typed = append(typed, w)
					}
				}
				f.add(classifyText(strings.Join(typed, " "), at, v, depth+1))
			} else if len(rest) > 0 {
				f.add(classifyText(rest[len(rest)-1], at, v, depth+1))
			}
			return f, movedAway
		case "chroot":
			f.raise(Escapes, "runs in another root, outside anything a snapshot holds")
			return f, movedAway
		}
		if spec, ok := runners[name]; ok {
			// Runs the command after its options and its own positionals.
			i++
			for i < len(words) && strings.HasPrefix(words[i], "-") && words[i] != "--" {
				if spec.shell[words[i]] && i+1 < len(words) {
					f.add(classifyText(words[i+1], at, v, depth+1))
					return f, movedAway
				}
				if spec.valued[words[i]] {
					i++
				}
				i++
			}
			if i < len(words) && words[i] == "--" {
				i++
			}
			i += spec.positionals
			if i+1 < len(words) && spec.shell[words[i]] { // flock FILE -c '...'
				f.add(classifyText(words[i+1], at, v, depth+1))
				return f, movedAway
			}
			if spec.unknownArgs {
				f.raise(Unknown, "runs a command with arguments it reads from its input")
			}
			if i >= len(words) {
				return f, movedAway
			}
			if spec.unknownArgs && fileMutators[filepath.Base(words[i])] {
				// Paths read from input: where it writes is not known.
				f.raise(Escapes, "changes files named on its input, so where it writes is not known")
				f.removes = true
			}
			g, moved := commandFinding(simple{words: words[i:]}, at, v, depth)
			f.add(g)
			return f, movedAway || moved
		}
		break
	}
	if i == len(words) {
		return f, movedAway
	}
	name, args := filepath.Base(words[i]), words[i+1:]
	switch {
	case navigation[name]:
		return f, movedAway
	case privilege[name]:
		f.raise(Escapes, "runs as another user; changes outside the working tree are not snapshotted")
		return f, movedAway
	case name == "trap":
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) > 0 && args[0] != "-p" && args[0] != "-l" && args[0] != "-" {
			f.add(classifyText(args[0], at, v, depth+1))
		}
		return f, movedAway
	case declarers[name]:
		for _, a := range args {
			if isAssignment(a) {
				f.add(assignmentFinding(a, at, v, depth))
			}
		}
		return f, movedAway
	case shells[name]:
		if code, ok := inlineCode(args, "-c"); ok {
			f.add(classifyText(code, at, v, depth+1))
			return f, movedAway
		}
		f.raise(Unknown, whyCode) // a script, or what arrives on its input
		f.add(argsFinding(name, args, at, v))
		return f, movedAway
	case isInterpreter(name):
		f.raise(Unknown, whyCode)
		for _, flag := range []string{"-c", "-e", "--eval", "-E", "--command"} {
			if code, ok := inlineCode(args, flag); ok {
				f.add(codePaths(code, at))
				if why := matchEscape(name + " " + code); why != "" {
					f.raise(Escapes, why)
				}
			}
		}
		f.add(argsFinding(name, args, at, v))
		return f, movedAway
	case name == "exec" && len(args) > 0:
		// exec replaces the shell with the command after it.
		g, moved := commandFinding(simple{words: args}, at, v, depth)
		f.add(g)
		return f, movedAway || moved
	case name == "eval":
		// eval's words are a command; written out, they can be read.
		f.raise(Unknown, whyOpaque)
		f.add(classifyText(strings.Join(args, " "), at, v, depth+1))
		return f, movedAway
	case opaqueWords[name]:
		f.raise(Unknown, whyOpaque)
		return f, movedAway
	}
	if removesFiles(name, args) {
		f.removes = true
	}
	r, why := commandReach(name, args, at, v, depth)
	if r == ReadOnly {
		return f, movedAway
	}
	if name == "git" {
		// A git command that is not a read changes the repository's state,
		// which a snapshot holds only for the repository at its root.
		f.git = true
		if elsewhere := gitElsewhere(args, at); elsewhere != "" && r < Unknown {
			r, why = Unknown, elsewhere
		}
	}
	if why == "" {
		why = map[Reach]string{Local: whyLocal, Unknown: whyUnknown, Escapes: whyOutside}[r]
	}
	f.raise(r, why)
	if name == "find" {
		args = findStarts(args) // its expression names no path it writes
	}
	f.add(argsFinding(name, args, at, v))
	return f, movedAway
}

// findStarts are the paths a find walks: its arguments before the first
// expression.
func findStarts(args []string) []string {
	for i, a := range args {
		if strings.HasPrefix(a, "-") || a == "(" || a == "!" {
			return args[:i]
		}
	}
	return args
}

// fileMutators are commands whose arguments are the paths they change:
// one named through a variable that cannot be read is not known to be
// inside the root.
var fileMutators = set("rm", "rmdir", "unlink", "mv", "cp", "ln", "chmod", "chown", "chgrp", "truncate",
	"install", "shred", "tee", "touch", "mkdir", "rsync", "tar", "unzip", "patch")

// pathOnly are the file mutators that change only the paths they name and
// run nothing: with each path checked, their reach is the working tree.
// rsync can reach another machine (host:path), and tar, unzip, patch and
// install write paths their input names or run what they are given, so
// those stay unknown.
var pathOnly = set("rm", "rmdir", "unlink", "mv", "cp", "ln", "chmod", "chown", "chgrp", "truncate", "shred",
	"touch", "mkdir")

// inlineCode finds the code a -c (or -e) flag gives, in a cluster too
// (bash -lc).
func inlineCode(args []string, flag string) (string, bool) {
	for j, a := range args {
		match := a == flag
		if !match && len(flag) == 2 && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			match = strings.ContainsRune(a[1:], rune(flag[1]))
		}
		if match && j+1 < len(args) {
			if args[j+1] == "--" {
				if j+2 < len(args) {
					return args[j+2], true
				}
				return "", false
			}
			return args[j+1], true
		}
	}
	return "", false
}

// codeLiteral finds a quoted absolute or home path in code another
// language runs.
var codeLiteral = regexp.MustCompile(`["']((?:/|~)[^"'\s]*)["']`)

// codePaths raises code that names a path outside the root: what Python
// or Node then does with it cannot be read, and a snapshot would not
// reach it.
func codePaths(code string, at place) finding {
	var f finding
	for _, m := range codeLiteral.FindAllStringSubmatch(code, -1) {
		if outsideRoot(m[1], at, nil) {
			f.raise(Escapes, whyCodePath)
		}
	}
	return f
}

// heredocFinding classifies the heredocs command i reads. A body fed to a
// shell is commands, and is classified as such; one fed to another
// interpreter, or to anything downstream of it in a pipe, is code that
// cannot be read; one fed to anything else is data.
func heredocFinding(cmds []simple, i int, at place, v vars, depth int) finding {
	var f finding
	c := cmds[i]
	if len(c.heredocs) == 0 {
		return f
	}
	consumer := ""
	for j := i; j < len(cmds); j++ {
		if name := commandName(cmds[j].words); shells[name] || isInterpreter(name) || name == "ssh" {
			consumer = name
			break
		}
		if !cmds[j].pipeTo {
			break
		}
	}
	for _, h := range c.heredocs {
		if h.expand && opaqueSyntax.MatchString(h.body) {
			f.raise(Unknown, whyOpaque)
		}
		switch {
		case consumer == "":
		case consumer == "ssh":
			f.raise(Escapes, "runs commands on another machine, outside this snapshot")
		case shells[consumer]:
			f.add(classifyText(h.body, at, v, depth+1))
		default:
			f.raise(Unknown, whyCode)
			f.add(codePaths(h.body, at))
			if why := matchEscape(consumer + " " + h.body); why != "" {
				f.raise(Escapes, why)
			}
		}
	}
	return f
}

// commandName is the name of the command words run, past assignments,
// keywords and wrappers.
func commandName(words []string) string {
	n := normalized(words)
	if len(n) == 0 {
		return ""
	}
	return n[0]
}

// normalized is a command as it will run: assignments, keywords and
// wrappers before it dropped, its name without a directory, and a tool's
// global options, with their values, dropped before its subcommand.
func normalized(words []string) []string {
	i := 0
	for i < len(words) && (isAssignment(words[i]) || shellKeywords[words[i]]) {
		i++
	}
	for i < len(words) {
		switch filepath.Base(words[i]) {
		case "env", "nice", "nohup", "time", "stdbuf", "ionice", "command", "builtin", "timeout", "sudo", "doas":
			i++
			for i < len(words) && (strings.HasPrefix(words[i], "-") || isAssignment(words[i])) {
				i++
			}
			continue
		}
		break
	}
	if i >= len(words) {
		return nil
	}
	name := filepath.Base(words[i])
	out := []string{name}
	j := i + 1
	if opts, ok := globalOptions[name]; ok {
		for j < len(words) && (strings.HasPrefix(words[j], "-") || (name == "cargo" && strings.HasPrefix(words[j], "+"))) {
			if opts[words[j]] {
				j++
			}
			j++
		}
	}
	return append(out, words[min(j, len(words)):]...)
}

// commandReach is what a named command does with these arguments, before
// the path check, and why when there is more to say than its reach.
func commandReach(name string, args []string, at place, v vars, depth int) (Reach, string) {
	switch name {
	case "sed":
		if inPlace(args) {
			return Local, ""
		}
		for _, a := range args {
			if sedRuns.MatchString(a) {
				return Unknown, ""
			}
		}
		return ReadOnly, ""
	case "awk", "gawk", "mawk", "nawk":
		for _, a := range args {
			if strings.Contains(a, "system") || strings.Contains(a, "getline") || strings.ContainsAny(a, ">|") {
				return Unknown, ""
			}
		}
		return ReadOnly, ""
	case "find":
		reach := ReadOnly
		for _, a := range args {
			switch a {
			case "-exec", "-execdir", "-ok", "-okdir":
				reach = Unknown
			case "-delete", "-fprint", "-fprint0", "-fprintf", "-fls":
				reach = max(reach, Local)
			}
		}
		if reach != ReadOnly && findTouchesGit(args, at, v) {
			return Escapes, "deletes or runs commands inside git's own store too, which no snapshot holds"
		}
		return reach, ""
	case "tee":
		return Local, ""
	case "sort":
		for _, a := range args {
			if strings.HasPrefix(a, "--compress-program") {
				return Unknown, ""
			}
			if a == "-o" || strings.HasPrefix(a, "--output") || (strings.HasPrefix(a, "-o") && !strings.HasPrefix(a, "--")) {
				return Local, ""
			}
		}
		return ReadOnly, ""
	case "uniq", "xxd":
		// uniq IN OUT and xxd IN OUT write OUT.
		if len(positionals(args)) >= 2 {
			return Local, ""
		}
		return ReadOnly, ""
	case "base64":
		if hasAny(args, "-o", "--output") {
			return Local, ""
		}
		return ReadOnly, ""
	case "rg":
		if hasAny(args, "--pre") {
			return Unknown, "runs the preprocessor it is given on every file it searches"
		}
		return ReadOnly, ""
	case "file":
		if hasAny(args, "-C", "--compile") {
			return Local, ""
		}
		return ReadOnly, ""
	case "crontab":
		if len(args) == 1 && args[0] == "-l" {
			return ReadOnly, ""
		}
		return Escapes, "changes this user's crontab, outside the working tree"
	case "git":
		return gitReach(args, at, v, depth)
	case "gh":
		return ghReach(args), ""
	}
	if readOnlyCommands[name] {
		return ReadOnly, ""
	}
	if pathOnly[name] {
		return Local, "" // each path it names is checked: one outside the root escapes
	}
	if subs, ok := subcommandTools[name]; ok {
		if subs[subcommand(name, args)] {
			return ReadOnly, ""
		}
		return Local, ""
	}
	return Unknown, ""
}

// sedRuns finds a sed command or flag that writes a file or runs one: e,
// w and W as commands, or as a substitution's flags.
var sedRuns = regexp.MustCompile(`(^|[;{}\s\d$!/])[ewW]([\s;}]|$)|/[gpiImM0-9]*[ewW]([\s;}]|$)`)

func inPlace(args []string) bool {
	for _, a := range args {
		if a == "--in-place" || strings.HasPrefix(a, "--in-place=") ||
			(strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a, 'i')) {
			return true
		}
	}
	return false
}

const gitConfigWhy = "changes git's configuration (.git/config), which the snapshot does not hold"

var gitReadOnly = set("status", "log", "diff", "show", "rev-parse", "describe", "blame", "ls-files",
	"ls-tree", "cat-file", "shortlog", "count-objects", "check-ignore", "grep", "show-ref", "rev-list",
	"name-rev", "merge-base", "whatchanged", "version", "help")

// gitExecKeys are configuration keys whose value is a command git runs.
var gitExecKeys = regexp.MustCompile(`(?i)^(core\.(fsmonitor|pager|sshcommand|editor|hookspath|askpass)|` +
	`diff\.external|.*\.textconv|filter\..*|alias\..*|credential\..*helper|sequence\.editor|gpg\.program|` +
	`pager\..*|uploadpack\..*|receivepack\..*|protocol\..*|merge\..*\.driver|diff\..*\.command)\s*=`)

// gitReach is a git subcommand's reach: reading, a change to the working
// tree, or a change to git's own store, which no snapshot holds.
func gitReach(args []string, at place, v vars, depth int) (Reach, string) {
	reach, why := ReadOnly, ""
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		a := args[i]
		if (a == "-c" || a == "--config-env") && i+1 < len(args) {
			// -c core.fsmonitor='...' runs '...' whatever the subcommand.
			kv := args[i+1]
			if gitExecKeys.MatchString(kv) {
				_, cmd, _ := strings.Cut(kv, "=")
				f := classifyText(cmd, at, v, depth+1)
				f.raise(Unknown, "runs a program git is told to on its command line")
				reach, why = f.reach, f.why
			} else if reach < Unknown {
				reach, why = Unknown, "sets git configuration for this command"
			}
		}
		if globalOptions["git"][a] {
			i++
		}
		i++
	}
	worse := func(r Reach, w string) (Reach, string) {
		if r > reach {
			return r, w
		}
		return reach, why
	}
	if i >= len(args) {
		return reach, why
	}
	sub, rest := args[i], args[i+1:]
	if gitReadOnly[sub] {
		switch {
		case hasAny(rest, "--output"):
			return worse(Local, "")
		case hasAny(rest, "-O", "--open-files-in-pager", "--ext-diff", "--textconv"):
			return worse(Unknown, "runs a program git is told to")
		}
		for _, a := range rest {
			if strings.HasPrefix(a, "-O") {
				return worse(Unknown, "runs a program git is told to")
			}
		}
		return reach, why
	}
	positional := positionals(rest)
	switch sub {
	case "config":
		for _, a := range rest {
			switch a {
			case "--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin":
				return reach, why
			}
		}
		if hasAny(rest, "--global", "--system", "--file", "-f") && len(positional) >= 2 {
			return worse(Escapes, "changes git configuration outside the working tree")
		}
		if len(positional) <= 1 && !hasAny(rest, "--unset", "--unset-all", "--add", "--replace-all",
			"--rename-section", "--remove-section", "-e", "--edit") {
			return reach, why
		}
		// A key whose value is a program git runs is a one-way door: the
		// next git status would run it. Others change .git/config, which
		// the snapshot does not hold and a person easily puts right.
		if len(positional) >= 2 && gitExecKeys.MatchString(positional[0]+"=") {
			return worse(Escapes, "sets a program git will run, in configuration no snapshot holds")
		}
		if hasAny(rest, "-e", "--edit") {
			return worse(Unknown, "")
		}
		return worse(Local, gitConfigWhy)
	case "branch":
		if len(positional) == 0 && !hasAny(rest, "-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move",
			"--copy", "-f", "--force", "-u", "--set-upstream-to", "--unset-upstream", "--edit-description") {
			return reach, why
		}
	case "remote":
		if len(positional) == 0 || positional[0] == "show" || positional[0] == "get-url" {
			return reach, why
		}
		return worse(Local, gitConfigWhy)
	case "stash", "reflog", "tag", "worktree", "notes":
		if len(positional) == 0 && sub != "stash" || (len(positional) > 0 && (positional[0] == "list" || positional[0] == "show")) {
			return reach, why
		}
	}
	return worse(Local, "")
}

// gitElsewhere says why a git command works on a repository other than the
// one at the snapshot's root, or "": one its options name, or a nested
// repository it runs in. Neither repository's state is held.
func gitElsewhere(args []string, at place) string {
	for i := 0; i < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		a := args[i]
		for _, o := range []string{"-C", "--git-dir", "--work-tree", "--namespace"} {
			if a == o || strings.HasPrefix(a, o+"=") {
				return "works on a repository its options name, whose state the snapshot may not hold"
			}
		}
		if globalOptions["git"][a] {
			i++ // its value
		}
	}
	if at.root != "" && at.cwd != "" && inNestedRepo(at.cwd, at.root) {
		return whyNestedRepo
	}
	return ""
}

const whyNestedRepo = "works in a repository nested in the project, whose state the snapshot does not hold"

// inNestedRepo reports whether dir is in a repository nested in root: a
// .git between it and root, root's own not counted.
func inNestedRepo(dir, root string) bool {
	root = resolveRoot(root)
	for d := resolveRoot(dir); d != root && strings.HasPrefix(d, root+string(filepath.Separator)); d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return true
		}
	}
	return false
}

// entersNestedRepo reports whether c moves the shell into a repository
// nested in the root. The classifier reads every path from where the call
// starts, so a git command after such a cd is taken to work there: a cd
// in a pipeline, which moves nothing, is counted too, the cautious way.
func entersNestedRepo(c simple, at place, v vars) bool {
	if at.root == "" || len(c.words) < 2 || (c.words[0] != "cd" && c.words[0] != "pushd") {
		return false
	}
	for _, a := range c.words[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		values, known := expand(a, v)
		if !known {
			return false // the cd's own check says where it may go
		}
		for _, p := range values {
			if real, ok := resolveArg(p, at); ok && inNestedRepo(real, at.root) {
				return true
			}
		}
		return false
	}
	return false
}

var ghReadOnlyVerbs = set("list", "view", "status", "diff", "checks", "search", "browse", "token")

// ghReach: gh reads, or changes GitHub (the escape rules name those), or
// does something this cannot read.
func ghReach(args []string) Reach {
	p := positionals(args)
	switch {
	case len(p) == 0, p[0] == "status", p[0] == "browse", p[0] == "search", p[0] == "help", p[0] == "version":
		return ReadOnly
	case p[0] == "api":
		return ReadOnly // a GET; the escape rules catch the methods and fields that change state
	case len(p) > 1 && ghReadOnlyVerbs[p[1]]:
		return ReadOnly
	}
	return Unknown
}

// subcommand is a tool's subcommand, past its global options and their
// values.
func subcommand(tool string, args []string) string {
	n := normalized(append([]string{tool}, args...))
	for _, a := range n[1:] {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

func hasAny(args []string, flags ...string) bool {
	for _, a := range args {
		for _, f := range flags {
			if a == f || strings.HasPrefix(a, f+"=") {
				return true
			}
		}
	}
	return false
}

func positionals(args []string) []string {
	var out []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=`)

func isAssignment(w string) bool { return assignment.MatchString(w) }

// navigatesAway reports whether the command moves the shell out of root.
func navigatesAway(c simple, at place, v vars) bool {
	if at.root == "" {
		return false
	}
	i := 0
	for i < len(c.words) && (isAssignment(c.words[i]) || shellKeywords[c.words[i]]) {
		i++
	}
	if i == len(c.words) || !navigation[filepath.Base(c.words[i])] {
		return false
	}
	for _, a := range c.words[i+1:] {
		if !strings.HasPrefix(a, "-") {
			return outsideRoot(a, at, v)
		}
	}
	return true // a bare cd goes home, and cd - goes who knows where
}

// pathMode says how surely a command's words are paths, and whether it
// removes or overwrites what they name.
type pathMode struct {
	surely  bool // a redirect, rm, mv and the like: the word is a path
	removes bool // rm, rmdir, mv, unlink, shred: what it names goes
}

var removers = set("rm", "rmdir", "unlink", "mv", "shred")

func modeOf(name string) pathMode {
	return pathMode{surely: fileMutators[name], removes: removers[name]}
}

// argsFinding is the path check over a writing command's arguments: an
// argument naming a path outside the root escapes, and one in git's own
// store does too.
func argsFinding(name string, args []string, at place, v vars) finding {
	var f finding
	m := modeOf(name)
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			_, val, ok := strings.Cut(a, "=")
			if !ok {
				continue
			}
			a = val
		}
		f.add(pathFinding(a, at, v, ReadOnly, "", m))
	}
	return f
}

// pathFinding is what writing to arg reaches: base when inside the root,
// Escapes when outside it, in .git, or (for a command that removes) the
// project itself with its .git. A word whose value the shell builds at
// run time, past what is read here, escapes where a path is surely meant
// and is unknown elsewhere: `make $TARGET` names no path.
func pathFinding(arg string, at place, v vars, base Reach, why string, m pathMode) finding {
	f := finding{reach: base, why: why}
	if at.root == "" || arg == "" || strings.Contains(arg, "://") {
		return f
	}
	for _, word := range expandBraces(arg) {
		values, known := expand(word, v)
		if !known {
			if m.surely {
				f.raise(Escapes, whyVariable)
			} else {
				f.raise(Unknown, whyUnknown)
			}
			continue
		}
		for _, p := range values {
			if strings.ContainsAny(p, "*?[") {
				f.add(globFinding(p, at, m))
				continue
			}
			if real, ok := resolveArg(p, at); ok {
				f.add(placeFinding(real, at, m))
			}
		}
	}
	return f
}

// placeFinding is what writing to the resolved path real reaches.
func placeFinding(real string, at place, m pathMode) finding {
	var f finding
	switch {
	case !within(real, at.root):
		f.raise(Escapes, whyOutside)
	case inGit(real, at.root):
		f.raise(Escapes, whyGit)
	case m.removes && hasGit(real):
		f.raise(Escapes, "removes a repository, and its own store with it, which no snapshot holds")
	}
	return f
}

// globFinding is what a glob may reach: outside the root if its literal
// directory is, and git's store if it is the root and the glob's first
// component matches .git as the shell matches it (a leading dot written
// out, in either case for a file system that ignores case).
func globFinding(pattern string, at place, m pathMode) finding {
	var f finding
	p := pattern
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			f.raise(Escapes, whyOutside)
			return f
		}
		p = home + p[1:]
	} else if strings.HasPrefix(p, "~") {
		f.raise(Escapes, whyOutside)
		return f
	}
	if !filepath.IsAbs(p) {
		p = at.cwd + string(filepath.Separator) + p
	}
	sep := string(filepath.Separator)
	parts := strings.Split(p, sep)
	k := 0
	for k < len(parts) && !strings.ContainsAny(parts[k], "*?[") {
		k++
	}
	dir := resolvePath(strings.Join(parts[:k], sep))
	switch {
	case !within(dir, at.root):
		f.raise(Escapes, whyOutside)
	case inGit(dir, at.root):
		f.raise(Escapes, whyGit)
	default:
		// A component, at any depth, that is or matches a repository's own
		// store, as the shell matches it.
		for _, c := range parts[k:] {
			for _, store := range repoStores {
				if strings.EqualFold(c, store) || dotMatch(c, store) {
					f.raise(Escapes, whyGit)
				}
			}
		}
	}
	return f
}

// dotMatch reports whether a glob component matches name as the shell
// would: a leading dot only when written out, in either case.
func dotMatch(pattern, name string) bool {
	if !strings.HasPrefix(pattern, ".") {
		return false
	}
	ok1, _ := filepath.Match(pattern, name)
	ok2, _ := filepath.Match(strings.ToLower(pattern), name)
	return ok1 || ok2
}

func within(p, root string) bool {
	return p == root || strings.HasPrefix(p, root+string(filepath.Separator))
}

// repoStores are version control's own stores, which no snapshot holds.
var repoStores = []string{".git", ".hg", ".svn"}

// inGit reports whether p, inside the root, is a repository's store or
// under one, at any depth (a submodule's or a vendored repository's
// included), in either case.
func inGit(p, root string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return false
	}
	for _, c := range strings.Split(rel, string(filepath.Separator)) {
		for _, store := range repoStores {
			if strings.EqualFold(c, store) {
				return true
			}
		}
	}
	return false
}

// hasGit reports whether dir holds a repository's store.
func hasGit(dir string) bool {
	for _, store := range repoStores {
		if _, err := os.Lstat(filepath.Join(dir, store)); err == nil {
			return true
		}
	}
	return false
}

// outsideRoot reports whether arg names a path outside the root, or one
// that cannot be read here.
func outsideRoot(arg string, at place, v vars) bool {
	if at.root == "" {
		return false
	}
	for _, word := range expandBraces(arg) {
		values, known := expand(word, v)
		if !known {
			return true
		}
		for _, p := range values {
			if real, ok := resolveArg(p, at); ok && !within(real, at.root) {
				return true
			}
		}
	}
	return false
}

// expand is the values a word may take, its variables replaced by every
// value the command gave them, or the environment's. known is false when
// the shell builds part of it at run time from something not read here: a
// command substitution, arithmetic, a variable with no readable value, an
// expansion other than a default (${NAME:-word}).
func expand(arg string, v vars) (out []string, known bool) {
	if strings.Contains(arg, "$(") || strings.Contains(arg, "`") || strings.Contains(arg, "$[") {
		return nil, false
	}
	if !strings.Contains(arg, "$") {
		return []string{arg}, true
	}
	out = []string{""}
	last := 0
	refs, ok := findRefs(arg)
	if !ok {
		return nil, false
	}
	for _, loc := range refs {
		vals, ok := refValues(arg[loc[0]:loc[1]], v)
		if !ok {
			return nil, false
		}
		lit := arg[last:loc[0]]
		var next []string
		for _, o := range out {
			for _, val := range vals {
				next = append(next, o+lit+val)
				if len(next) > 32 {
					return nil, false // too many to check
				}
			}
		}
		out, last = next, loc[1]
	}
	for i := range out {
		out[i] += arg[last:]
	}
	return out, true
}

// findRefs finds each parameter expansion in a word, ${...} with its
// braces nested; ok is false for one that does not close.
func findRefs(arg string) (refs [][2]int, ok bool) {
	for i := 0; i < len(arg); i++ {
		if arg[i] != '$' || i+1 >= len(arg) {
			continue
		}
		switch c := arg[i+1]; {
		case c == '{':
			depth := 0
			j := i + 1
			for ; j < len(arg); j++ {
				if arg[j] == '{' {
					depth++
				} else if arg[j] == '}' {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			if j >= len(arg) {
				return nil, false
			}
			refs = append(refs, [2]int{i, j + 1})
			i = j
		case c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
			j := i + 2
			for j < len(arg) && (arg[j] == '_' || (arg[j] >= 'A' && arg[j] <= 'Z') || (arg[j] >= 'a' && arg[j] <= 'z') ||
				(arg[j] >= '0' && arg[j] <= '9')) {
				j++
			}
			refs = append(refs, [2]int{i, j})
			i = j - 1
		case strings.ContainsRune("0123456789@*#?$!-", rune(c)):
			refs = append(refs, [2]int{i, i + 2})
			i++
		}
	}
	return refs, true
}

// refValues is the values one parameter expansion may take.
func refValues(ref string, v vars) ([]string, bool) {
	name, def, hasDefault, emptyToo := ref[1:], "", false, false
	if strings.HasPrefix(ref, "${") {
		body := ref[2 : len(ref)-1]
		i := 0
		for i < len(body) && (body[i] == '_' || (body[i] >= 'A' && body[i] <= 'Z') || (body[i] >= 'a' && body[i] <= 'z') ||
			(i > 0 && body[i] >= '0' && body[i] <= '9')) {
			i++
		}
		name = body[:i]
		rest := body[i:]
		switch {
		case name == "":
			return nil, false // ${#x}, ${!x}, ${1}
		case rest == "":
		case strings.HasPrefix(rest, ":-") || strings.HasPrefix(rest, ":="):
			def, hasDefault, emptyToo = rest[2:], true, true
		case strings.HasPrefix(rest, "-") || strings.HasPrefix(rest, "="):
			def, hasDefault = rest[1:], true
		default:
			return nil, false // %, #, /, ^, a substring, ?, +: not read here
		}
	}
	vals, ok := lookupVar(name, v)
	if hasDefault && (!ok || (emptyToo && allEmpty(vals))) {
		return expand(def, v)
	}
	return vals, ok
}

func lookupVar(name string, v vars) ([]string, bool) {
	if got, ok := v[name]; ok {
		return got, len(got) > 0
	}
	if env, ok := os.LookupEnv(name); ok {
		return []string{env}, true
	}
	return nil, false
}

func allEmpty(vals []string) bool {
	for _, s := range vals {
		if s != "" {
			return false
		}
	}
	return true
}

// expandBraces is a word's brace expansion: {a,b} each way, at most 64
// words. ${...} is a parameter, not a brace.
func expandBraces(word string) []string {
	open, depth, comma := -1, 0, false
	for i := 0; i < len(word); i++ {
		switch word[i] {
		case '{':
			if i > 0 && word[i-1] == '$' {
				// ${...}: skip to its close.
				for i < len(word) && word[i] != '}' {
					i++
				}
				continue
			}
			if depth == 0 {
				open, comma = i, false
			}
			depth++
		case ',':
			if depth == 1 {
				comma = true
			}
		case '}':
			if depth == 0 {
				continue
			}
			depth--
			if depth == 0 && comma {
				var out []string
				for _, alt := range splitTop(word[open+1 : i]) {
					for _, w := range expandBraces(word[:open] + alt + word[i+1:]) {
						out = append(out, w)
						if len(out) >= 64 {
							return out
						}
					}
				}
				return out
			}
		}
	}
	return []string{word}
}

// splitTop splits at commas not inside nested braces.
func splitTop(s string) []string {
	var out []string
	depth, from := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[from:i])
				from = i + 1
			}
		}
	}
	return append(out, s[from:])
}

// expandWords is a command's words each way its braces and variables may
// take them, at most eight ways; a word not read here stays as written.
func expandWords(words []string, v vars) [][]string {
	out := [][]string{nil}
	for _, w := range words {
		var vals []string
		for _, b := range expandBraces(w) {
			if e, ok := expand(b, v); ok {
				vals = append(vals, e...)
			} else {
				vals = append(vals, b)
			}
		}
		var next [][]string
		for _, o := range out {
			for _, val := range vals {
				if len(next) >= 8 {
					break
				}
				next = append(next, append(append([]string(nil), o...), val))
			}
		}
		out = next
	}
	return out
}

// resolveArg is where a word names, resolved as the shell would from the
// working directory. ok is false for a bare name that is not a link, which
// is a path inside the working directory.
func resolveArg(arg string, at place) (string, bool) {
	p := arg
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		home, err := os.UserHomeDir()
		if err != nil {
			return "/", true
		}
		p = home + p[1:]
	case strings.HasPrefix(p, "~"):
		return "/", true // another user's home: outside
	case !strings.Contains(p, "/") && p != "..":
		// A bare name: a link already there can point out, and .git is
		// git's store, in any case.
		full := filepath.Join(at.cwd, p)
		if info, err := os.Lstat(full); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return resolvePath(full), true
		}
		if strings.EqualFold(p, ".git") || p == "." {
			return resolvePath(full), true
		}
		return "", false
	}
	if !filepath.IsAbs(p) {
		p = at.cwd + string(filepath.Separator) + p // not Join, which would collapse a .. too early
	}
	return resolvePath(p), true
}

// resolvePath is where an absolute path leads as the kernel walks it: one
// component at a time, every symbolic link followed where it stands, and a
// .. taken from what is already resolved, never collapsed in the text
// first. link/../x, with link pointing elsewhere, is beside where link
// points. A link whose target is not there yet counts as its target, since
// writing through it makes the target there.
func resolvePath(p string) string { return walkPath(p, 0) }

func walkPath(p string, depth int) string {
	sep := string(filepath.Separator)
	vol := filepath.VolumeName(p)
	cur := vol + sep
	if depth > 40 {
		return filepath.Clean(p)
	}
	for _, c := range strings.Split(p[len(vol):], sep) {
		switch c {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, c) // one name onto a resolved prefix
		if info, err := os.Lstat(next); err == nil && info.Mode()&os.ModeSymlink != 0 {
			if t, err := os.Readlink(next); err == nil {
				if !filepath.IsAbs(t) {
					t = cur + sep + t
				}
				cur = walkPath(t, depth+1)
				continue
			}
		}
		cur = next
	}
	return cur
}

func resolveRoot(root string) string {
	if root == "" {
		return ""
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return ""
	}
	return resolvePath(abs)
}

func set(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

// Rule is one one-way door the classifier knows, for showing.
type Rule struct{ Pattern, Why string }

// Rules lists the one-way doors, in the order they are tried.
func Rules() []Rule {
	out := make([]Rule, 0, len(escapeRules))
	for _, r := range escapeRules {
		p := r.re.String()
		if r.and != nil {
			p += "  and  " + r.and.String()
		}
		out = append(out, Rule{Pattern: p, Why: r.why})
	}
	return out
}

// ProjectRoot is the directory a snapshot of work in dir covers: the
// nearest enclosing repository (a directory holding .git), or dir.
func ProjectRoot(dir string) string {
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return d
		}
		if filepath.Dir(d) == d {
			return filepath.Clean(dir)
		}
	}
}

// declarers bind variables named in their arguments.
var declarers = set("export", "local", "declare", "typeset", "readonly")

// commandVariables hold a command something runs later: a value set for
// them is classified as the command it is.
var commandVariables = set("GIT_SSH_COMMAND", "GIT_SSH", "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_EDITOR",
	"GIT_SEQUENCE_EDITOR", "GIT_ASKPASS", "GIT_PROXY_COMMAND", "PAGER", "MANPAGER", "EDITOR", "VISUAL",
	"LESSOPEN", "LESSCLOSE", "PROMPT_COMMAND", "BASH_ENV", "ENV", "SSH_ASKPASS", "SUDO_ASKPASS")

// assignmentFinding is what setting a variable before or for a command
// can do: a command-valued one is the command it holds, and another that
// changes what runs or loads makes the command unknown.
func assignmentFinding(a string, at place, v vars, depth int) finding {
	var f finding
	name, val, _ := strings.Cut(a, "=")
	name = strings.TrimSuffix(name, "+")
	switch {
	case commandVariables[name]:
		f.raise(Unknown, "sets "+name+", a command something runs later")
		f.add(classifyText(strings.TrimLeft(val, "|"), at, v, depth+1))
	case riskyVariable(name):
		f.raise(Unknown, "sets "+name+", which changes what the command runs or loads")
	}
	return f
}

// runner is a command that runs another: its options that take a value,
// those whose value is a shell string, how many positionals of its own
// come before the command, and whether the command's arguments come from
// its input.
type runner struct {
	valued      map[string]bool
	shell       map[string]bool
	positionals int
	unknownArgs bool
}

var runners = map[string]runner{
	"setsid":      {valued: set()},
	"nsenter":     {valued: set("-t", "--target", "-S", "--setuid", "-G", "--setgid", "-r", "-w")},
	"unshare":     {valued: set("--map-user", "--map-group", "-S", "--setuid", "-G", "--setgid", "-R", "--root", "-w", "--wd")},
	"flock":       {valued: set("-w", "--timeout", "-E", "--conflict-exit-code"), shell: set("-c", "--command"), positionals: 1},
	"systemd-run": {valued: set("-u", "--unit", "-p", "--property", "-E", "--setenv", "--uid", "--gid", "-M", "--machine", "--slice", "--description", "--working-directory")},
	"xargs":       {valued: set("-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a", "--arg-file", "--delimiter", "--max-args", "--max-procs", "--replace"), unknownArgs: true},
	"parallel":    {valued: set("-j", "--jobs", "-S", "--sshlogin", "--joblog", "-a"), unknownArgs: true},
}

// removesFiles reports whether a command removes or overwrites files.
func removesFiles(name string, args []string) bool {
	switch name {
	case "mkdir", "touch":
		return false
	case "sed", "perl", "ruby":
		return inPlace(args)
	case "find":
		return hasAny(args, "-delete", "-exec", "-execdir")
	case "git":
		switch subcommand("git", args) {
		case "clean", "reset", "checkout", "restore", "rm", "mv", "stash", "switch":
			return true
		}
		return false
	}
	return fileMutators[name]
}

// gitNames are names found inside a .git directory, for asking whether a
// find's name filter could reach into one.
var gitNames = []string{".git", "HEAD", "config", "index", "packed-refs", "description", "FETCH_HEAD", "ORIG_HEAD",
	"COMMIT_EDITMSG", "x.pack", "x.idx", "x.rev", "x.lock", "x.sample", "exclude", "pre-commit",
	"0123456789abcdef0123456789abcdef012345"}

// findTouchesGit reports whether a find that deletes or runs commands
// reaches a repository's store: one it names (-name .git), or the root's
// when its walk starts at the root or above with no exclusion of .git
// written out and no name filter that keeps it out.
func findTouchesGit(args []string, at place, v vars) bool {
	if at.root == "" {
		return false
	}
	var names []string
	excluded := false
	for _, a := range args {
		if a == "-prune" || a == "-not" || a == "!" {
			for _, b := range args {
				if strings.Contains(strings.ToLower(b), ".git") {
					excluded = true // -path ./.git -prune: kept out of the walk
				}
			}
		}
	}
	if excluded {
		return false
	}
	for i, a := range args {
		if (a == "-name" || a == "-iname" || a == "-path" || a == "-ipath") && i+1 < len(args) {
			n := args[i+1]
			for _, store := range repoStores {
				if ok, _ := filepath.Match(strings.ToLower(filepath.Base(n)), store); ok {
					return true // it looks for repositories' stores
				}
			}
			if a == "-name" || a == "-iname" {
				names = append(names, n)
			}
		}
	}
	if !hasGit(at.root) {
		return false
	}
	starts := findStarts(args)
	if len(starts) == 0 {
		starts = []string{"."}
	}
	git := filepath.Join(at.root, ".git")
	reaches := false
	for _, s := range starts {
		values, known := expand(s, v)
		if !known {
			reaches = true
			break
		}
		for _, p := range values {
			if !filepath.IsAbs(p) {
				p = at.cwd + string(filepath.Separator) + p
			}
			real := resolvePath(p)
			if within(git, real) || inGit(real, at.root) {
				reaches = true
			}
		}
	}
	if !reaches {
		return false
	}
	if len(names) == 0 {
		return true
	}
	for _, n := range names {
		for _, g := range gitNames {
			if ok, _ := filepath.Match(strings.ToLower(n), strings.ToLower(g)); ok {
				return true
			}
		}
	}
	return false
}

// looseRules find a one-way door's verb anywhere in one command, past
// options this does not know: `npm --loglevel silent publish`, `gh pr -R
// o/r merge 1`. They run on each command alone, never on the whole text,
// where a verb in another command would set them off.
var looseRules = []escapeRule{
	rule(`^(npm|pnpm|yarn)\b.*\s(publish|unpublish|deprecate)(\s|$)`, "publishes to npm; registry versions are immutable"),
	rule(`^(kubectl|oc)\b.*\s(apply|create|delete|edit|scale|patch|replace|drain|cordon|uncordon|rollout|set|label|annotate|taint|exec|cp|run|debug)(\s|$)`,
		"changes cluster state"),
	rule(`^helm\b.*\s(install|upgrade|uninstall|rollback|delete)(\s|$)`, "changes cluster state"),
	rule(`^gh\b.*\s(pr|issue|release|repo|label|secret|variable|workflow|run|ruleset|gist)\b.*\s(merge|close|create|edit|comment|review|delete|upload|rename|archive|set|enable|disable|cancel|rerun|clone)(\s|$)`,
		"changes state on GitHub, outside anything a snapshot restores"),
	rule(`^(docker|podman)\b.*\s(push|rm|rmi)(\s|$)`, "pushes or removes what the container daemon holds, outside the working tree"),
	rule(`^(cargo|gem)\b.*\s(publish|push|yank)(\s|$)`, "publishes a package to a registry"),
	rule(`^(terraform|tofu)\b.*\s(apply|destroy|import)(\s|$)`, "changes real infrastructure"),
	rule(`^pulumi\b.*\s(up|destroy|import|refresh|cancel)(\s|$)`, "changes real infrastructure"),
}

func matchLoose(line string) string {
	for _, r := range looseRules {
		if r.re.MatchString(line) {
			return r.why
		}
	}
	return ""
}

// tmuxKeys are key names send-keys types, not text.
var tmuxKeys = set("Enter", "C-m", "C-c", "C-d", "Escape", "Tab", "Space", "BSpace", "Up", "Down", "Left", "Right",
	"send-keys", "send", "stuff", "-X")

// unparsedFinding is a careful reading of text that does not parse: a
// file-changing command's name beside a word that could name a path
// outside (an absolute or home path, a .., a variable) escapes, since the
// path check cannot run.
func unparsedFinding(text string) finding {
	var f finding
	fields := strings.Fields(text)
	changes := false
	for _, w := range fields {
		name := filepath.Base(strings.Trim(w, `"';(){}`))
		if fileMutators[name] {
			changes = true
			f.removes = f.removes || name != "mkdir" && name != "touch"
		}
	}
	if !changes {
		return f
	}
	for _, w := range fields {
		w = strings.TrimLeft(w, `$"'`)
		if strings.HasPrefix(w, "/") || strings.HasPrefix(w, "~") || strings.Contains(w, "..") || strings.Contains(w, "$") {
			f.raise(Escapes, "cannot be read, and changes files beside a path that may be outside the directory")
			break
		}
	}
	return f
}
