// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/atomicfile"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/dual"
	"github.com/aertun/aertun/internal/enrol"
)

// Access lives beside the content rather than inside it. The object store is
// append-only and content-addressed; access changes are neither, and pretending
// otherwise would mean a revocation that could never be forgotten.

// leadingArgs splits positional arguments from the flags that follow them.
//
// Go's flag package stops parsing at the first argument that does not start
// with a dash, so `auth explain dana publish --on /legal` parses no flags at
// all and silently answers about "/" instead. In an access-control tool that is
// not an inconvenience — it is a confident wrong answer about who can do what.
//
// Splitting first lets the command read the way people write it.
func leadingArgs(args []string, n int) (pos []string, rest []string) {
	for i, a := range args {
		if len(pos) == n || strings.HasPrefix(a, "-") {
			return pos, args[i:]
		}
		pos = append(pos, a)
	}
	return pos, nil
}

func policyPath(root string) string { return filepath.Join(root, "policy.json") }
func tokensPath(root string) string { return filepath.Join(root, "tokens.json") }

// passkeysPath holds registered credentials. Public keys and labels only —
// there is no secret in this file, which is the property that makes passkeys
// worth having: a copy of it lets nobody sign in as anybody.
func passkeysPath(root string) string {
	return filepath.Join(root, "passkeys.json")
}

func loadJSON(path string, into any) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil // absent is empty, which is deny-by-default
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, into)
}

func saveJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	// 0600: the token file holds hashes, and the policy names who can publish.
	// Neither is world-readable material.
	// Atomic, because the site process reads this file while the admin
	// process writes it. A truncated token store is not stale data, it is a
	// parse error, and a store whose tokens cannot be read is correctly
	// treated as one nobody may write to — so the site refuses to start.
	return atomicfile.Write(path, append(b, '\n'), 0o600)
}

func loadPolicy(root string) (*auth.Policy, error) {
	p := &auth.Policy{}
	return p, loadJSON(policyPath(root), p)
}

func loadTokens(root string) (*auth.TokenStore, error) {
	ts := &auth.TokenStore{}
	return ts, loadJSON(tokensPath(root), ts)
}

func cmdAuth(root string, args []string) error {
	if len(args) == 0 {
		return authUsage()
	}
	switch args[0] {
	case "grant":
		return authGrant(root, args[1:])
	// The word everybody reaches for, including this program's own security
	// report, which advised `aertun auth deny WHO ROLE --on /path` and got
	// "unknown auth command". Denying was `grant --deny`, which reads as its
	// own opposite, and the browser's people screen has had a Deny checkbox
	// the whole time — so the one surface that spelled it out was the one
	// somebody acting on a finding was not looking at.
	//
	// The same function, with the flag already set. `grant --deny` still
	// works: it is in scripts, and both spellings producing the same binding
	// is the point.
	case "deny":
		// At the end, not the front. authGrant reads its positional arguments
		// with leadingArgs, which stops at the first thing beginning with a
		// dash — so a flag in front of the principal makes the principal
		// invisible and the command answers with its own usage line.
		return authGrant(root, append(append([]string{}, args[1:]...), "--deny"))
	case "revoke":
		return authRevoke(root, args[1:])
	case "list":
		return authList(root)
	case "recover":
		return cmdRecover(root, args[1:])
	case "invite":
		return authInvite(root, args[1:])
	case "enrol", "enroll":
		return authEnrol(root, args[1:])
	case "unlock":
		return authUnlock(root, args[1:])
	case "explain":
		return authExplain(root, args[1:])
	case "roles":
		return authRoles(root)
	case "owner":
		return authOwner(root, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown auth command %q\n\n", args[0])
		return authUsage()
	}
}

func authUsage() error {
	fmt.Print(`aertun auth — who can do what

  owner                                      who owns this store
  owner transfer <principal> [--note "..."]  pass ownership on: confirmed by the Owner a day later
  grant <principal> <role|permission|job> [--on /path] [--for 30d] [--note "..."]
  deny <principal> <role|permission> [--on /path] [--note "..."]
  revoke <principal> <role|permission|job> [--on /path]
  list
  invite <principal> <role> [--note "..."]   grant a role and print the enrolment link at once
  enrol <principal> [--for 24h] [--revoke]   a one-time link that adds their passkey
  unlock <principal>                         let them sign in again after a lockout
  explain <principal> <action> [--on /path]
  roles

A store starts with one person, its Owner (aertun init --owner NAME). Everybody
else is a collaborator: invite them with a role, and send them the link it prints.
The Owner always administers the whole store; nobody can revoke, deny or expire
that, and it changes only by a transfer the Owner confirms a day after asking.

Four roles for collaborators, in order. Each includes the ones below it:

`)
	for _, r := range auth.Roles {
		fmt.Printf("  %-10s %s\n", r, r.Describe())
	}
	fmt.Print(`
Permissions that can also be granted on their own, without the role that
otherwise carries them:

`)
	for _, pm := range auth.Permissions {
		need, _ := auth.Needs(pm.Action)
		fmt.Printf("  %-17s %s (otherwise with the %s role)\n", pm.Action, pm.Summary, need)
	}
	fmt.Print(`
Jobs bundle a permission with what it needs to be useful, for a kind of work
rather than more of it:

`)
	for _, j := range auth.Jobs {
		fmt.Printf("  %-17s %s\n", j.Name, j.Summary)
	}
	fmt.Print(`
A grant on /@security covers that area and nothing else; a grant on / covers
everything except the audit log (/@log), which only administrators and those
granted it there read. A deny wins wherever it sits.
`)
	return nil
}

func authRoles(root string) error {
	fmt.Printf("%sroles%s\n", bold, reset)
	for _, r := range auth.Roles {
		fmt.Printf("  %-10s %s\n", r, r.Describe())
	}
	fmt.Printf("\n%sactions, and the role each needs%s\n", bold, reset)
	for _, a := range auth.Actions() {
		need, _ := auth.Needs(a)
		fmt.Printf("  %-14s %s\n", a, need)
	}
	fmt.Printf("\n%spermissions that can also be granted on their own%s\n", bold, reset)
	for _, pm := range auth.Permissions {
		fmt.Printf("  %-17s %s\n", pm.Action, pm.Summary)
	}
	fmt.Printf("\n  %sthat is the whole model — the roles, the permissions and the jobs\n"+
		"  that bundle them. Nothing else, because that is how a role surface\n"+
		"  stops being reviewable%s\n", dim, reset)
	return nil
}

// authInvite does what a collaborator actually needs in one command: grant
// the role — through the same path grant takes, so making somebody an
// administrator still waits for a second one — and print the enrolment link
// they open to add their passkey. The grant and the link are separate
// facts: the link adds a passkey whether or not the grant has been
// approved, and signing in with it reaches only what has been granted, so
// when the grant is waiting the command says so beside the link.
func authInvite(root string, args []string) error {
	usage := errors.New("usage: aertun auth invite <principal> <role> [--on /path] [--note REASON] [--for 30d | --until YYYY-MM-DD]")
	if len(args) < 2 || strings.HasPrefix(args[0], "-") || strings.HasPrefix(args[1], "-") {
		return usage
	}
	for _, a := range args[2:] {
		if a == "--deny" || strings.HasPrefix(a, "--deny=") {
			return errors.New("an invitation grants; to deny somebody, use aertun auth deny")
		}
	}
	caller := resolveCaller(root, "")
	if err := authorise(root, caller, auth.ActGrant, "/"); err != nil {
		return err
	}
	who := args[0]
	if err := authGrant(root, args); err != nil {
		return fmt.Errorf("the grant: %w", err)
	}
	pol, err := loadPolicy(root)
	if err != nil {
		return err
	}
	if !holdsAny(pol, who) {
		w.Human("  %s%s holds nothing until that request is approved: the link "+
			"below adds their passkey now, and signing in with it reaches "+
			"nothing until then%s\n", dim, who, reset)
		if len(args) > 1 && auth.Role(args[1]) == auth.RoleAdmin {
			w.Human("  %san administrator is made only once the link has been used, so "+
				"the request is approved after %s has added their passkey%s\n", dim, who, reset)
		}
	}
	return issueEnrolment(root, who, caller.Name, enrol.MaxLife, caller)
}

func authGrant(root string, args []string) error {
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	on := fs.String("on", "/", "resource path the binding covers")
	deny := fs.Bool("deny", false, "deny instead of grant; a deny always wins")
	note := fs.String("note", "", "why this access exists")
	// Empty rather than "cli", so the authenticated caller can fill it in.
	//
	// Defaulting to the literal "cli" recorded the surface instead of the
	// person, on every grant made without the flag — which is most of them.
	// GrantedBy exists to answer "who gave this principal admin?", and "cli"
	// is not an answer; it is the same non-answer for every operator who has
	// ever run the command.
	by := fs.String("by", "", "who granted it; the signed-in principal by default")
	until := fs.String("until", "", "the grant ends at the start of this day (YYYY-MM-DD)")
	forDur := fs.String("for", "", "the grant ends after this long: 30d, 72h")
	rest, flags := leadingArgs(args, 2)
	if err := fs.Parse(flags); err != nil {
		return err
	}

	if len(rest) != 2 {
		return fmt.Errorf("usage: aertun auth grant <principal> <role> " +
			"[--on /path]\n   or: aertun auth deny <principal> <role> [--on /path]")
	}

	expires, err := grantExpiry(*until, *forDur, time.Now())
	if err != nil {
		return err
	}
	// A job is the bindings it stands for, each on its own area. See
	// auth.Jobs: granting one is granting exactly those.
	bindings := []auth.Binding{{Principal: rest[0], Role: auth.Role(rest[1]), Resource: *on}}
	if perm, ok := auth.PermissionNamed(rest[1]); ok {
		bindings[0].Role, bindings[0].Permission = "", perm.Action
	}
	if job, ok := auth.JobNamed(rest[1]); ok {
		if *on != "/" || *deny {
			return fmt.Errorf("%s is a job, which is its own areas: it takes no --on and cannot be a deny", job.Name)
		}
		if job.Ends && expires == 0 {
			return fmt.Errorf("%s access ends by itself: give --for (30d, say) or --until a day", job.Name)
		}
		bindings = nil
		for _, jb := range job.Bindings {
			jb.Principal = rest[0]
			bindings = append(bindings, jb)
		}
	}
	by2 := grantedBy(root, *by)
	// Making somebody an administrator of anything waits for a second
	// administrator, who applies it on approving.
	if !*deny && dual.Privileged(bindings) {
		staged := make([]auth.Binding, 0, len(bindings))
		for _, b := range bindings {
			b.GrantedBy, b.Note, b.Expires = by2, *note, expires
			staged = append(staged, b)
		}
		apply, err := proposeSecond(root, resolveCaller(root, ""), dual.Grant,
			fmt.Sprintf("make %s %s on %s", rest[0], rest[1], *on), dual.GrantChange{Bindings: staged}, *note, "--note")
		if err != nil || !apply {
			return err
		}
	}
	// The policy as it stands once the grant is in it: what "can now" below
	// is read from. The copy loaded above is the policy before the grant.
	after, err := updatePolicy(root, func(p *auth.Policy) error {
		for _, b := range bindings {
			b.Deny, b.GrantedBy, b.Note, b.Expires = *deny, by2, *note, expires
			if err := p.Grant(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	verb := "granted"
	if *deny {
		verb = "denied"
	}

	// AU-2 names privileged actions as the ones that must be logged, and a
	// change to who holds a role is the most privileged action this program
	// performs: it decides who may perform every other one. This was missing
	// until a demo showed an empty log after granting somebody admin.
	caller := resolveCaller(root, "")
	record(root, audit.Record{
		Action:    "auth." + verb,
		Resource:  *on,
		Outcome:   audit.Success,
		Principal: caller.Name, Kind: caller.Kind, Model: caller.Model, Verified: caller.Verified,
		Detail: map[string]string{
			"subject": rest[0], "role": rest[1], "deny": fmt.Sprintf("%t", *deny),
			"expires": expiryText(expires),
		},
	})

	if job, ok := auth.JobNamed(rest[1]); ok {
		fmt.Printf("%s %s to %s: %s\n", verb, job.Name, rest[0], job.Summary)
		for _, b := range bindings {
			fmt.Printf("  %s%s on %s%s\n", dim, b.Role, b.Resource, reset)
		}
		if expires != 0 {
			fmt.Printf("  %suntil %s%s\n", dim, expiryText(expires), reset)
		}
		return nil
	}
	fmt.Printf("%s %s to %s on %s\n", verb, rest[1], rest[0], *on)
	if expires != 0 {
		fmt.Printf("  %suntil %s%s\n", dim, expiryText(expires), reset)
	}
	// Show the consequence immediately. A grant whose effect you have to work
	// out later is one nobody checks.
	fmt.Printf("  %s%s can now: ", dim, rest[0])
	var can []string
	for _, a := range auth.Actions() {
		if after.Evaluate(rest[0], a, *on).Allowed {
			can = append(can, string(a))
		}
	}
	if len(can) == 0 {
		fmt.Printf("nothing on %s%s\n", *on, reset)
	} else {
		fmt.Printf("%s on %s%s\n", strings.Join(can, ", "), *on, reset)
	}
	return nil
}

// grantExpiry turns --until or --for into a Unix time, or zero for never.
func grantExpiry(until, forDur string, now time.Time) (int64, error) {
	until, forDur = strings.TrimSpace(until), strings.TrimSpace(forDur)
	switch {
	case until != "" && forDur != "":
		return 0, fmt.Errorf("give --until or --for, not both")
	case until != "":
		t, err := time.Parse("2006-01-02", until)
		if err != nil {
			return 0, fmt.Errorf("--until is a day, like 2026-12-31: %v", err)
		}
		if !t.After(now) {
			return 0, fmt.Errorf("--until %s is not in the future", until)
		}
		return t.Unix(), nil
	case forDur != "":
		var d time.Duration
		if n, ok := strings.CutSuffix(forDur, "d"); ok {
			days, err := strconv.Atoi(n)
			if err != nil || days <= 0 {
				return 0, fmt.Errorf("--for %s is not a number of days", forDur)
			}
			d = time.Duration(days) * 24 * time.Hour
		} else {
			parsed, err := time.ParseDuration(forDur)
			if err != nil || parsed <= 0 {
				return 0, fmt.Errorf("--for is a length of time, like 30d or 72h")
			}
			d = parsed
		}
		return now.Add(d).Unix(), nil
	}
	return 0, nil
}

func expiryText(unix int64) string {
	if unix == 0 {
		return "never"
	}
	return time.Unix(unix, 0).UTC().Format("2 Jan 2006 15:04 UTC")
}

func authRevoke(root string, args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	on := fs.String("on", "/", "resource path the binding covered")
	rest, flags := leadingArgs(args, 2)
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(rest) != 2 {
		return fmt.Errorf("usage: aertun auth revoke <principal> <role> [--on /path]")
	}

	var n int
	p, err := updatePolicy(root, func(p *auth.Policy) error {
		if job, ok := auth.JobNamed(rest[1]); ok {
			for _, jb := range job.Bindings {
				n += p.RevokeNamed(rest[0], jb.What(), jb.Resource)
			}
		} else {
			n = p.RevokeNamed(rest[0], rest[1], *on)
		}
		if n == 0 {
			return fmt.Errorf("no binding matched %s %s on %s", rest[0], rest[1], *on)
		}
		return nil
	})
	if err != nil {
		return err
	}
	caller := resolveCaller(root, "")
	record(root, audit.Record{
		Action: "auth.revoke", Resource: *on, Outcome: audit.Success,
		Principal: caller.Name, Kind: caller.Kind, Model: caller.Model, Verified: caller.Verified,
		Detail: map[string]string{
			"subject": rest[0], "bindings_removed": fmt.Sprintf("%d", n),
		},
	})

	fmt.Printf("removed %d binding(s)\n", n)
	// Inherited access survives revoking a narrow binding, and someone who does
	// not notice will think they removed access they did not.
	if d := p.Evaluate(rest[0], auth.ActView, *on); d.Allowed {
		fmt.Printf("  %s%s still has %s on %s — %s%s\n",
			yellow, rest[0], d.Role, *on, d.Reason, reset)
	}
	return nil
}

func authList(root string) error {
	p, err := loadPolicy(root)
	if err != nil {
		return err
	}
	if owner := p.OwnerName(); owner != "" {
		fmt.Printf("  owner: %s, who always administers the whole store\n\n", owner)
	}
	if len(p.Bindings) == 0 {
		fmt.Println("no bindings; nobody has access")
		return nil
	}
	// Who granted it, which was recorded and readable nowhere.
	//
	// Binding.GrantedBy is written on both surfaces — the CLI defaults it to
	// "cli", the admin sets the signed-in principal — and no command, screen
	// or audit record ever read it back. So the answer to "who gave this
	// principal admin?" was in policy.json and reachable only by opening the
	// file by hand. For an AC-2 story that is the one field that matters, and
	// its sibling Note was already on both surfaces, which is what makes this
	// an oversight rather than a decision.
	fmt.Printf("  %-18s %-10s %-16s %-14s %s\n",
		"principal", "role", "resource", "granted by", "")
	fmt.Printf("  %s %s %s %s\n", strings.Repeat("-", 18),
		strings.Repeat("-", 10), strings.Repeat("-", 16),
		strings.Repeat("-", 14))
	for _, b := range p.Bindings {
		mark := ""
		if b.Deny {
			mark = red + "DENY" + reset
		}
		by := b.GrantedBy
		if by == "" {
			// A binding from before this was recorded. Said as unknown rather
			// than left blank, because a blank column reads as "nobody" and
			// the truthful answer is that nothing wrote it down.
			by = dim + "unrecorded" + reset
		}
		fmt.Printf("  %-18s %-10s %-16s %-14s %s",
			b.Principal, b.What(), b.Resource, by, mark)
		if b.Expires != 0 {
			if b.Live(time.Now()) {
				fmt.Printf("  %suntil %s%s", dim, expiryText(b.Expires), reset)
			} else {
				fmt.Printf("  %sexpired %s%s", red, expiryText(b.Expires), reset)
			}
		}
		if b.Note != "" {
			fmt.Printf("  %s%s%s", dim, b.Note, reset)
		}
		fmt.Println()
	}
	return nil
}

// authExplain is the command that makes this model usable.
//
// Google needed a separate Policy Troubleshooter product because working out why
// someone has access is genuinely hard once inheritance is in play. If that
// answer is hard to get, nobody audits, and access quietly drifts upward.
func authExplain(root string, args []string) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	on := fs.String("on", "/", "resource path")
	rest, flags := leadingArgs(args, 2)
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(rest) < 1 {
		return fmt.Errorf("usage: aertun auth explain <principal> [action] [--on /path]")
	}
	principal := rest[0]

	p, err := loadPolicy(root)
	if err != nil {
		return err
	}

	if len(rest) == 1 {
		fmt.Printf("%s%s on %s%s\n\n", bold, principal, *on, reset)
		for _, a := range auth.Actions() {
			d := p.Evaluate(principal, a, *on)
			mark := red + "no " + reset
			if d.Allowed {
				mark = green + "yes" + reset
			}
			fmt.Printf("  %s  %-14s %s%s%s\n", mark, a, dim, d.Reason, reset)
		}
		return nil
	}

	d := p.Evaluate(principal, auth.Action(rest[1]), *on)
	verdict := red + "DENIED" + reset
	if d.Allowed {
		verdict = green + "ALLOWED" + reset
	}
	fmt.Printf("%s  %s %s on %s\n\n", verdict, principal, rest[1], *on)
	fmt.Printf("  %s\n", d.Reason)
	if d.Binding != nil {
		fmt.Printf("  %sdeciding binding: %s %s on %s%s\n",
			dim, d.Binding.Principal, d.Binding.What(), d.Binding.Resource, reset)
	}
	if len(d.Trail) > 0 {
		fmt.Printf("\n  %sconsidered:%s\n", bold, reset)
		for _, line := range d.Trail {
			fmt.Printf("    %s%s%s\n", dim, line, reset)
		}
	}
	if !d.Allowed {
		return fmt.Errorf("not permitted")
	}
	return nil
}

// -- tokens -------------------------------------------------------------------

func cmdToken(root string, args []string) error {
	if len(args) == 0 {
		fmt.Print(`aertun token — credentials for API access

  issue <name> --principal <who> --role <role> [--on /path] [--ttl 720h]
  exchange [--role R] [--on /path] [--ttl 15m]   short-lived session from a token
  list
  revoke <id>                                    cascades to its sessions
  stale [--idle 720h]

Tokens start with ` + auth.TokenPrefix + ` so a secret scanner can spot one in a repository.
Only a hash is stored, so the secret is shown exactly once and cannot be
recovered from this machine.
`)
		return nil
	}
	switch args[0] {
	case "issue":
		return tokenIssue(root, args[1:])
	case "list":
		return tokenList(root)
	case "revoke":
		return tokenRevoke(root, args[1:])
	case "exchange":
		return tokenExchange(root, args[1:])
	case "stale":
		return tokenStale(root, args[1:])
	case "keygen":
		return tokenKeygen(args[1:])
	case "proof":
		return tokenProof(args[1:])
	default:
		return fmt.Errorf("unknown token command %q", args[0])
	}
}

// strongestRole is the highest role a principal holds on a path, ignoring
// denials — which Evaluate applies at decision time and which do not change
// what the credential should be able to attempt.
func strongestRole(pol *auth.Policy, principal, resource string) auth.Role {
	best := auth.RoleNone
	for _, b := range pol.Snapshot() {
		if b.Principal != principal || b.Deny {
			continue
		}
		if b.Resource != "/" && b.Resource != resource &&
			!strings.HasPrefix(resource, strings.TrimSuffix(b.Resource, "/")+"/") {
			continue
		}
		if b.Role.AtLeast(best) {
			best = b.Role
		}
	}
	return best
}

func tokenIssue(root string, args []string) error { return tokenIssueAs(root, args, false) }

// tokenIssueAs issues a token; approved says a second administrator has
// already agreed to it (aertun pending redeem), which an administrator's
// token waits for otherwise.
func tokenIssueAs(root string, args []string, approved bool) error {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	principal := fs.String("principal", "", "who the token acts as")
	role := fs.String("role", string(auth.RoleViewer), "role the token carries")
	on := fs.String("on", "/", "resource path the token is scoped to")
	ttl := fs.Duration("ttl", 0, "how long it lasts (default from config)")
	as := fs.String("as", string(auth.RoleAdmin), "role of whoever is issuing")
	readOnly := fs.Bool("read-only", false,
		"refuse every write regardless of role")
	forAPI := fs.Bool("api", false,
		"short-lived and read-only: the shape an integration should hold")
	keyFile := fs.String("key", "", "bind it to this public key (a JWK file, from aertun token keygen): "+
		"accepted only with a DPoP proof made by the key")
	whyFlag := fs.String("why", "",
		"the reason this token is being issued, for the record and for "+
			"whoever approves it (required when you are the only administrator)")
	rest, flags := leadingArgs(args, 1)
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(rest) != 1 {
		return fmt.Errorf("usage: aertun token issue <name> --principal <who> --role <role>")
	}
	if strings.TrimSpace(*principal) == "" {
		return fmt.Errorf("--principal is required: a token acts as somebody")
	}

	// Without --role, the token acts as the principal actually can.
	//
	// It defaulted to reader, and that default locked people out of their own
	// stores. Granting the first binding turns identity enforcement on, so the
	// next command needs a token; the obvious next command is this one; and the
	// reader token it produced could not issue another, because issuing needs
	// admin. One store, one credential, no way forward — and the route there is
	// the fix line that `posture scan` prints.
	//
	// "who the token acts as" is the flag's own description, so acting as that
	// principal is the answer that matches it. Narrowing is still explicit:
	// --role reader, --read-only and --api all still do what they say.
	explicitRole := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "role" {
			explicitRole = true
		}
	})
	fromPolicy := false
	if !explicitRole {
		if pol, perr := loadPolicy(root); perr == nil {
			if held := strongestRole(pol, *principal, *on); held != auth.RoleNone {
				*role = string(held)
				fromPolicy = true
			}
		}
	}

	// A token carries at most its holder's role. Its power is always the
	// lesser of the two when it is used, so one labelled above its holder
	// acted no further; but it waited, and the day its holder was granted
	// more — a job for a week, a group the identity provider added them to
	// — every such token became that much stronger with nobody looking at
	// it. So the role is checked against what the holder holds now, and a
	// token is issued after the grant, never in place of one. A store
	// nobody has been granted anything in has no holder to check against:
	// the bootstrap that makes its first token.
	if pol, perr := loadPolicy(root); perr == nil && len(pol.Snapshot()) > 0 {
		if held := pol.Highest(*principal); !held.AtLeast(auth.Role(*role)) {
			holds := "no role"
			if held != auth.RoleNone {
				holds = string(held)
			}
			return fmt.Errorf("%s holds %s, and a token carries at most its holder's role, so a %s "+
				"token for them is not issued; grant the role first (aertun auth grant %s %s), then "+
				"issue the token", *principal, holds, *role, *principal, *role)
		}
	}

	cfg, err := loadConfig(root)
	if err != nil {
		return err
	}

	scope := auth.Scope{
		ReadOnly: *readOnly,
	}
	// --api is a shorthand for the shape an integration should hold, because
	// the right answer is several flags and nobody types several flags. A
	// program that reads content needs to read content; anything else it needs
	// is a decision somebody should make explicitly.
	if *forAPI {
		scope.ReadOnly = true
	}

	life := *ttl
	if life == 0 {
		life = cfg.Dur("token.ttl.default")
		if *forAPI {
			life = cfg.Dur("token.api.ttl.default")
		}
	}
	// The ceiling is checked here rather than inside Issue, because it is a
	// deployment policy rather than a property of tokens, and the message has
	// to name the setting that produced it or nobody can find what to change.
	if max := cfg.Dur("token.ttl.max"); life > max {
		return fmt.Errorf(
			"a %s token is longer than token.ttl.max (%s).\n"+
				"  Raise the ceiling deliberately if that is right:\n"+
				"    aertun config set token.ttl.max %s --accept-risk \"why\"",
			life, max, life)
	}

	thumb := ""
	if *keyFile != "" {
		if thumb, err = publicKeyThumbprint(*keyFile); err != nil {
			return err
		}
	}
	// An administrator's token can make anybody anything, so issuing one
	// waits for a second administrator, and is issued to whoever asked —
	// except the store's first token (bootstrapIssue), which is how the
	// Owner gets a command line at all: no token exists to have been
	// authenticated with, so there is nobody to be a second person to, and
	// nothing to escalate from. The self-watch rule on administrators'
	// tokens still raises it.
	if auth.Role(*role) == auth.RoleAdmin && !approved &&
		!bootstrapIssue(root, "token", append([]string{"issue"}, args...)) {
		apply, err := proposeSecond(root, resolveCaller(root, ""), dual.Token,
			fmt.Sprintf("an administrator's token %q acting as %s on %s", rest[0], *principal, *on),
			dual.TokenChange{Args: args}, *whyFlag, "--why")
		if err != nil || !apply {
			return err
		}
	}
	ts, err := loadTokens(root)
	if err != nil {
		return err
	}
	secret, tok, err := ts.IssueScoped(rest[0], *principal, auth.Role(*role),
		*on, life, auth.Role(*as), scope)
	if err != nil {
		return err
	}
	if thumb != "" {
		if err := ts.BindKey(tok.ID, thumb); err != nil {
			return err
		}
		tok.Key = thumb
	}
	if err := saveTokens(root, ts); err != nil {
		return err
	}

	caller := resolveCaller(root, "")
	record(root, audit.Record{
		Action: "token.issue", Resource: tok.Resource, Outcome: audit.Success,
		Principal: caller.Name, Kind: caller.Kind, Model: caller.Model, Verified: caller.Verified,
		Detail: map[string]string{
			// The id, never the secret. The audit package refuses Detail keys
			// containing "token" or "secret" for exactly this reason, and the
			// keys here are named so that check keeps working.
			"issued_id": tok.ID, "for": tok.Principal, "role": string(tok.Role),
			"expires": time.Unix(tok.ExpiresAt, 0).UTC().Format(time.RFC3339),
		},
	})

	fmt.Printf("%s%s%s\n", bold, secret, reset)
	fmt.Printf("\n  %sid %s · %s on %s · expires %s%s\n", dim, tok.ID, tok.Role,
		tok.Resource, time.Unix(tok.ExpiresAt, 0).UTC().Format("2006-01-02"), reset)
	if tok.Key != "" {
		fmt.Printf("  %sbound to key %s: send it as Authorization: DPoP, with a proof the key makes for "+
			"each request%s\n", dim, tok.Key, reset)
	}
	if fromPolicy {
		fmt.Printf("  %sthe role is what %s holds in the policy; --role narrows "+
			"it%s\n", dim, tok.Principal, reset)
	}
	// A token names a role; a binding is what grants one. Somebody who has
	// only the token can sign in and then be refused by every screen.
	//
	// Worth saying here because the line above prints "admin on /", which
	// reads like a grant and is not one -- it is the ceiling this token may
	// act up to, and the floor is whatever the principal actually holds. The
	// two were separated deliberately: `token issue --role admin` creating its
	// own authority is the privilege escalation this program closed. So the
	// answer is to name the missing step rather than to take it.
	pol, perr := loadPolicy(root)
	if perr == nil && strongestRole(pol, tok.Principal, tok.Resource) == auth.RoleNone {
		fmt.Printf("\n  %s%s holds no role yet, so this token can sign in "+
			"and do nothing%s\n", yellow, tok.Principal, reset)
		fmt.Printf("  %sgrant one:%s\n", dim, reset)
		fmt.Printf("    aertun auth grant %s %s\n", tok.Principal, tok.Role)
	}

	// The bootstrap closes the moment a token exists, so a first token that
	// cannot manage tokens is the last one anybody can issue from here. Said
	// out loud, because the recovery is editing JSON by hand.
	if len(ts.Tokens) == 1 && !tok.Role.AtLeast(auth.RoleAdmin) {
		fmt.Printf("\n  %sthis is the only token, and %s cannot issue "+
			"another%s\n", yellow, tok.Role, reset)
		fmt.Printf("  %sissue one with --role admin first if you still need "+
			"to administer this store%s\n", dim, reset)
	}
	if !tok.Scope.Empty() {
		// Shown at issue time because this is the only moment anybody looks.
		// A scope nobody can see is a scope nobody trusts, and an operator who
		// cannot confirm the token is narrow will issue a wide one.
		fmt.Printf("  %sscope: %s%s\n", dim, tok.Scope, reset)
	}
	fmt.Printf("  %sthis is the only time it is shown; only a hash is stored%s\n",
		yellow, reset)
	return nil
}

// tokenExchange mints a session from a long-lived token.
//
// Store the durable credential; use one of these. What is stored and what is
// used stop being the same object, so an exposed session is bounded by a clock
// rather than by whoever notices.
func tokenExchange(root string, args []string) error {
	fs := flag.NewFlagSet("exchange", flag.ContinueOnError)
	role := fs.String("role", "", "narrow to this role (default: the parent's)")
	on := fs.String("on", "", "narrow to this path (default: the parent's)")
	ttl := fs.Duration("ttl", auth.DefaultSessionTTL, "how long the session lasts")
	if err := fs.Parse(args); err != nil {
		return err
	}

	parent, from := findToken(flagToken)
	if parent == "" {
		return fmt.Errorf(
			"no token to exchange; pass --token, or put one in %s", tokenFile())
	}

	ts, err := loadTokens(root)
	if err != nil {
		return err
	}
	secret, t, err := ts.Exchange(parent, auth.Role(*role), *on, *ttl, time.Now())
	if err != nil {
		return err
	}
	if err := saveTokens(root, ts); err != nil {
		return err
	}

	// An exchange is a privileged action too: it mints a live credential. The
	// parent is recorded, so a compromised long-lived token can be traced to
	// every session it produced rather than only to itself. Recorded before
	// anything is printed, so the JSON that scripts ask for is recorded too.
	caller := resolveCaller(root, "")
	record(root, audit.Record{
		Action: "token.exchange", Resource: t.Resource, Outcome: audit.Success,
		Principal: caller.Name, Kind: caller.Kind, Model: caller.Model, Verified: caller.Verified,
		Detail: map[string]string{
			"session_id": t.ID, "parent_id": t.Parent, "role": string(t.Role),
			"expires": time.Unix(t.ExpiresAt, 0).UTC().Format(time.RFC3339),
		},
	})

	if w.JSON(map[string]any{
		"token": secret, "id": t.ID, "role": string(t.Role),
		"resource": t.Resource, "expires_at": t.ExpiresAt,
		"expires_in_seconds": t.ExpiresAt - time.Now().Unix(),
		"parent":             t.Parent,
	}) {
		return nil
	}

	fmt.Printf("%s%s%s\n", bold, secret, reset)
	fmt.Printf("\n  %s%s on %s · expires in %s · from %s (%s)%s\n", dim,
		t.Role, t.Resource, time.Until(time.Unix(t.ExpiresAt, 0)).Round(time.Second),
		t.Parent, from, reset)
	fmt.Printf("  %srevoking the parent revokes this too%s\n", dim, reset)
	return nil
}

func tokenList(root string) error {
	ts, err := loadTokens(root)
	if err != nil {
		return err
	}
	if len(ts.Tokens) == 0 {
		fmt.Println("no tokens")
		return nil
	}
	now := time.Now()
	fmt.Printf("  %-14s %-16s %-10s %-12s %s\n", "id", "name", "role", "expires", "last used")
	for _, t := range ts.Tokens {
		state := ""
		switch {
		case t.Revoked:
			state = red + "revoked" + reset
		case t.Expired(now):
			state = dim + "expired" + reset
		}
		last := "never"
		if t.LastUsed > 0 {
			last = time.Unix(t.LastUsed, 0).UTC().Format("2006-01-02")
		}
		fmt.Printf("  %-14s %-16s %-10s %-12s %-10s %s\n", t.ID, t.Name, t.Role,
			time.Unix(t.ExpiresAt, 0).UTC().Format("2006-01-02"), last, state)
	}
	return nil
}

func tokenRevoke(root string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: aertun token revoke <id>")
	}
	ts, err := loadTokens(root)
	if err != nil {
		return err
	}
	sessions, err := ts.Revoke(args[0])
	if err != nil {
		return err
	}
	if err := saveTokens(root, ts); err != nil {
		return err
	}
	caller := resolveCaller(root, "")
	record(root, audit.Record{
		Action: "token.revoke", Resource: "/", Outcome: audit.Success,
		Principal: caller.Name, Kind: caller.Kind, Model: caller.Model, Verified: caller.Verified,
		Detail: map[string]string{
			"revoked_id":        args[0],
			"sessions_cascaded": fmt.Sprintf("%d", sessions),
		},
	})

	fmt.Printf("revoked %s\n", args[0])
	if sessions > 0 {
		// Said out loud, because a cascade that happens quietly is one nobody
		// relies on.
		fmt.Printf("  %sand %d live session(s) minted from it%s\n", yellow, sessions, reset)
	}
	fmt.Printf("  %sthe record is kept, so what it was and when it last worked "+
		"survives the revocation%s\n", dim, reset)
	return nil
}

func tokenStale(root string, args []string) error {
	fs := flag.NewFlagSet("stale", flag.ContinueOnError)
	idle := fs.Duration("idle", 720*time.Hour, "unused for at least this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ts, err := loadTokens(root)
	if err != nil {
		return err
	}
	stale := ts.Stale(time.Now(), *idle)
	if len(stale) == 0 {
		fmt.Println("no stale tokens")
		return nil
	}
	fmt.Printf("%d token(s) unused for %s and still valid:\n", len(stale), *idle)
	for _, t := range stale {
		last := "never used"
		if t.LastUsed > 0 {
			last = "last used " + time.Unix(t.LastUsed, 0).UTC().Format("2006-01-02")
		}
		fmt.Printf("  %s  %-16s %s\n", t.ID, t.Name, last)
	}
	fmt.Printf("\n  %sa credential nobody uses is one nobody notices is still "+
		"valid%s\n", dim, reset)
	return nil
}

// splitList turns a comma-separated flag or setting into a list, dropping
// blanks so that a trailing comma does not produce an empty name.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// grantedBy is who to record as having made a grant.
//
// The flag wins, because an operator scripting a migration may legitimately
// be recording somebody else's decision. Otherwise the caller, if this store
// knows who they are.
//
// The last resort is "cli", which is what the flag used to default to for
// everybody. It is kept only for a store with no access control at all, where
// there is genuinely no identity to record — and it is the honest answer
// there, rather than a made-up name.
func grantedBy(root, flag string) string {
	if strings.TrimSpace(flag) != "" {
		return flag
	}
	if c := resolveCaller(root, ""); c != nil && c.Verified &&
		strings.TrimSpace(c.Name) != "" {
		return c.Name
	}
	return "cli"
}
