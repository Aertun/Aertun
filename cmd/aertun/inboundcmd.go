// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/fetch"
	"github.com/aertun/aertun/internal/inbound"
	"github.com/aertun/aertun/internal/ssf"
)

func inboundUsage() error {
	return fmt.Errorf("usage: aertun inbound list | status NAME | add okta NAME | " +
		"add github NAME | add webhook NAME --mapping ISSUER/STREAM [--github | --bearer] [--seal] | " +
		"add ssf NAME --issuer URL --url https://YOUR-ADMIN [--alias okta] | " +
		streamFeedUsage +
		"connect NAME --client-id ID [--token-url URL] | verify NAME | " +
		"prove NAME --key F [--at TIME] [--out F] | " +
		"rotate NAME | on NAME | off NAME | remove NAME | help")
}

// signalsClient reaches a transmitter: its configuration, its token
// endpoint and its stream API, under the signals purpose.
func signalsClient() *fetch.Client {
	c := fetch.New()
	c.Purpose = "signals"
	c.UserAgent = "aertun/1 (+shared signals receiver)"
	return c
}

// cmdInbound manages the feeds other systems push events to.
func cmdInbound(root string, args []string) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	caller := resolveCaller(root, "")
	note := func(action, name string, extra map[string]string) error {
		d := map[string]string{"feed": name}
		for k, v := range extra {
			d[k] = v
		}
		return recordE(root, caller.auditRecord(action, "/feeds/"+name, audit.Success, d))
	}
	// What a feed says reaches the automations, and some of them change
	// who can get in. Whoever could add a feed could make a signal up and
	// have it acted on, so feeds are a whole-site administrator's decision,
	// as rules that change access are.
	siteAdmin := func() error {
		if err := authorise(root, caller, auth.ActGrant, "/"); err != nil {
			return fmt.Errorf("changing a feed is for an administrator of all of Aertun: %w", err)
		}
		return nil
	}
	switch args[0] {
	case "help":
		return inboundHelp()
	case "list":
		feeds, err := loadFeeds(root)
		if err != nil {
			return err
		}
		status, _ := loadFeedStatus(root)
		if w.JSON(map[string]any{"feeds": feeds, "status": status}) {
			return nil
		}
		if len(feeds) == 0 {
			w.Human("  no feeds; aertun inbound help says how to add one\n")
		}
		for _, n := range feedNames(feeds) {
			f := feeds[n]
			state := "on"
			if f.Off {
				state = "off"
			}
			st := status[n]
			last := "nothing yet"
			if st != nil && !st.LastAt.IsZero() {
				last = fmt.Sprintf("%d deliveries, last %s", st.Deliveries, st.LastAt.UTC().Format("2 Jan 15:04"))
			}
			w.Human("  %s%s%s  %s  /feeds/%s  [%s]  %s\n", bold, n, reset, f.Kind, n, state, last)
		}
		return nil
	case "status":
		if len(args) != 2 {
			return inboundUsage()
		}
		return inboundStatusOf(root, args[1])
	case "prove":
		return inboundProve(root, args[1:])
	case "add":
		if len(args) < 3 {
			return inboundUsage()
		}
		if err := siteAdmin(); err != nil {
			return err
		}
		return inboundAdd(root, caller, args[1], args[2], args[3:], note)
	case "connect", "verify":
		if len(args) < 2 {
			return inboundUsage()
		}
		if err := siteAdmin(); err != nil {
			return err
		}
		return inboundConnect(root, args[0], args[1], args[2:], note)
	case "rotate":
		if len(args) != 2 {
			return inboundUsage()
		}
		if err := siteAdmin(); err != nil {
			return err
		}
		return inboundRotate(root, args[1], note)
	case "on", "off":
		if len(args) != 2 {
			return inboundUsage()
		}
		if err := siteAdmin(); err != nil {
			return err
		}
		if err := changeFeed(root, args[1], func(f *inbound.Feed) error { f.Off = args[0] == "off"; return nil }); err != nil {
			return err
		}
		w.Human("%s: %s\n", args[1], args[0])
		return note("inbound."+args[0], args[1], nil)
	case "remove":
		if len(args) != 2 {
			return inboundUsage()
		}
		if err := siteAdmin(); err != nil {
			return err
		}
		return inboundRemove(root, args[1], note)
	}
	return inboundUsage()
}

func inboundHelp() error {
	w.Human(`  Feeds are events other systems push here the moment they happen, at
  https://YOUR-ADMIN/feeds/NAME. Each is proved, stored with the events you
  collect, read by the rules at once, and — when it says something a rule
  can act on — put to the automations (Security, Automations: "Another
  system reports something").

  Okta event hooks
    aertun inbound add okta okta
    Then in Okta: Workflow, Event Hooks, Create: the URL it prints, the
    Authorization header with the secret it prints, and the events to send
    (sign-ins, lifecycle, sessions, MFA, risk). Okta verifies the address
    once; this answers.

  GitHub, on every plan
    aertun inbound add github github
    Then in the organization: Settings, Webhooks, Add webhook: the URL and
    the secret it prints, content type application/json, and "Send me
    everything".

  Anything that signs webhooks the Standard Webhooks way
    aertun source add billing.json --sample records.jsonl
    aertun inbound add webhook billing --mapping billing/admin

  Wazuh alerts, each sealed in the audit log within 30 seconds
    aertun inbound add webhook wazuh --mapping wazuh/alerts --seal
    Then on the manager, custom-aertun.py from integrations/wazuh in the
    repository, and an <integration> block naming this feed's URL and its
    signing secret (integrations/wazuh/README.md).

  OpenID Shared Signals (Okta, Google, Jamf, any SSF 1.0 transmitter)
    aertun inbound add ssf okta-signals --issuer https://acme.okta.com \
        --url https://admin.acme.example --alias okta
    AERTUN_CONNECT_SECRET=... aertun inbound connect okta-signals --client-id 0oa...
    The client is one the transmitter issued with the ssf.manage and
    ssf.read scopes. connect asks for the stream and for a verification
    event; aertun inbound status shows when it arrived.
` + streamFeedHelp)
	return nil
}

func randomState() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func inboundAdd(root string, caller *Caller, kind, name string, rest []string,
	note func(string, string, map[string]string) error) error {

	opts := map[string]string{}
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--github":
			opts["github"] = "yes"
		case "--bearer":
			opts["bearer"] = "yes"
		case "--seal":
			opts["seal"] = "yes"
		case "--mapping", "--issuer", "--url", "--alias", "--audience", "--keys", "--head-context":
			if i+1 >= len(rest) {
				return fmt.Errorf("%s needs a value", rest[i])
			}
			opts[strings.TrimPrefix(rest[i], "--")] = rest[i+1]
			i++
		default:
			return fmt.Errorf("%q is not an option here", rest[i])
		}
	}
	if kind == "webhook" && opts["github"] != "" {
		kind = "github"
	}
	f, shown, err := makeFeed(root, kind, name, opts, caller.Name)
	if err != nil {
		return err
	}
	if w.JSON(map[string]any{"feed": f, "path": "/feeds/" + name}) {
		return note("inbound.added", name, map[string]string{"kind": f.Kind})
	}
	w.Human("added %s%s%s (%s)\n  URL: %s\n", bold, name, reset, f.Kind, feedURL(root, name))
	if f.Kind == inbound.SSF {
		w.Human("  audience: %s\n  keys: %s\n", f.Audience, f.JWKSURI)
	}
	if f.Mapping == githubSource {
		w.Human("  on GitHub: the organization's Settings, Webhooks, Add webhook; paste the URL and the\n" +
			"  secret, content type application/json, and \"Send me everything\"\n")
	}
	for _, s := range shown {
		w.Human("  %s\n", s)
	}
	return note("inbound.added", name, map[string]string{"kind": f.Kind})
}

// feedURL is where a feed's sender delivers: this admin's address when
// admin.base_url says it, which is the one to copy into the sender.
func feedURL(root, name string) string {
	base := strings.TrimSuffix(mustConfig(root).Raw("admin.base_url"), "/")
	if base == "" {
		base = "https://YOUR-ADMIN"
	}
	return base + "/feeds/" + name
}

// githubSource is the source a GitHub webhook's events are stored as.
const githubSource = "github/webhook"

// makeFeed adds a feed and returns what to tell its sender, once. kind is
// okta, webhook, github or ssf; opts carries mapping, issuer, url, alias and
// audience as each kind needs.
func makeFeed(root, kind, name string, opts map[string]string, by string) (inbound.Feed, []string, error) {
	if !inbound.ValidName(name) {
		return inbound.Feed{}, nil, fmt.Errorf("%q is not a feed name: 2 to 40 lowercase letters, digits and hyphens", name)
	}
	f := inbound.Feed{Name: name, Created: time.Now().UTC(), By: by}
	var shown []string
	// Secrets are stored only once the feed is known not to clash.
	var later []func() error
	switch kind {
	case "okta":
		f.Kind = inbound.Okta
		if _, err := findSource(root, "okta/system"); err != nil {
			return f, nil, err
		}
		secret, digest, err := inbound.NewSecret()
		if err != nil {
			return f, nil, err
		}
		f.TokenHash = digest
		shown = append(shown, "Authorization header value: "+secret)
	case "webhook", "github":
		f.Kind = inbound.Webhook
		if kind == "github" {
			f.Kind = inbound.GitHub
		}
		if kind == "github" && (opts["mapping"] == "" || opts["mapping"] == "github/audit") {
			// GitHub delivers events by webhook and never its audit log.
			opts["mapping"] = githubSource
		}
		if opts["mapping"] == "" {
			return f, nil, fmt.Errorf("a webhook's records need a mapping: --mapping ISSUER/STREAM (aertun source list)")
		}
		if _, err := findSource(root, opts["mapping"]); err != nil {
			return f, nil, err
		}
		f.Mapping = opts["mapping"]
		// Sealed as it arrives: each record's digest committed to the
		// audit log, in the feed's name, with the batch kept beside it.
		f.Seal = opts["seal"] != ""
		// A sender that can set a header and cannot sign: a static secret
		// in Authorization, as Okta sends it, checked in constant time
		// against a digest and kept nowhere here in the clear. It proves
		// who sent a delivery and not that its body is the one sent, so
		// the feed is for a sender on a path this deployment trusts (TLS
		// end to end), and an exact replay is refused by the body's digest.
		if opts["bearer"] != "" {
			if f.Kind == inbound.GitHub {
				return f, nil, fmt.Errorf("a GitHub webhook signs its deliveries; --bearer is for a sender that cannot")
			}
			secret, digest, err := inbound.NewSecret()
			if err != nil {
				return f, nil, err
			}
			f.TokenHash = digest
			shown = append(shown, "Authorization header value: Bearer "+secret,
				"the secret proves who sent a delivery, not that the body is the one sent: "+
					"give this address only over https")
			break
		}
		var secret string
		var err error
		if f.Kind == inbound.GitHub {
			secret, _, err = inbound.NewSecret()
		} else {
			secret, err = inbound.NewWebhookSecret()
		}
		if err != nil {
			return f, nil, err
		}
		f.Secret = feedSecretName(name)
		later = append(later, func() error { _, err := storeSecret(root, f.Secret, secret); return err })
		shown = append(shown, "signing secret: "+secret)
	case "ssf":
		f.Kind = inbound.SSF
		if opts["issuer"] == "" || opts["url"] == "" {
			return f, nil, fmt.Errorf("a shared signals feed needs the transmitter (--issuer) and this admin's public address (--url)")
		}
		base := strings.TrimSuffix(opts["url"], "/")
		if _, err := fetch.ValidateURL(base); err != nil {
			return f, nil, fmt.Errorf("this admin's address must be public and https: %w", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		t, err := ssf.Discover(ctx, signalsClient(), opts["issuer"])
		if err != nil {
			return f, nil, err
		}
		f.Issuer, f.JWKSURI = t.Issuer, t.JWKSURI
		f.Audience = base + "/feeds/" + name
		if opts["audience"] != "" {
			f.Audience = opts["audience"]
		}
		f.Alias = strings.ToLower(strings.TrimSpace(opts["alias"]))
		secret, digest, err := inbound.NewSecret()
		if err != nil {
			return f, nil, err
		}
		f.TokenHash = digest
		shown = append(shown, "push Authorization header, if you make the stream yourself: Bearer "+secret)
		// Kept sealed so connect can hand the same header to the transmitter.
		later = append(later, func() error { _, err := storeSecret(root, feedSecretName(name)+"-push", secret); return err })
	case inbound.AuditStream:
		s, err := streamFeed(root, &f, opts)
		if err != nil {
			return f, nil, err
		}
		shown = append(shown, s...)
	default:
		return f, nil, fmt.Errorf("%q is not a kind of feed: okta, webhook, github, ssf or %s", kind, inbound.AuditStream)
	}
	feedsMu.Lock()
	defer feedsMu.Unlock()
	m, err := loadFeeds(root)
	if err != nil {
		return f, nil, err
	}
	if _, taken := m[name]; taken {
		return f, nil, fmt.Errorf("there is already a feed %q", name)
	}
	for _, do := range later {
		if err := do(); err != nil {
			return f, nil, err
		}
	}
	m[name] = f
	if err := saveFeeds(root, m); err != nil {
		return f, nil, err
	}
	return f, shown, nil
}

func inboundConnect(root, verb, name string, rest []string,
	note func(string, string, map[string]string) error) error {

	m, err := loadFeeds(root)
	if err != nil {
		return err
	}
	f, ok := m[name]
	if !ok || f.Kind != inbound.SSF {
		return fmt.Errorf("%q is not a shared signals feed (aertun inbound list)", name)
	}
	clientID, tokenURL := "", ""
	for i := 0; i+1 < len(rest); i += 2 {
		switch rest[i] {
		case "--client-id":
			clientID = rest[i+1]
		case "--token-url":
			tokenURL = rest[i+1]
		default:
			return fmt.Errorf("%q is not an option here", rest[i])
		}
	}
	secrets, err := loadSecrets(root)
	if err != nil {
		return err
	}
	credName := feedSecretName(name) + "-client"
	// The client secret is read from the environment the first time and kept
	// sealed, so verify and remove can ask the transmitter again.
	if v := os.Getenv("AERTUN_CONNECT_SECRET"); v != "" && clientID != "" {
		if _, err := storeSecret(root, credName, clientID+"\n"+v); err != nil {
			return err
		}
		secrets[credName] = clientID + "\n" + v
	}
	cred := strings.SplitN(secrets[credName], "\n", 2)
	if len(cred) != 2 {
		return fmt.Errorf("no client to ask the transmitter with: give --client-id, with the secret in AERTUN_CONNECT_SECRET")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	h := signalsClient()
	t, err := ssf.Discover(ctx, h, f.Issuer)
	if err != nil {
		return err
	}
	if t.JWKSURI != f.JWKSURI {
		return fmt.Errorf("%s now publishes its keys at %s, not %s; remove and add the feed again to accept that", f.Issuer, t.JWKSURI, f.JWKSURI)
	}
	if tokenURL == "" {
		if tokenURL, err = ssf.TokenEndpoint(ctx, h, f.Issuer); err != nil {
			return err
		}
	}
	token, err := ssf.ClientCredentials(ctx, h, tokenURL, cred[0], cred[1], []string{"ssf.manage", "ssf.read"})
	if err != nil {
		return err
	}
	if verb == "connect" && f.StreamID == "" {
		push := secrets[feedSecretName(name)+"-push"]
		if push == "" {
			return fmt.Errorf("the push secret for %s is missing; remove and add the feed again", name)
		}
		s, err := t.CreateStream(ctx, h, token, f.Audience, "Bearer "+push, "aertun: "+name, ssf.Requested)
		if err != nil {
			return err
		}
		auds := s.Audiences()
		aud := f.Audience
		if len(auds) > 0 && !listHas(auds, f.Audience) {
			aud = auds[0]
		}
		if err := changeFeed(root, name, func(x *inbound.Feed) error {
			x.StreamID, x.Audience, x.Status = s.ID, aud, "enabled"
			return nil
		}); err != nil {
			return err
		}
		f.StreamID = s.ID
		w.Human("stream %s made; %d event types will be sent\n", s.ID, len(s.EventsDelivered))
		_ = note("inbound.stream-created", name, map[string]string{"stream": s.ID})
	}
	if f.StreamID == "" {
		return fmt.Errorf("%s has no stream yet; aertun inbound connect %s makes one", name, name)
	}
	state := randomState()
	if err := changeFeed(root, name, func(x *inbound.Feed) error { x.State = inbound.Digest(state); return nil }); err != nil {
		return err
	}
	if err := t.RequestVerification(ctx, h, token, f.StreamID, state); err != nil {
		return err
	}
	if st, why, err := t.Status(ctx, h, token, f.StreamID); err == nil {
		_ = changeFeed(root, name, func(x *inbound.Feed) error { x.Status = st; return nil })
		if why != "" {
			st += " (" + why + ")"
		}
		w.Human("the transmitter says the stream is %s\n", st)
	}
	w.Human("verification asked for; aertun inbound status %s shows when it arrives\n", name)
	return note("inbound.verify-requested", name, nil)
}

func listHas(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func inboundRotate(root, name string, note func(string, string, map[string]string) error) error {
	m, err := loadFeeds(root)
	if err != nil {
		return err
	}
	f, ok := m[name]
	if !ok {
		return fmt.Errorf("there is no feed %q", name)
	}
	var shown string
	switch f.Kind {
	case inbound.Okta:
		secret, digest, err := inbound.NewSecret()
		if err != nil {
			return err
		}
		if err := changeFeed(root, name, func(x *inbound.Feed) error { x.TokenHash = digest; return nil }); err != nil {
			return err
		}
		shown = "new Authorization header value (shown once; the old one stops working now): " + secret
	case inbound.Webhook, inbound.GitHub:
		var secret string
		if f.Kind == inbound.GitHub {
			secret, _, err = inbound.NewSecret()
		} else {
			secret, err = inbound.NewWebhookSecret()
		}
		if err != nil {
			return err
		}
		if _, err := storeSecret(root, f.Secret, secret); err != nil {
			return err
		}
		shown = "new signing secret (shown once; the old one stops working now): " + secret
	case inbound.AuditStream:
		return errors.New(streamRotateHelp)
	default:
		return fmt.Errorf("a shared signals stream's header is the transmitter's to change: remove the feed and add it again")
	}
	w.Human("%s\n", shown)
	return note("inbound.rotated", name, nil)
}

func inboundRemove(root, name string, note func(string, string, map[string]string) error) error {
	warn, err := removeFeed(root, name)
	if err != nil {
		return err
	}
	if warn != "" {
		w.Human("  %s%s%s\n", yellow, warn, reset)
	}
	w.Human("removed %s; anything sent to /feeds/%s is refused from now\n", name, name)
	return note("inbound.removed", name, nil)
}

// removeFeed forgets a feed. A stream this asked a transmitter for is asked
// to stop first, so it does not go on sending to an address that refuses
// everything; what it said if it would not is returned as a warning.
func removeFeed(root, name string) (string, error) {
	m, err := loadFeeds(root)
	if err != nil {
		return "", err
	}
	f, ok := m[name]
	if !ok {
		return "", fmt.Errorf("there is no feed %q", name)
	}
	warn := ""
	if f.Kind == inbound.SSF && f.StreamID != "" {
		warn = "the transmitter was not asked to delete the stream: no client is kept for it"
		secrets, _ := loadSecrets(root)
		if cred := strings.SplitN(secrets[feedSecretName(name)+"-client"], "\n", 2); len(cred) == 2 {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			h := signalsClient()
			warn = ""
			t, err := ssf.Discover(ctx, h, f.Issuer)
			var tokenURL, token string
			if err == nil {
				tokenURL, err = ssf.TokenEndpoint(ctx, h, f.Issuer)
			}
			if err == nil {
				token, err = ssf.ClientCredentials(ctx, h, tokenURL, cred[0], cred[1], []string{"ssf.manage"})
			}
			if err == nil {
				err = t.DeleteStream(ctx, h, token, f.StreamID)
			}
			if err != nil {
				warn = "the transmitter did not delete the stream: " + err.Error()
			}
		}
	}
	feedsMu.Lock()
	defer feedsMu.Unlock()
	m, err = loadFeeds(root)
	if err != nil {
		return warn, err
	}
	delete(m, name)
	if f.Kind == inbound.AuditStream {
		// The chain held for it goes with it, and the heads signed over
		// that chain: a feed added again under the name starts from
		// nothing, and its sender is told so by the first answer and sends
		// everything again. A fork it was caught in stays in the audit log,
		// where the entry that recorded it cannot be removed with the feed.
		for _, path := range []string{streamLeavesPath(root, name), streamHeadsPath(root, name),
			streamForksPath(root, name)} {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return warn, err
			}
		}
	}
	return warn, saveFeeds(root, m)
}

func inboundStatusOf(root, name string) error {
	m, err := loadFeeds(root)
	if err != nil {
		return err
	}
	f, ok := m[name]
	if !ok {
		return fmt.Errorf("there is no feed %q", name)
	}
	status, err := loadFeedStatus(root)
	if err != nil {
		return err
	}
	st := status[name]
	if st == nil {
		st = &inboundStatus{}
	}
	var head *peerHead
	forks := 0
	if f.Kind == inbound.AuditStream {
		if head, forks, err = peerChainHead(root, name); err != nil {
			return err
		}
	}
	if w.JSON(map[string]any{"feed": f, "status": st, "chain_head": head, "forks": forks}) {
		return nil
	}
	w.Human("%s%s%s  %s  /feeds/%s\n", bold, f.Name, reset, f.Kind, f.Name)
	if f.Kind == inbound.SSF {
		v := "not yet"
		if !f.Verified.IsZero() {
			v = f.Verified.Format("2 Jan 2006 15:04")
		}
		w.Human("  from %s; stream %s, %s; verified %s\n", f.Issuer, firstNonEmpty(f.StreamID, "made elsewhere"), firstNonEmpty(f.Status, "status unknown"), v)
	}
	w.Human("  %d deliveries, %d records: %d stored, %d already held, %d did not map; %d signals\n",
		st.Deliveries, st.Records, st.Stored, st.Known, st.Missed, st.Signals)
	if f.Kind == inbound.AuditStream {
		if head != nil {
			w.Human("  chain head: %d records, root %s, signed by the sender and taken %s\n",
				head.Head.Size, head.Head.Root, head.Received.UTC().Format("2 Jan 2006 15:04"))
		}
		if forks > 0 {
			w.Human("  %s%d tree head(s) the sender signed are not the log held: it has signed two "+
				"histories (aertun inbound prove %s)%s\n", red, forks, name, reset)
		}
	}
	if st.Field != "" {
		w.Human("  %smost often missing: %s%s\n", yellow, st.Field, reset)
	}
	if st.Refused > 0 {
		w.Human("  %s%d refused, last %s: %s%s\n", yellow, st.Refused, st.LastRefuse.UTC().Format("2 Jan 15:04"), st.Why, reset)
	}
	if st.Error != "" {
		w.Human("  %s%s%s\n", red, st.Error, reset)
	}
	for _, r := range st.Recent {
		w.Human("  %s  %s  %s  [%s]\n", r.At.UTC().Format("2 Jan 15:04"), r.Type, r.Person, r.Severity)
	}
	return nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
