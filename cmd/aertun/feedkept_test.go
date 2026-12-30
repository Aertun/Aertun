// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/inbound"
	"github.com/aertun/aertun/internal/spool"
	"github.com/aertun/aertun/internal/telemetry"
)

// gitHubHook is a GitHub feed and somebody sending to it.
type gitHubHook struct {
	t            *testing.T
	root, secret string
	inb          *inboundServer
	n            int
}

func newGitHubHook(t *testing.T) *gitHubHook {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	root := connectStore(t)
	_, shown, err := makeFeed(root, "github", "gh", map[string]string{}, "boss")
	if err != nil {
		t.Fatal(err)
	}
	return &gitHubHook{t: t, root: root, secret: shownSecret(t, shown, "signing secret: "), inb: newInboundServer(root)}
}

func (g *gitHubHook) send(event, body string, signed bool) int {
	g.t.Helper()
	g.n++
	r := httptest.NewRequest(http.MethodPost, "/feeds/gh", strings.NewReader(body))
	r.Header.Set("X-GitHub-Event", event)
	r.Header.Set("X-GitHub-Delivery", fmt.Sprint("delivery-", g.n))
	mac := hmac.New(sha256.New, []byte(g.secret))
	mac.Write([]byte(body))
	sum := mac.Sum(nil)
	if !signed {
		sum[0] ^= 1
	}
	r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(sum))
	w := httptest.NewRecorder()
	g.inb.ServeHTTP(w, r)
	return w.Code
}

// lost is how many deliveries are known to have been sent and not kept.
func (g *gitHubHook) lost() int {
	g.t.Helper()
	_, gone, err := deadLetters(g.root).Unsettled(githubSource, time.Now().Add(-time.Hour), time.Now().Add(time.Hour),
		func(string) bool { return true })
	if err != nil {
		g.t.Fatal(err)
	}
	return gone
}

func (g *gitHubHook) actors() []string {
	g.t.Helper()
	g.inb.process()
	sp, err := openSpool(g.root, spool.Options{})
	if err != nil {
		g.t.Fatal(err)
	}
	defer sp.Close()
	var out []string
	if err := sp.Range(time.Now().Add(-time.Hour), time.Now().Add(time.Hour), func(e telemetry.Event) error {
		if e.Source == githubSource {
			out = append(out, e.Actor.Value)
		}
		return nil
	}); err != nil {
		g.t.Fatal(err)
	}
	return out
}

func pushBy(who string, n int) string {
	return fmt.Sprintf(`{"ref":"refs/heads/main","n":%d,"sender":{"login":%q,"id":7},"repository":{"full_name":"acme/shop","owner":{"login":"acme"}}}`, n, who)
}

// Deliveries nobody signed do not use up the sender's minute.
func TestUnsignedDeliveriesDoNotCrowdOutSignedOnes(t *testing.T) {
	g := newGitHubHook(t)
	for i := range feedRate + 10 {
		if c := g.send("push", `{}`, false); c != http.StatusUnauthorized {
			t.Fatalf("unsigned delivery %d was answered %d", i, c)
		}
	}
	if c := g.send("push", pushBy("dana", 1), true); c != http.StatusNoContent {
		t.Fatalf("the sender's own was answered %d", c)
	}
	if a := g.actors(); len(a) != 1 || a[0] != "dana" || g.lost() != 0 {
		t.Errorf("stored %v, %d not kept", a, g.lost())
	}
}

// A delivery that was the sender's and is not stored is counted, whatever
// it was turned away for.
func TestADeliveryThatIsNotStoredIsCounted(t *testing.T) {
	g := newGitHubHook(t)
	if c := g.send("push", pushBy("dana", 1)[1:], true); c != http.StatusBadRequest || g.lost() != 1 {
		t.Errorf("a body that is not one: %d, %d not kept", c, g.lost())
	}
	g.inb.rate["gh"] = &rateWindow{start: time.Now(), n: feedRate}
	if c := g.send("push", pushBy("dana", 2), true); c != http.StatusTooManyRequests || g.lost() != 2 {
		t.Errorf("one too many: %d, %d not kept", c, g.lost())
	}
	if c := g.send("push", pushBy("dana", 3), false); c != http.StatusUnauthorized || g.lost() != 2 {
		t.Errorf("one nobody signed: %d, %d not kept", c, g.lost())
	}
	g.inb.rate = map[string]*rateWindow{}
	if c := g.send("push", strings.Repeat(" ", webhookBodyLimit+1), true); c != http.StatusRequestEntityTooLarge || g.lost() != 3 {
		t.Errorf("one too large to read: %d, %d not kept", c, g.lost())
	}
	g.inb.queue = make([]pushed, queueCap)
	if c := g.send("push", pushBy("dana", 4), true); c != http.StatusServiceUnavailable || g.lost() != 4 {
		t.Errorf("one the queue had no room for: %d, %d not kept", c, g.lost())
	}
	g.inb.queue = nil
	if err := changeFeed(g.root, "gh", func(f *inbound.Feed) error { f.Off = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if c := g.send("push", pushBy("dana", 5), true); c != http.StatusServiceUnavailable || g.lost() != 5 {
		t.Errorf("one to a feed switched off: %d, %d not kept", c, g.lost())
	}
	if a := g.actors(); len(a) != 0 {
		t.Errorf("stored %v", a)
	}
}

// GitHub's own largest delivery is read.
func TestALargeDeliveryIsRead(t *testing.T) {
	g := newGitHubHook(t)
	big := pushBy("dana", 1)
	big = big[:len(big)-1] + `,"commits":"` + strings.Repeat("x", 3<<20) + `"}`
	if c := g.send("push", big, true); c != http.StatusNoContent {
		t.Fatalf("answered %d", c)
	}
	if a := g.actors(); len(a) != 1 || a[0] != "dana" || g.lost() != 0 {
		t.Errorf("stored %v, %d not kept", a, g.lost())
	}
}

// Another body under a name already seen is another delivery: the name is
// not signed.
func TestADeliverysNameDoesNotHideAnotherBody(t *testing.T) {
	g := newGitHubHook(t)
	for i, who := range []string{"eve", "dana", "dana"} {
		g.n = 0
		if c := g.send("push", pushBy(who, 1), true); c != http.StatusNoContent && i < 2 {
			t.Fatalf("answered %d", c)
		}
	}
	if a := g.actors(); len(a) != 2 {
		t.Errorf("stored %v", a)
	}
}

// A mapping of the operator's own reads what GitHub sent, though it has the
// name of the one built in.
func TestAMappingOfTheSameNameReadsTheBody(t *testing.T) {
	g := newGitHubHook(t)
	src, err := findSource(g.root, githubSource)
	if err != nil {
		t.Fatal(err)
	}
	src.Time, src.Actor, src.Target, src.Message = "sent_at", "sender.login", "repository.full_name", "ref"
	src.Require, src.Keep, src.LeavesOut = []string{"sent_at", "sender.login"}, nil, ""
	raw, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sourcesDir(g.root), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourcesDir(g.root), sourceFileName(src)), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	body := pushBy("dana", 1)
	body = body[:len(body)-1] + `,"sent_at":"` + time.Now().UTC().Format(time.RFC3339Nano) + `"}`
	if c := g.send("push", body, true); c != http.StatusNoContent {
		t.Fatalf("answered %d", c)
	}
	if a := g.actors(); len(a) != 1 || a[0] != "dana" {
		t.Errorf("stored %v", a)
	}
}
