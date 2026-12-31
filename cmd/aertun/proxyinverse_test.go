// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/inverse"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/recall"
)

const filesInverses = `{"format":"aertun/inverse/v1","target":"https://mcp.test/","tools":{
 "files.write":{"posture":"reversible",
   "capture":[{"as":"prior","tool":"files.read","args":{"path":"call.path"}}],
   "undo":[{"tool":"files.write","args":{"path":"call.path","content":"capture.prior.structured.content"}}]}}}`

func inverseRig(t *testing.T) *proxyRig {
	t.Helper()
	spec, err := inverse.Parse([]byte(filesInverses))
	if err != nil {
		t.Fatal(err)
	}
	return newProxyRigFor(t, "agent-7", false, func(p *mcpProxy) { p.inverses = newProxyInverses(spec, p.rec.root) })
}

func journal(t *testing.T, root string) []inverse.Entry {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(journalDir(root), "*.json"))
	var out []inverse.Entry
	for _, f := range files {
		b, _ := os.ReadFile(f)
		var e inverse.Entry
		if err := json.Unmarshal(b, &e); err != nil {
			t.Fatal(err)
		}
		if info, _ := os.Stat(f); info.Mode().Perm() != 0o600 {
			t.Fatalf("%s is %v", f, info.Mode().Perm())
		}
		out = append(out, e)
	}
	return out
}

// Before a write the proxy reads the file as it was, with a call of its
// own the agent never sees; when the write answers, the undo is resolved
// and kept, its digest in the audit log.
func TestTheProxyCapturesWhatAnUndoNeedsBeforeTheCall(t *testing.T) {
	rg := inverseRig(t)
	rg.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"files.write","arguments":{"path":"a.txt","content":"the agent's"}}}`)
	if m := rg.next(); m["id"] != float64(1) || m["result"] == nil {
		t.Fatalf("%v", m)
	}
	rg.quiet() // the capture's answer went to the proxy, not the agent
	saw := rg.served(2)
	if !strings.Contains(string(saw[0]), `"files.read"`) || !strings.Contains(string(saw[1]), `"files.write"`) {
		t.Fatalf("the server read %s then %s", saw[0], saw[1])
	}
	rg.p.rec.flush()
	es := journal(t, rg.root)
	if len(es) != 1 {
		t.Fatalf("%d journal entries", len(es))
	}
	e := es[0]
	if e.Posture != inverse.Reversible || len(e.Undo) != 1 || e.Undo[0].Args["content"] != "original" ||
		e.Undo[0].Args["path"] != "a.txt" || e.Grant != "agent-7/s-1" || e.Outcome != "ok" {
		t.Fatalf("%+v", e)
	}
	recs := proxyRecords(t, rg.root)
	var rec map[string]string
	for _, r := range recs {
		if r.Action == "proxy.inverse" {
			rec = r.Detail
		}
	}
	b, _ := os.ReadFile(filepath.Join(journalDir(rg.root), e.ID+".json"))
	sum := sha256.Sum256(b)
	if rec == nil || rec["journal_sha256"] != hex.EncodeToString(sum[:]) || strings.Contains(rec["journal_sha256"]+rec["tool"], "original") {
		t.Fatalf("the audit record: %v", rec)
	}
	// The receipt and the entry name the same call.
	var found bool
	for _, r := range rg.receipts() {
		if r.Tool == "files.write" && hex.EncodeToString(r.Args[:]) == e.Args && r.At.Equal(e.At) {
			found = true
		}
	}
	if !found {
		t.Fatal("no receipt matches the journal entry")
	}
}

// A capture that cannot be made leaves the call with no undo: degraded,
// and said why.
func TestAFailedCaptureDegradesTheCall(t *testing.T) {
	rg := inverseRig(t)
	rg.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"files.write","arguments":{"path":"new.txt","content":"x"}}}`)
	rg.next()
	rg.p.rec.flush()
	es := journal(t, rg.root)
	if len(es) != 1 || es[0].Posture != inverse.Irreversible || len(es[0].Undo) != 0 ||
		!strings.Contains(strings.Join(es[0].Why, " "), "capture prior") {
		t.Fatalf("%+v", es)
	}
}

// No agent request can take one of the proxy's own ids.
func TestAnAgentCannotUseTheProxysOwnIDs(t *testing.T) {
	rg := inverseRig(t)
	id := strings.TrimSuffix(rg.p.inverses.prefix, "-") + "-1"
	rg.send(`{"jsonrpc":"2.0","id":"` + id + `","method":"tools/call","params":{"name":"x.read","arguments":{}}}`)
	if _, msg, _ := errorOf(t, rg.next()); !strings.Contains(msg, "still waiting") {
		t.Fatalf("%s", msg)
	}
	rg.send(`{"jsonrpc":"2.0","id":"` + id + `","method":"ping"}`)
	if _, msg, _ := errorOf(t, rg.next()); !strings.Contains(msg, "still waiting") {
		t.Fatalf("%s", msg)
	}
}

// The plan's demonstration for an MCP server: a write through the proxy,
// then a recall that runs its undo on the server, from --server, and a
// certificate that counts the call as put back. A second recall runs
// nothing again.
func TestRecallRunsAnMCPCallsUndo(t *testing.T) {
	rg := inverseRig(t)
	rg.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"files.write","arguments":{"path":"a.txt","content":"the agent's"}}}`)
	rg.next()
	rg.p.rec.flush()

	key, pub := signingFiles(t)
	k, _ := pack.LoadKey(key)
	pack.WritePublicKey(pub, k.PublicKey())
	asAdmin(t, rg.root)
	buf := jsonOut(t)
	if err := cmdRecall(rg.root, []string{"agent-7"}); err != nil {
		t.Fatal(err)
	}
	var plan recall.Plan
	json.Unmarshal(buf.Bytes(), &plan)
	if len(plan.Undo) != 1 || plan.Undo[0].Kind != "inverse" || plan.Undo[0].Root != "https://mcp.test/" {
		t.Fatalf("the plan: %+v", plan.Undo)
	}

	// Without a server to reach, the undo is planned and not run, and said.
	cert := filepath.Join(t.TempDir(), "recall.json")
	buf.Reset()
	if err := cmdRecall(rg.root, []string{"agent-7", "--execute", "--why", "test", "--key", key,
		"--issuer", "https://aertun.test", "--out", cert}); err != nil {
		t.Fatal(err)
	}
	var c recall.Certificate
	json.Unmarshal(buf.Bytes(), &c)
	if c.Undo[0].Done || !strings.Contains(strings.Join(c.Undo[0].Problems, " "), "--server") || c.Standing() != 1 {
		t.Fatalf("with no server: %+v", c)
	}

	// With one: the server is started, and the file is put back on it.
	files := t.TempDir()
	t.Setenv("PROXY_TEST_SERVER", "1")
	t.Setenv("PROXY_TEST_FILES", files)
	self, _ := os.Executable()
	cert2 := filepath.Join(t.TempDir(), "recall2.json")
	buf.Reset()
	if err := cmdRecall(rg.root, []string{"agent-7", "--execute", "--why", "test", "--key", key,
		"--issuer", "https://aertun.test", "--out", cert2, "--server", "https://mcp.test/=" + self + " -test.run=^$"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(files, "a.txt")); string(b) != "original" {
		t.Fatalf("the server holds %q", b)
	}
	b, _ := os.ReadFile(cert2)
	pk, _ := pack.LoadPublicKey(pub)
	vc, err := recall.Verify(b, pk)
	if err != nil {
		t.Fatal(err)
	}
	if !vc.Undo[0].Done || vc.Standing() != 0 || !strings.Contains(vc.Actions[0].Why, "undone by files.write") {
		t.Fatalf("the certificate: %+v", vc)
	}
	// A third recall runs no undo again.
	os.Remove(filepath.Join(files, "a.txt"))
	buf.Reset()
	if err := cmdRecall(rg.root, []string{"agent-7", "--execute", "--why", "again", "--key", key,
		"--issuer", "https://aertun.test", "--out", filepath.Join(t.TempDir(), "r3.json"),
		"--server", "https://mcp.test/=" + self + " -test.run=^$"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(files, "a.txt")); err == nil {
		t.Fatal("an undo already run was run again")
	}
}

// A drill proves the undo on a canary server and signs it; a recall says
// so of each undo it would run, and runs none whose last drill failed.
func TestADrillIsSignedAndARecallConsultsIt(t *testing.T) {
	rg := inverseRig(t)
	rg.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"files.write","arguments":{"path":"a.txt","content":"the agent's"}}}`)
	rg.next()
	rg.p.rec.flush()
	specAt := filepath.Join(t.TempDir(), "inverses.json")
	os.WriteFile(specAt, []byte(filesInverses), 0o644)
	key, pub := signingFiles(t)
	k, _ := pack.LoadKey(key)
	pack.WritePublicKey(pub, k.PublicKey())
	asAdmin(t, rg.root)
	buf := jsonOut(t)

	t.Setenv("PROXY_TEST_SERVER", "1")
	t.Setenv("PROXY_TEST_FILES", t.TempDir())
	self, _ := os.Executable()
	att := filepath.Join(t.TempDir(), "drill.json")
	if err := cmdDrill(rg.root, []string{"files.write", "--inverses", specAt, "--server", self + " -test.run=^$",
		"--args", `{"path":"a.txt","content":"drilled"}`, "--key", key, "--issuer", "https://aertun.test", "--out", att}); err != nil {
		t.Fatal(err)
	}
	if err := cmdDrill("", []string{"verify", att, "--public-key", pub}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(att)
	pk, _ := pack.LoadPublicKey(pub)
	a, err := inverse.VerifyDrill(b, pk)
	if err != nil || a.Result != inverse.DrillPass || a.Server != "fake 1" {
		t.Fatalf("%+v %v", a, err)
	}
	// A canary the call does not change proves nothing, and fails the command.
	if err := cmdDrill(rg.root, []string{"files.write", "--inverses", specAt, "--server", self + " -test.run=^$",
		"--args", `{"path":"a.txt","content":"original"}`, "--key", key, "--issuer", "https://aertun.test",
		"--out", filepath.Join(t.TempDir(), "noop.json")}); err == nil || !strings.Contains(err.Error(), "changed nothing") {
		t.Fatalf("a no-op drill: %v", err)
	}

	buf.Reset()
	if err := cmdRecall(rg.root, []string{"agent-7"}); err != nil {
		t.Fatal(err)
	}
	var plan recall.Plan
	json.Unmarshal(buf.Bytes(), &plan)
	if len(plan.Undo) != 1 || !strings.Contains(plan.Actions[0].Why, "drilled ") {
		t.Fatalf("after a passing drill: %+v", plan)
	}

	// A drill of the same spec that failed since: the undo is not run.
	if err := recordE(rg.root, audit.Record{Action: "drill.done", Resource: a.Target, Outcome: audit.Success,
		Principal: "dana@acme.example", Kind: audit.KindHuman, Detail: map[string]string{"target": a.Target, "tool": a.Tool,
			"spec_sha256": a.Spec, "result": inverse.DrillFail, "fresh_until": a.FreshUntil.Format(time.RFC3339)}}); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := cmdRecall(rg.root, []string{"agent-7"}); err != nil {
		t.Fatal(err)
	}
	plan = recall.Plan{}
	json.Unmarshal(buf.Bytes(), &plan)
	if len(plan.Undo) != 0 || plan.Actions[0].Covered || !strings.Contains(plan.Actions[0].Why, "failed") {
		t.Fatalf("after a failed drill: %+v", plan)
	}
}

// The policy sees each call's posture as the spec declares it, and a tool
// nothing declares as unknown, so an irreversibility budget can hold it.
func TestThePolicySeesTheDeclaredPosture(t *testing.T) {
	rg := inverseRig(t)
	if got := rg.p.posture("files.write"); got != "reversible" {
		t.Fatalf("files.write: %s", got)
	}
	if got := rg.p.posture("mail.send"); got != "unknown" {
		t.Fatalf("an undeclared tool: %s", got)
	}
	plain := newProxyRig(t)
	if got := plain.p.posture("files.write"); got != "unknown" {
		t.Fatalf("with no spec: %s", got)
	}
}
