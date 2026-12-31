// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package reversibility

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/inverse"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/proof"
)

// registryDir holds the shipped filesystem spec and policy, and a drill
// attestation of the spec's write_file.
func registryDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for src, dst := range map[string]string{
		"../../integrations/mcp-proxy/filesystem-inverses.json": "specs/filesystem.json",
		"../../integrations/mcp-proxy/support-agent.json":       "policies/support-agent.json",
	} {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(filepath.Dir(filepath.Join(dir, dst)), 0o755)
		os.WriteFile(filepath.Join(dir, dst), b, 0o644)
	}
	k, _ := pack.GenerateKey()
	spec, _ := inverse.Parse(mustRead(t, filepath.Join(dir, "specs/filesystem.json")))
	a, err := inverse.SealDrill(inverse.Attestation{At: time.Now().UTC(), FreshUntil: time.Now().Add(time.Hour).UTC(),
		By: "dana", Issuer: "https://aertun.test", Target: spec.Target, Tool: "write_file",
		Spec: spec.Tools["write_file"].Digest(), Posture: inverse.Compensable,
		DrillResult: inverse.DrillResult{Result: inverse.DrillPass, Why: "x", StepsRun: 1}}, k)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "drills"), 0o755)
	os.WriteFile(filepath.Join(dir, "drills", "write_file.json"), a, 0o644)
	return dir
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAnIndexNamesEachFileByItsKindAndDigest(t *testing.T) {
	dir := registryDir(t)
	idx, err := Build(dir, "https://registry.example/aertun", "https://registry.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, e := range idx.Entries {
		kinds[e.Path] = e.Kind
	}
	if kinds["specs/filesystem.json"] != KindInverse || kinds["drills/write_file.json"] != KindDrill ||
		kinds["policies/support-agent.json"] != KindPolicy {
		t.Fatalf("%v", kinds)
	}
	k, _ := pack.GenerateKey()
	b, err := Seal(idx, k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(b, k.PublicKey())
	if err != nil || len(got.Entries) != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	if p := Check(got, dir); len(p) != 0 {
		t.Fatalf("%v", p)
	}
	// A file changed since the registry signed it is named.
	os.WriteFile(filepath.Join(dir, "policies", "support-agent.json"),
		[]byte(`{"name":"support-agent","default_effect":"allow","rules":[]}`), 0o644)
	if p := Check(got, dir); len(p) != 1 || !strings.Contains(p[0], "not the file the registry signed") {
		t.Fatalf("%v", p)
	}
	other, _ := pack.GenerateKey()
	if _, err := Verify(b, other.PublicKey()); err == nil {
		t.Fatal("verified under another key")
	}
}

// An index naming a path out of the registry, or a kind it does not
// know, is refused, though signed.
func TestAnIndexNamingAStepOutIsRefused(t *testing.T) {
	k, _ := pack.GenerateKey()
	for _, e := range []Entry{{Kind: KindInverse, Path: "../etc/x.json", SHA256: "00"},
		{Kind: KindInverse, Path: "/abs.json", SHA256: "00"}, {Kind: KindInverse, Path: ".hidden/x.json", SHA256: "00"},
		{Kind: "binary", Path: "x.json", SHA256: "00"}} {
		b, err := proof.SealFile(Format, Format, PredicateType, "registry:r", Index{Format: Format, Name: "r",
			At: time.Now().UTC(), Issuer: "https://r.test", Entries: []Entry{e}}, k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(b, k.PublicKey()); err == nil {
			t.Errorf("%+v was accepted", e)
		}
	}
}
