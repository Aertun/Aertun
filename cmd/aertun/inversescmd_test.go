// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aertun/aertun/internal/inverse"
	"github.com/aertun/aertun/internal/pack"
)

// A registry indexed, verified with its files, and installed into the
// store, the installed spec one the proxy can read; a file changed since
// the index was signed stops the install before anything is written.
func TestARegistryIsIndexedVerifiedAndInstalled(t *testing.T) {
	root, _, _ := hookSite(t)
	asAdmin(t, root)
	jsonOut(t)
	reg := t.TempDir()
	os.MkdirAll(filepath.Join(reg, "specs"), 0o755)
	b, _ := os.ReadFile(filepath.Join("..", "..", "integrations", "mcp-proxy", "filesystem-inverses.json"))
	os.WriteFile(filepath.Join(reg, "specs", "filesystem.json"), b, 0o644)
	p, _ := os.ReadFile(filepath.Join("..", "..", "integrations", "mcp-proxy", "support-agent.json"))
	os.WriteFile(filepath.Join(reg, "support-agent.json"), p, 0o644)
	key, pub := signingFiles(t)
	k, _ := pack.LoadKey(key)
	pack.WritePublicKey(pub, k.PublicKey())
	index := filepath.Join(t.TempDir(), "index.json")
	if err := cmdInverses(root, []string{"index", reg, "--name", "https://registry.test/aertun", "--key", key,
		"--issuer", "https://registry.test", "--out", index}); err != nil {
		t.Fatal(err)
	}
	if err := cmdInverses("", []string{"verify", index, "--public-key", pub, "--dir", reg}); err != nil {
		t.Fatal(err)
	}
	if err := cmdInverses(root, []string{"install", index, "--public-key", pub, "--dir", reg}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(registryDir(root), "specs", "filesystem.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inverse.Parse(got); err != nil {
		t.Fatal(err)
	}
	if len(guardRecords(t, root, "inverses.install")) != 1 {
		t.Fatal("the install is not in the audit log")
	}
	// Changed since it was signed: verify names it, install refuses.
	os.WriteFile(filepath.Join(reg, "specs", "filesystem.json"), []byte(strings.Replace(string(b),
		`"posture": "reversible"`, `"posture": "idempotent"`, 1)), 0o644)
	if err := cmdInverses("", []string{"verify", index, "--public-key", pub, "--dir", reg}); err == nil {
		t.Fatal("a changed file verified")
	}
	other := t.TempDir()
	if err := cmdInverses(other, []string{"install", index, "--public-key", pub, "--dir", reg}); err == nil ||
		!strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("%v", err)
	}
}
