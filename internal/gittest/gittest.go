// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

// Package gittest runs the git on PATH for tests, cut off from the
// machine's own git configuration and hooks. Tests only: nothing else
// here runs git.
package gittest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Git returns a function that runs git in dir and returns its output, the
// test skipped when git is not installed.
func Git(t *testing.T, dir string) func(args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	return func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.test",
			"-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", "-c", "core.hooksPath=/dev/null"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, b)
		}
		return strings.TrimSpace(string(b))
	}
}

// Repo makes a repository in dir with two commits on main, app.py at v1
// then v2, and returns its git.
func Repo(t *testing.T, dir string) func(args ...string) string {
	t.Helper()
	git := Git(t, dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	git("init", "-q")
	for i, v := range []string{"v1\n", "v2\n"} {
		if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "-A")
		git("commit", "-qm", []string{"one", "two"}[i])
	}
	return git
}
