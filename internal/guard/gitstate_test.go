// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aertun/aertun/internal/gittest"
)

// gitRepo is a real repository with two commits on main and a branch.
func gitRepo(t *testing.T) (root string, git func(args ...string) string) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "proj")
	git = gittest.Repo(t, root)
	git("branch", "feature")
	return root, git
}

// worktree is every path under root and what it holds, .git left out:
// a restore leaves git's objects as they are.
func worktree(t *testing.T, root string) string {
	t.Helper()
	var out []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			out = append(out, rel+"/")
		} else {
			out = append(out, rel+" "+read(t, p))
		}
		return nil
	})
	return strings.Join(out, "\n")
}

// The state of the repository, as git reports it.
func gitView(git func(args ...string) string) string {
	return strings.Join([]string{git("rev-parse", "HEAD"), git("symbolic-ref", "HEAD"),
		git("for-each-ref", "--format=%(refname) %(objectname)"), git("status", "--porcelain"),
		git("stash", "list")}, "\n")
}

// A reset, a commit, a deleted branch, a new one and a stash dropped, all
// put back by one restore: the tree and git's pointers as they were.
func TestATreeSnapshotPutsBackGitsPointers(t *testing.T) {
	root, git := gitRepo(t)
	write(t, filepath.Join(root, "wip.txt"), "stashed\n")
	git("add", "wip.txt")
	git("stash", "push", "-q")
	before, files := gitView(git), worktree(t, root)
	st := newStore(t)
	snap, err := st.TakeTreeForGit(root, "")
	if err != nil || snap.Git == nil || !snap.Complete() || !strings.Contains(snap.Covers, "git's refs") {
		t.Fatalf("%+v %v", snap, err)
	}
	git("reset", "-q", "--hard", "HEAD~1")
	write(t, filepath.Join(root, "new.py"), "x\n")
	git("add", "-A")
	git("commit", "-qm", "the agent's")
	git("branch", "-D", "-q", "feature")
	git("checkout", "-qb", "agent-branch")
	git("stash", "drop", "-q")
	if gitView(git) == before {
		t.Fatal("the agent changed nothing")
	}
	res, err := st.Restore(snap, false)
	if err != nil || len(res.Problems) > 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if got := gitView(git); got != before {
		t.Fatalf("git's state is not back:\nbefore\n%s\nafter\n%s", before, got)
	}
	if got := worktree(t, root); got != files {
		t.Fatalf("the tree is not back:\n%s\n%s", files, got)
	}
	git("fsck", "--no-progress")
}

// Commits gone from the repository are not pointed at again, and git at
// work is not written under.
func TestGitsPointersAreNotPutBackToWhatIsGone(t *testing.T) {
	root, git := gitRepo(t)
	st := newStore(t)
	snap, _ := st.TakeTreeForGit(root, "")
	head := git("rev-parse", "HEAD")
	git("reset", "-q", "--hard", "HEAD~1")
	git("branch", "-D", "-q", "feature")
	git("reflog", "expire", "--expire=now", "--all")
	git("gc", "-q", "--prune=now")
	res, _ := st.Restore(snap, false)
	if len(res.Problems) != 1 || !strings.Contains(res.Problems[0], head) {
		t.Fatalf("a pruned commit: %+v", res)
	}
	if git("rev-parse", "HEAD") == head {
		t.Fatal("HEAD was pointed at a commit the repository no longer has")
	}

	root, git = gitRepo(t)
	snap, _ = st.TakeTreeForGit(root, "")
	git("gc", "-q") // the commits now live in a pack: still found
	git("reset", "-q", "--hard", "HEAD~1")
	write(t, filepath.Join(root, ".git", "index.lock"), "")
	if res, _ := st.Restore(snap, false); len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "at work") {
		t.Fatalf("a lock: %+v", res)
	}
	os.Remove(filepath.Join(root, ".git", "index.lock"))
	if res, _ := st.Restore(snap, false); len(res.Problems) != 0 {
		t.Fatalf("after the lock went: %+v", res)
	}
	git("fsck", "--no-progress")
}

// A worktree's .git is a file: its state is kept elsewhere, the snapshot
// says so, and a call that changes it is not wholly held.
func TestALinkedWorktreesStateIsNotClaimed(t *testing.T) {
	root, git := gitRepo(t)
	wt := filepath.Join(filepath.Dir(root), "wt")
	git("worktree", "add", "-q", wt, "feature")
	st := newStore(t)
	snap, err := st.TakeTreeForGit(wt, "")
	if err != nil || snap.Git != nil || !strings.Contains(snap.GitSkipped, "worktree") || snap.Complete() {
		t.Fatalf("%+v %v", snap, err)
	}
	if plain, _ := st.TakeTree(wt, ""); !plain.Complete() {
		t.Fatal("a call that does not touch git was refused for git's sake")
	}
	// No repository at all: nothing of git's to hold.
	bare := filepath.Join(t.TempDir(), "plain")
	write(t, filepath.Join(bare, "a.txt"), "a")
	if s, _ := st.TakeTreeForGit(bare, ""); !s.Complete() || s.Git != nil {
		t.Fatalf("a directory with no repository: %+v", s)
	}
}

// A snapshot record naming a path under .git it never keeps is refused.
func TestARecordNamingAnotherGitPathIsRefused(t *testing.T) {
	for _, p := range []string{"hooks/pre-commit", "../x", "refs/../hooks/x", "/etc/passwd", "objects/ab/cd", "refs/heads/main"} {
		if got := validGitPath(p); got != (p == "refs/heads/main") {
			t.Errorf("%s: %v", p, got)
		}
	}
}

func TestTheClassifierMarksGitStateChanges(t *testing.T) {
	root := project(t)
	os.MkdirAll(filepath.Join(root, "vendor", "lib", ".git"), 0o755)
	for c, want := range map[string]bool{"git commit -m x": true, "git reset --hard HEAD~1": true,
		"git checkout -b x": true, "git status": false, "git log": false, "make": false} {
		if v := Classify(c, root); v.Git != want {
			t.Errorf("%q: git %v", c, v.Git)
		}
	}
	for _, c := range []string{"git -C vendor/lib commit -m x", "git -c user.name=x -C vendor/lib reset --hard",
		"cd vendor/lib && git commit -m x", "git --git-dir=other/.git commit -m x"} {
		if v := Classify(c, root); v.Reach < Unknown {
			t.Errorf("%q: %v; another repository's state is not held", c, v.Reach)
		}
	}
	if v := Classify("git commit -m x", root); v.Reach != Local {
		t.Errorf("a commit at the root: %v", v.Reach)
	}
}
