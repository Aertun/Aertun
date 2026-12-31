// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/atomicfile"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// listing is every path under root and what it holds, for comparing a
// tree before and after.
func listing(t *testing.T, root string) string {
	t.Helper()
	var out []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(root, p)
		info, _ := d.Info()
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			l, _ := os.Readlink(p)
			out = append(out, rel+" -> "+l)
		case d.IsDir():
			out = append(out, rel+"/")
		default:
			out = append(out, rel+" "+info.Mode().Perm().String()+" "+read(t, p))
		}
		return nil
	})
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func newStore(t *testing.T, keep ...string) *Store {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "guard"), keep...)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// A tree snapshot puts back what was clobbered and deleted, removes what
// was made since, and keeps the git-ignored files git would not have.
func TestATreeSnapshotUndoesClobberingDeletionAndCreation(t *testing.T) {
	root := project(t)
	write(t, filepath.Join(root, "app.py"), "original\n")
	write(t, filepath.Join(root, "config.ini"), "keep me\n")
	write(t, filepath.Join(root, ".env"), "TOKEN=abc\n")
	write(t, filepath.Join(root, ".gitignore"), ".env\n")
	write(t, filepath.Join(root, "src", "deep", "x.go"), "package x\n")
	os.Chmod(filepath.Join(root, "app.py"), 0o755)
	os.Symlink("app.py", filepath.Join(root, "link"))
	write(t, filepath.Join(root, "node_modules", "dep.js"), "dep\n")
	before := listing(t, root)

	st := newStore(t)
	s, err := st.TakeTree(root, "")
	if err != nil || s.Kind != "tree" || s.Count != 5 {
		t.Fatalf("%+v %v", s, err)
	}
	write(t, filepath.Join(root, "app.py"), "clobbered\n")
	os.Chmod(filepath.Join(root, "app.py"), 0o600)
	os.Remove(filepath.Join(root, "config.ini"))
	write(t, filepath.Join(root, ".env"), "TOKEN=changed\n")
	write(t, filepath.Join(root, "stray.log"), "junk\n")
	write(t, filepath.Join(root, "made", "since", "y"), "y\n")
	os.RemoveAll(filepath.Join(root, "src", "deep"))
	os.Remove(filepath.Join(root, "link"))
	write(t, filepath.Join(root, "node_modules", "dep.js"), "changed dep\n")

	dry, err := st.Restore(s, true)
	if err != nil || dry.Restored == 0 || dry.Removed != 2 {
		t.Fatalf("dry run: %+v %v", dry, err)
	}
	if read(t, filepath.Join(root, "app.py")) != "clobbered\n" {
		t.Fatal("a dry run changed the tree")
	}
	res, err := st.Restore(s, false)
	if err != nil || len(res.Problems) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	after := strings.ReplaceAll(listing(t, root), "node_modules/dep.js -rw-r--r-- changed dep\n",
		"node_modules/dep.js -rw-r--r-- dep\n")
	if after != before {
		t.Fatalf("the tree is not what it was:\nbefore\n%s\nafter\n%s", before, after)
	}
	if read(t, filepath.Join(root, "node_modules", "dep.js")) != "changed dep\n" {
		t.Fatal("a regenerable directory was touched")
	}
	// Restoring again finds nothing to do.
	if res, _ := st.Restore(s, false); res.Restored != 0 || res.Removed != 0 {
		t.Fatalf("a second restore: %+v", res)
	}
}

// A file kept by its path goes back, and one that was not there is
// removed again.
func TestAFilesSnapshotRestoresAndRemoves(t *testing.T) {
	root := project(t)
	existing, created := filepath.Join(root, "a.txt"), filepath.Join(root, "new.txt")
	write(t, existing, "before\n")
	st := newStore(t)
	s, err := st.TakeFiles([]string{existing, created}, root, "")
	if err != nil || s.Covers != "2 of 2 named file(s) kept" {
		t.Fatalf("%+v %v", s, err)
	}
	write(t, existing, "after\n")
	write(t, created, "new file\n")
	res, err := st.Restore(s, false)
	if err != nil || res.Restored != 1 || res.Removed != 1 || len(res.Problems) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if read(t, existing) != "before\n" {
		t.Fatal("not restored")
	}
	if _, err := os.Lstat(created); err == nil {
		t.Fatal("a file that was not there is still there")
	}
}

// An agent that leaves a link where a file or a directory was cannot make
// a restore write through it.
func TestARestoreDoesNotFollowALinkTheAgentLeft(t *testing.T) {
	root, elsewhere := project(t), t.TempDir()
	victim := filepath.Join(elsewhere, "bashrc")
	write(t, victim, "the user's own\n")
	write(t, filepath.Join(root, "a.txt"), "a\n")
	write(t, filepath.Join(root, "src", "x.go"), "x\n")
	write(t, filepath.Join(elsewhere, "keep", "precious"), "precious\n")
	st := newStore(t)
	files, err := st.TakeFiles([]string{filepath.Join(root, "a.txt")}, root, "")
	if err != nil {
		t.Fatal(err)
	}
	tree, err := st.TakeTree(root, "")
	if err != nil {
		t.Fatal(err)
	}
	// The file becomes a link to the user's file; the directory a link to
	// a directory of the user's.
	os.Remove(filepath.Join(root, "a.txt"))
	if err := os.Symlink(victim, filepath.Join(root, "a.txt")); err != nil {
		t.Skip(err)
	}
	os.RemoveAll(filepath.Join(root, "src"))
	os.Symlink(filepath.Join(elsewhere, "keep"), filepath.Join(root, "src"))

	if res, err := st.Restore(files, false); err != nil || res.Restored != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if res, err := st.Restore(tree, false); err != nil || len(res.Problems) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if read(t, victim) != "the user's own\n" || read(t, filepath.Join(elsewhere, "keep", "precious")) != "precious\n" {
		t.Fatal("a restore wrote through, or removed through, a link")
	}
	if info, _ := os.Lstat(filepath.Join(root, "a.txt")); !info.Mode().IsRegular() || read(t, filepath.Join(root, "a.txt")) != "a\n" {
		t.Fatal("the file is not back")
	}
	if info, _ := os.Lstat(filepath.Join(root, "src")); !info.IsDir() || read(t, filepath.Join(root, "src", "x.go")) != "x\n" {
		t.Fatal("the directory is not back")
	}
}

// A file kept by its path is not restored once its directory resolves
// somewhere else; a tree is not restored through a root that does.
func TestARestoreRefusesADirectoryThatMoved(t *testing.T) {
	root, elsewhere := project(t), t.TempDir()
	write(t, filepath.Join(root, "src", "a.txt"), "a\n")
	st := newStore(t)
	s, _ := st.TakeFiles([]string{filepath.Join(root, "src", "a.txt")}, root, "")
	os.RemoveAll(filepath.Join(root, "src"))
	if err := os.Symlink(elsewhere, filepath.Join(root, "src")); err != nil {
		t.Skip(err)
	}
	res, _ := st.Restore(s, false)
	if res.Restored != 0 || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "now resolves") {
		t.Fatalf("%+v", res)
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "a.txt")); err == nil {
		t.Fatal("written through the moved directory")
	}

	proj := filepath.Join(t.TempDir(), "proj")
	write(t, filepath.Join(proj, "f"), "f\n")
	tree, _ := st.TakeTree(proj, "")
	os.RemoveAll(proj)
	os.Symlink(elsewhere, proj)
	if _, err := st.Restore(tree, false); err == nil || !strings.Contains(err.Error(), "now resolves") {
		t.Fatalf("a tree restored through a moved root: %v", err)
	}
}

// The deployment's own records beside the project are never snapshotted
// and never rolled back.
func TestTheStoreAndTheRecordsAreLeftAlone(t *testing.T) {
	root := project(t)
	records := filepath.Join(root, ".aertun")
	write(t, filepath.Join(records, "audit.jsonl"), "1\n")
	write(t, filepath.Join(root, "a"), "a\n")
	st, err := OpenStore(filepath.Join(records, "guard"), records)
	if err != nil {
		t.Fatal(err)
	}
	s, err := st.TakeTree(root, "")
	if err != nil || s.Count != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	write(t, filepath.Join(records, "audit.jsonl"), "1\n2\n")
	if _, err := st.Restore(s, false); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(records, "audit.jsonl")) != "1\n2\n" {
		t.Fatal("the undo rolled back the audit log")
	}
	if _, err := st.Load(s.ID); err != nil {
		t.Fatalf("the undo removed its own snapshot: %v", err)
	}
}

func TestBroadAndOversizedTreesAreRefusedAndSaySo(t *testing.T) {
	st := newStore(t)
	for _, root := range []string{"/", "/tmp", "/usr"} {
		if s, err := st.TakeTree(root, ""); err != nil || s.Kind != "none" || !strings.Contains(s.Covers, "too broad") {
			t.Errorf("%s: %+v %v", root, s, err)
		}
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	if s, _ := st.TakeTree(home, ""); s.Kind != "none" || !strings.Contains(s.Covers, "home directory") {
		t.Errorf("the home directory: %+v", s)
	}
	root := project(t)
	for i := 0; i < 6; i++ {
		write(t, filepath.Join(root, "f"+string(rune('a'+i))), "x\n")
	}
	treeFileCap = 5
	t.Cleanup(func() { treeFileCap = MaxTreeFiles })
	s, err := st.TakeTree(root, "")
	if err != nil || s.Kind != "none" || !strings.Contains(s.Covers, "more than 5 files") || s.Restorable() {
		t.Fatalf("%+v %v", s, err)
	}
}

// A second snapshot of an unchanged tree adds no object, and one change
// adds only the file and the directories above it.
func TestRepeatedSnapshotsShareTheirObjects(t *testing.T) {
	root := project(t)
	write(t, filepath.Join(root, "a", "b", "c.txt"), "c\n")
	write(t, filepath.Join(root, "z", "big.txt"), strings.Repeat("z", 1000))
	st := newStore(t)
	count := func() int {
		n := 0
		filepath.WalkDir(filepath.Join(st.dir, "objects"), func(_ string, d fs.DirEntry, _ error) error {
			if !d.IsDir() {
				n++
			}
			return nil
		})
		return n
	}
	st.TakeTree(root, "")
	first := count()
	st.TakeTree(root, "")
	if count() != first {
		t.Fatalf("an unchanged tree added %d objects", count()-first)
	}
	write(t, filepath.Join(root, "a", "b", "c.txt"), "changed\n")
	st.TakeTree(root, "")
	// The new blob, and new trees for a/b, a and the root.
	if got := count() - first; got != 4 {
		t.Fatalf("one change added %d objects, want 4", got)
	}
}

func TestLoadAndPrune(t *testing.T) {
	root := project(t)
	write(t, filepath.Join(root, "a"), "a\n")
	st := newStore(t)
	old, _ := st.TakeTree(root, "")
	write(t, filepath.Join(root, "a"), "b\n")
	st.now = func() time.Time { return time.Now().Add(Retention + time.Hour) }
	recent, _ := st.TakeTree(root, "")
	if got, err := st.Load(recent.ID[:20]); err != nil || got.ID != recent.ID {
		t.Fatalf("by prefix: %v %v", got, err)
	}
	// "2" begins both ids, so it names neither.
	for _, bad := range []string{"", "../x", "2", "nope"} {
		if _, err := st.Load(bad); err == nil {
			t.Errorf("%q loaded", bad)
		}
	}
	// Two days on, the old snapshot is gone and its blob too; the recent
	// one still restores.
	st.now = func() time.Time { return time.Now().Add(Retention + 48*time.Hour) }
	if n, err := st.Prune(); err != nil || n != 1 {
		t.Fatalf("pruned %d: %v", n, err)
	}
	if _, err := st.Load(old.ID); err == nil {
		t.Fatal("an old snapshot outlived its retention")
	}
	write(t, filepath.Join(root, "a"), "c\n")
	st.now = time.Now
	if _, err := st.Restore(recent, false); err != nil || read(t, filepath.Join(root, "a")) != "b\n" {
		t.Fatalf("the recent snapshot after pruning: %v", err)
	}
}

// An object that does not match its digest is not written back.
func TestATamperedObjectIsNotRestored(t *testing.T) {
	root := project(t)
	f := filepath.Join(root, "a")
	write(t, f, "a\n")
	st := newStore(t)
	s, _ := st.TakeFiles([]string{f}, root, "")
	os.WriteFile(st.objectPath(s.Files[0].Blob), []byte("evil\n"), 0o600)
	write(t, f, "b\n")
	res, _ := st.Restore(s, false)
	if res.Restored != 0 || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "does not match") || read(t, f) != "b\n" {
		t.Fatalf("%+v", res)
	}
}

// A record claiming a root too broad, or the deployment's own records, is
// not restored, whatever its tree says: an agent that could write the
// newest record could otherwise have an undo empty the home directory.
func TestARestoreRefusesARootItWouldNeverHaveTaken(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	write(t, filepath.Join(home, "precious"), "keep\n")
	records := filepath.Join(home, ".aertun")
	st, err := OpenStore(filepath.Join(records, "guard"), records)
	if err != nil {
		t.Fatal(err)
	}
	empty, _ := st.putBytes([]byte("[]"))
	for _, root := range []string{resolvePath(home), resolvePath(records)} {
		forged := &Snapshot{ID: newID(), Kind: "tree", Root: root, Tree: empty, At: time.Now()}
		if err := st.save(forged); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Restore(forged, false); err == nil || !strings.Contains(err.Error(), "not restored") {
			t.Fatalf("%s: %v", root, err)
		}
	}
	if read(t, filepath.Join(home, "precious")) != "keep\n" {
		t.Fatal("the home directory was emptied")
	}
	// Nor is anything in the records taken or put back by its path.
	audit := filepath.Join(records, "audit.jsonl")
	write(t, audit, "1\n")
	if s, _ := st.TakeTree(records, ""); s.Kind != "none" || !strings.Contains(s.Covers, "own records") {
		t.Fatalf("%+v", s)
	}
	s, _ := st.TakeFiles([]string{audit}, home, "")
	write(t, audit, "1\n2\n")
	st.Restore(s, false)
	if s.Complete() || read(t, audit) != "1\n2\n" {
		t.Fatalf("the audit log was rolled back: %+v", s.Files)
	}
}

// A socket, pipe or device was never recorded, so a restore leaves it.
func TestARestoreLeavesWhatItNeverRecorded(t *testing.T) {
	root := project(t)
	write(t, filepath.Join(root, "a"), "a\n")
	fifo := filepath.Join(root, "pipe")
	if err := mkfifo(fifo); err != nil {
		t.Skip(err)
	}
	st := newStore(t)
	s, _ := st.TakeTree(root, "")
	write(t, filepath.Join(root, "a"), "b\n")
	if _, err := st.Restore(s, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(fifo); err != nil {
		t.Fatal("the pipe was removed")
	}
}

// Past the store's bound, the oldest snapshots go first, and the newest
// still restores.
func TestTheStoreKeepsToItsBound(t *testing.T) {
	root := project(t)
	st := newStore(t)
	var snaps []*Snapshot
	for i := 0; i < 4; i++ {
		write(t, filepath.Join(root, "f"), strings.Repeat(string(rune('a'+i)), 4096))
		s, _ := st.TakeTree(root, "")
		snaps = append(snaps, s)
		time.Sleep(10 * time.Millisecond)
	}
	storeByteCap = 9000 // room for about two versions of f
	t.Cleanup(func() { storeByteCap = MaxStore })
	n, err := st.Prune()
	if err != nil || n < 2 {
		t.Fatalf("pruned %d: %v", n, err)
	}
	if _, err := st.Load(snaps[0].ID); err == nil {
		t.Fatal("the oldest outlived the bound")
	}
	write(t, filepath.Join(root, "f"), "now\n")
	if _, err := st.Restore(snaps[3], false); err != nil || read(t, filepath.Join(root, "f")) != strings.Repeat("d", 4096) {
		t.Fatalf("the newest after pruning: %v", err)
	}
}

// A held lock is waited for a bounded time, then the store is busy: a
// hook must not wait out its own timeout and let a call go unasked.
func TestABusyStoreSaysSo(t *testing.T) {
	root := project(t)
	st := newStore(t)
	unlock, err := atomicfile.Lock(filepath.Join(st.dir, "store.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	lockWait = 100 * time.Millisecond
	t.Cleanup(func() { lockWait = 3 * time.Second })
	start := time.Now()
	if _, err := st.TakeTree(root, ""); !errors.Is(err, ErrBusy) {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("waited past the bound")
	}
	st.PruneDaily() // returns at once while the lock is held
}

// Under a hold, the store's own operations do not wait on themselves.
func TestAHoldCoversARunOfOperations(t *testing.T) {
	root := project(t)
	write(t, filepath.Join(root, "a"), "a\n")
	st := newStore(t)
	s, _ := st.TakeTree(root, "")
	release, err := st.Hold()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.TakeTree(root, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Restore(s, false); err != nil {
		t.Fatal(err)
	}
	release()
}
