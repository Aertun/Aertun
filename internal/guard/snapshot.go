// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package guard

// Snapshots: a restorable copy of what a tool call may change, taken
// before it runs.
//
// irredux kept them as git objects, written by `git add` into a temporary
// index. Running git there runs whatever clean filter the repository's
// .gitattributes names, and its configuration is a file an agent may edit
// without being asked, so the next snapshot would run the agent's command
// with no prompt. These are kept by this program instead: no subprocess,
// nothing in the tree consulted but its files.
//
// The layout is git's, without git. Every file's content is a blob named
// by its SHA-256, and every directory a tree object listing its entries,
// itself stored by its digest, so a snapshot of an unchanged directory
// costs nothing new and a snapshot of a large tree costs only what
// changed. A stat cache keeps unchanged files from being read again.
//
// A tree snapshot covers the files under the root except .git and the
// dependency and cache directories a lockfile regenerates (node_modules,
// .venv, target and the like). Unlike irredux's, git-ignored files such as
// .env are covered. A file over MaxFile is listed and left as it is.
// Neither the store nor the deployment's records beside it are ever held
// or touched: rolling back an audit log is not an undo.
//
// Restoring is written against an agent that has had the tree since, or
// still has it:
//   - every write goes through an os.Root opened on the snapshot's root,
//     so no link, planted before the restore or during it, takes a write
//     outside it;
//   - a file goes back by a rename over whatever is at its path, never
//     through a link left there, and a link where a directory was is
//     removed, never followed;
//   - a file kept by its path alone (Write, Edit) is restored only while
//     its directory still resolves where it did;
//   - a root too broad to be a project, or within the deployment's own
//     records, is refused whatever the snapshot says;
//   - every object is checked against its digest before it is written
//     back, and the record itself carries a digest, which the audit log
//     holds, so a record rewritten since can be told.
//
// One lock covers taking, restoring and pruning, so a prune never takes an
// object a snapshot being taken is about to name.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/atomicfile"
)

// Bounds on what one snapshot takes, and on the store.
const (
	MaxFile      = 64 << 20  // a larger file is listed, not copied
	MaxTreeFiles = 20000     // a larger tree is not snapshotted, and that is said
	MaxTreeBytes = 512 << 20 // likewise
	MaxStore     = 2 << 30   // past this, the oldest snapshots go first
	Retention    = 7 * 24 * time.Hour
)

// excludedDirs are never descended into: version control's own store, and
// what a lockfile or a build regenerates.
var excludedDirs = set(".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
	".pytest_cache", ".ruff_cache", ".tox", ".next", ".gradle", "target")

// Bounds, variables so a test can lower them.
var (
	treeFileCap  = MaxTreeFiles
	treeByteCap  = int64(MaxTreeBytes)
	storeByteCap = int64(MaxStore)
)

// Store keeps snapshots in a directory of its own, 0700.
type Store struct {
	dir string
	now func() time.Time
	// kept are directories no snapshot holds and no restore touches, nor
	// anything under them: the store itself, and the deployment's own
	// records beside it.
	kept []string
	held bool // the lock is held for a run of operations (Hold)
}

// OpenStore opens, or makes, the store at dir. Besides dir itself, no
// snapshot holds and no restore touches the directories in keep, or
// anything under them.
func OpenStore(dir string, keep ...string) (*Store, error) {
	for _, d := range []string{dir, filepath.Join(dir, "objects"), filepath.Join(dir, "snapshots"),
		filepath.Join(dir, "cache")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(d, 0o700); err != nil { // made looser by someone else
			return nil, err
		}
	}
	st := &Store{dir: dir, now: time.Now}
	for _, k := range append([]string{dir}, keep...) {
		if abs, err := filepath.Abs(k); err == nil {
			st.kept = append(st.kept, resolvePath(abs))
		}
	}
	return st, nil
}

// isKept reports whether p is a kept directory or under one.
func (st *Store) isKept(p string) bool {
	for _, k := range st.kept {
		if p == k || strings.HasPrefix(p, k+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// lockWait bounds how long the store waits for its lock. A hook must not
// wait out Claude Code's own timeout, which lets the call go ahead unasked;
// past this the snapshot is none, and a call that needed one is asked.
var lockWait = 3 * time.Second

// ErrBusy is the store's answer when another holder kept its lock past
// lockWait.
var ErrBusy = errors.New("the snapshot store is busy")

func (st *Store) lock() (func(), error) {
	if st.held {
		return func() {}, nil
	}
	path := filepath.Join(st.dir, "store.lock")
	deadline := time.Now().Add(lockWait)
	for {
		unlock, err := atomicfile.TryLock(path)
		if !errors.Is(err, atomicfile.ErrHeld) {
			return unlock, err
		}
		if time.Now().After(deadline) {
			return nil, ErrBusy
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// Hold takes the store's lock for a run of operations, which then take it
// no further: an undo checks its record, snapshots the tree as it is and
// restores under one hold, so no prune comes between.
func (st *Store) Hold() (func(), error) {
	unlock, err := st.lock()
	if err != nil {
		return nil, err
	}
	st.held = true
	return func() {
		st.held = false
		unlock()
	}, nil
}

// Snapshot is one restorable record of state before a call.
type Snapshot struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"` // files, tree or none
	Root   string    `json:"root"` // resolved
	At     time.Time `json:"at"`
	Tree   string    `json:"tree,omitempty"`  // tree: the root's tree object
	Files  []File    `json:"files,omitempty"` // files: each file named
	Count  int       `json:"count,omitempty"` // tree: the files covered
	Covers string    `json:"covers"`          // what it holds, in words
	// Summary is what the call was, in words, kept here and not in the
	// audit log: a command's text can carry a credential.
	Summary string `json:"summary,omitempty"`
	// Git is the repository's own state beside a tree: HEAD, the refs and
	// reflogs, the index (gitstate.go). GitSkipped says why it is not held
	// in a repository, and NeedsGit that the call changes it, so that a
	// snapshot without it does not hold all the call may change.
	Git        *GitState `json:"git,omitempty"`
	GitSkipped string    `json:"git_skipped,omitempty"`
	NeedsGit   bool      `json:"needs_git,omitempty"`
	// Digest is the SHA-256 of the record as stored, for holding it to
	// what the audit log recorded of it.
	Digest string `json:"-"`
}

// File is one file a files snapshot keeps by its path.
type File struct {
	Path    string `json:"path"`
	Dir     string `json:"dir"` // where its directory resolved when taken
	Blob    string `json:"blob,omitempty"`
	Mode    uint32 `json:"mode,omitempty"`
	Link    string `json:"link,omitempty"`
	Absent  bool   `json:"absent,omitempty"`  // nothing was there: undoing removes what is
	Skipped string `json:"skipped,omitempty"` // why it was not kept
}

// Restorable reports whether there is anything to restore.
func (s *Snapshot) Restorable() bool { return s.Kind == "files" || s.Kind == "tree" }

// Complete reports whether everything the call may change is held: a
// tree, with git's state when the call changes a repository's, or every
// file named. With no repository at the root there is none above it
// either (ProjectRoot stops at the nearest), so nothing of git's to hold.
func (s *Snapshot) Complete() bool {
	if !s.Restorable() || s.NeedsGit && s.Git == nil && s.GitSkipped != "" {
		return false
	}
	for _, f := range s.Files {
		if f.Skipped != "" {
			return false
		}
	}
	return true
}

// entry is one name in a tree object.
type entry struct {
	Name string `json:"n"`
	Kind string `json:"k"`           // f file, d directory, l link, s skipped
	Hash string `json:"h,omitempty"` // f: its blob; d: its tree
	Mode uint32 `json:"m,omitempty"`
	Link string `json:"l,omitempty"`
}

// TakeFiles keeps the named files, or that each was absent, before the
// call summary describes.
func (st *Store) TakeFiles(paths []string, root, summary string) (*Snapshot, error) {
	unlock, err := st.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	s := &Snapshot{ID: newID(), Kind: "files", Root: root, At: st.now().UTC(), Summary: summary}
	kept := 0
	for _, p := range paths {
		// The file the write lands on: through every link, as the kernel
		// resolves it. A write through a link changes its target, and the
		// target is what an undo must put back.
		p = resolvePath(p)
		f := File{Path: p, Dir: filepath.Dir(p)}
		info, err := os.Lstat(p)
		switch {
		case st.isKept(p):
			f.Skipped = "in the deployment's own records, which are never snapshotted or rolled back"
		case errors.Is(err, fs.ErrNotExist):
			f.Absent = true
		case err != nil:
			f.Skipped = err.Error()
		case info.Mode()&fs.ModeSymlink != 0:
			f.Link, err = os.Readlink(p)
			if err != nil {
				f.Skipped = err.Error()
			}
		case !info.Mode().IsRegular():
			f.Skipped = "not a regular file"
		case info.Size() > MaxFile:
			f.Skipped = fmt.Sprintf("over %d bytes", MaxFile)
		default:
			f.Blob, err = st.putFile(p)
			if err != nil {
				f.Skipped = err.Error()
			}
			f.Mode = uint32(info.Mode().Perm())
		}
		if f.Skipped == "" {
			kept++
		}
		s.Files = append(s.Files, f)
	}
	s.Covers = fmt.Sprintf("%d of %d named file(s) kept", kept, len(paths))
	return s, st.save(s)
}

// TakeTree keeps the tree under root, and git's state when root is a
// repository. A root too broad to be a project, one within the
// deployment's own records, or a tree past the bounds, is not
// snapshotted, and the snapshot says so rather than claiming to hold what
// it does not.
func (st *Store) TakeTree(root, summary string) (*Snapshot, error) {
	return st.takeTree(root, summary, false)
}

// TakeTreeForGit is TakeTree before a call that changes git's state: the
// snapshot is complete only if it holds that state.
func (st *Store) TakeTreeForGit(root, summary string) (*Snapshot, error) {
	return st.takeTree(root, summary, true)
}

func (st *Store) takeTree(root, summary string, needsGit bool) (*Snapshot, error) {
	unlock, err := st.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	real := resolveRoot(root)
	s := &Snapshot{ID: newID(), Kind: "none", Root: real, At: st.now().UTC(), Summary: summary, NeedsGit: needsGit}
	if why := st.refusesRoot(real); why != "" {
		s.Covers = why
		return s, st.save(s)
	}
	w := &walker{st: st, root: real, cache: st.loadCache(real), fresh: map[string]cached{},
		since: st.now().Add(-2 * time.Second)}
	tree, err := w.dir("")
	if err != nil {
		var big errTooBig
		if errors.As(err, &big) {
			s.Covers = fmt.Sprintf("not snapshotted: %s has %s", filepath.Base(real), string(big))
			return s, st.save(s)
		}
		return nil, err
	}
	s.Git, s.GitSkipped = captureGit(w)
	st.saveCache(real, w.fresh)
	s.Kind, s.Tree, s.Count = "tree", tree, w.files
	s.Covers = fmt.Sprintf("%d files under %s, git-ignored ones too; not .git's objects or regenerable directories (%s)",
		w.files, real, strings.Join(sortedKeys(excludedDirs), ", "))
	switch {
	case s.Git != nil:
		s.Covers += "; git's refs, reflogs and index"
	case s.GitSkipped != "":
		s.Covers += "; " + s.GitSkipped
	}
	if w.skipped > 0 {
		s.Covers += fmt.Sprintf("; %d file(s) over %d bytes left as they are", w.skipped, MaxFile)
	}
	return s, st.save(s)
}

// None records that no snapshot was taken before a call, and why: a guard
// that logs a call it cannot restore must say so.
func (st *Store) None(root, why, summary string) (*Snapshot, error) {
	unlock, err := st.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	s := &Snapshot{ID: newID(), Kind: "none", Root: root, At: st.now().UTC(), Covers: why, Summary: summary}
	return s, st.save(s)
}

// refusesRoot says why root must not be snapshotted or restored whole, or
// "".
func (st *Store) refusesRoot(root string) string {
	if why := tooBroad(root); why != "" {
		return why
	}
	if st.isKept(root) {
		return root + " is within the deployment's own records, which are never snapshotted or rolled back"
	}
	return ""
}

// tooBroad says why root must not be snapshotted whole, or "".
func tooBroad(root string) string {
	if root == "" {
		return "no directory to snapshot"
	}
	if filepath.Dir(root) == root {
		return root + " is a filesystem root, too broad to snapshot; run the agent inside a project"
	}
	if home, err := os.UserHomeDir(); err == nil && resolvePath(home) == root {
		return root + " is the home directory, too broad to snapshot; run the agent inside a project"
	}
	for _, d := range []string{"/home", "/Users", "/tmp", "/var", "/usr", "/etc", "/opt", "/root", "/private"} {
		if root == d {
			return root + " is too broad to snapshot; run the agent inside a project"
		}
	}
	return ""
}

// List is every kept snapshot, newest first.
func (st *Store) List() ([]*Snapshot, error) {
	ents, err := os.ReadDir(filepath.Join(st.dir, "snapshots"))
	if err != nil {
		return nil, err
	}
	var out []*Snapshot
	for _, e := range ents {
		if s, err := st.read(e.Name()); err == nil {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out, nil
}

type errTooBig string

func (e errTooBig) Error() string { return string(e) }

// cached is what the stat cache knows of a file.
type cached struct {
	Size  int64  `json:"s"`
	MTime int64  `json:"t"`
	Mode  uint32 `json:"m"`
	Blob  string `json:"b"`
}

type walker struct {
	st      *Store
	root    string
	cache   map[string]cached
	fresh   map[string]cached
	since   time.Time // a file changed after this is read again: its time may not have moved
	files   int
	bytes   int64
	skipped int
}

// dir stores the tree object for the directory rel and returns its digest.
func (w *walker) dir(rel string) (string, error) {
	ents, err := os.ReadDir(filepath.Join(w.root, rel))
	if err != nil {
		return "", err
	}
	var out []entry
	for _, d := range ents {
		name := d.Name()
		r := filepath.Join(rel, name)
		info, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // gone while walking
		}
		if err != nil {
			return "", err
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(filepath.Join(w.root, r))
			if err != nil {
				return "", err
			}
			out = append(out, entry{Name: name, Kind: "l", Link: link})
		case info.IsDir():
			if excludedDirs[name] || w.st.isKept(filepath.Join(w.root, r)) {
				continue
			}
			h, err := w.dir(r)
			if err != nil {
				return "", err
			}
			out = append(out, entry{Name: name, Kind: "d", Hash: h})
		case info.Mode().IsRegular():
			w.files++
			w.bytes += info.Size()
			if w.files > treeFileCap {
				return "", errTooBig(fmt.Sprintf("more than %d files", treeFileCap))
			}
			if w.bytes > treeByteCap {
				return "", errTooBig(fmt.Sprintf("more than %d MB", treeByteCap>>20))
			}
			if info.Size() > MaxFile {
				w.skipped++
				out = append(out, entry{Name: name, Kind: "s"})
				continue
			}
			h, err := w.blob(r, info)
			if err != nil {
				return "", err
			}
			out = append(out, entry{Name: name, Kind: "f", Hash: h, Mode: uint32(info.Mode().Perm())})
		}
		// Sockets, devices and pipes are not files a snapshot holds, and
		// a restore leaves them as they are.
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return w.st.putBytes(b)
}

// blob is a file's digest, from the cache when its size, time and mode
// are as they were and it was not changed just now.
func (w *walker) blob(rel string, info fs.FileInfo) (string, error) {
	c, ok := w.cache[rel]
	if ok && c.Size == info.Size() && c.MTime == info.ModTime().UnixNano() && c.Mode == uint32(info.Mode()) &&
		info.ModTime().Before(w.since) && w.st.has(c.Blob) {
		w.fresh[rel] = c
		return c.Blob, nil
	}
	h, err := w.st.putFile(filepath.Join(w.root, rel))
	if err != nil {
		return "", err
	}
	w.fresh[rel] = cached{Size: info.Size(), MTime: info.ModTime().UnixNano(), Mode: uint32(info.Mode()), Blob: h}
	return h, nil
}

// objectPath is where an object is kept.
func (st *Store) objectPath(h string) string {
	return filepath.Join(st.dir, "objects", h[:2], h[2:])
}

func (st *Store) has(h string) bool {
	if len(h) != 64 {
		return false
	}
	_, err := os.Stat(st.objectPath(h))
	return err == nil
}

func (st *Store) putFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return "", err
	}
	if len(b) > MaxFile {
		return "", fmt.Errorf("over %d bytes", MaxFile)
	}
	return st.putBytes(b)
}

// putBytes stores b under its digest, once. Objects are written without
// a sync: each is checked against its digest when read, so one torn by a
// crash is found, and syncing every file of a first snapshot would hold
// the agent's call for as long as the disk takes.
func (st *Store) putBytes(b []byte) (string, error) {
	sum := sha256.Sum256(b)
	h := hex.EncodeToString(sum[:])
	if st.has(h) {
		return h, nil
	}
	p := st.objectPath(h)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	tmp := p + ".tmp-" + newID()
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return h, nil
}

// object reads an object back, checked against its digest.
func (st *Store) object(h string) ([]byte, error) {
	if len(h) != 64 {
		return nil, fmt.Errorf("%q is not an object name", h)
	}
	b, err := os.ReadFile(st.objectPath(h))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != h {
		return nil, fmt.Errorf("object %s does not match its digest", h[:12])
	}
	return b, nil
}

func (st *Store) tree(h string) ([]entry, error) {
	b, err := st.object(h)
	if err != nil {
		return nil, err
	}
	var es []entry
	return es, json.Unmarshal(b, &es)
}

func (st *Store) cachePath(root string) string {
	sum := sha256.Sum256([]byte(root))
	return filepath.Join(st.dir, "cache", hex.EncodeToString(sum[:8])+".json")
}

func (st *Store) loadCache(root string) map[string]cached {
	m := map[string]cached{}
	if b, err := os.ReadFile(st.cachePath(root)); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

// saveCache writes the stat cache; it is a shortcut, and failing to write
// it costs only time.
func (st *Store) saveCache(root string, m map[string]cached) {
	if b, err := json.Marshal(m); err == nil {
		atomicfile.Write(st.cachePath(root), b, 0o600)
	}
}

func (st *Store) save(s *Snapshot) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	s.Digest = hex.EncodeToString(sum[:])
	return atomicfile.Write(filepath.Join(st.dir, "snapshots", s.ID+".json"), b, 0o600)
}

func (st *Store) read(name string) (*Snapshot, error) {
	b, err := os.ReadFile(filepath.Join(st.dir, "snapshots", name))
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	s.Digest = hex.EncodeToString(sum[:])
	return &s, nil
}

// Load reads a snapshot by its id, or by a unique prefix of it.
func (st *Store) Load(id string) (*Snapshot, error) {
	if id == "" || strings.ContainsAny(id, `/\.`) {
		return nil, fmt.Errorf("%q is not a snapshot id", id)
	}
	ents, err := os.ReadDir(filepath.Join(st.dir, "snapshots"))
	if err != nil {
		return nil, err
	}
	var match string
	for _, e := range ents {
		if name := strings.TrimSuffix(e.Name(), ".json"); strings.HasPrefix(name, id) {
			if match != "" {
				return nil, fmt.Errorf("%q names more than one snapshot", id)
			}
			match = name
		}
	}
	if match == "" {
		return nil, fmt.Errorf("no snapshot %q is kept (they are kept for %s)", id, Retention)
	}
	return st.read(match + ".json")
}

func newID() string {
	var b [8]byte
	rand.Read(b[:])
	return time.Now().UTC().Format("20060102T150405") + "-" + hex.EncodeToString(b[:])
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Result is what a restore did, or would do.
type Result struct {
	Restored int      // files written back
	Removed  int      // files and directories made since, removed
	Problems []string // what could not be put back, each said
}

// Restore puts back what s holds. With dryRun it changes nothing and says
// what it would do.
func (st *Store) Restore(s *Snapshot, dryRun bool) (Result, error) {
	unlock, err := st.lock()
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	switch s.Kind {
	case "files":
		return st.restoreFiles(s, dryRun), nil
	case "tree":
		real := resolveRoot(s.Root)
		if real != s.Root {
			return Result{}, fmt.Errorf("%s now resolves to %s; the snapshot is not restored through it", s.Root, real)
		}
		if why := st.refusesRoot(s.Root); why != "" {
			return Result{}, fmt.Errorf("not restored: %s", why)
		}
		if _, err := os.Lstat(s.Root); errors.Is(err, fs.ErrNotExist) && !dryRun {
			if err := os.Mkdir(s.Root, 0o755); err != nil {
				return Result{}, err
			}
		}
		r := &restorer{st: st, root: s.Root, dryRun: dryRun, cache: st.loadCache(s.Root)}
		if fsys, err := os.OpenRoot(s.Root); err == nil {
			defer fsys.Close()
			r.fs = fsys
		} else if !dryRun {
			return Result{}, err
		}
		if err := r.dir(".", s.Tree); err != nil {
			return r.res, err
		}
		if s.Git != nil {
			r.restoreGit(s.Git)
		}
		return r.res, nil
	}
	return Result{}, fmt.Errorf("nothing to restore: %s", s.Covers)
}

func (st *Store) restoreFiles(s *Snapshot, dryRun bool) Result {
	var res Result
	problem := func(format string, a ...any) { res.Problems = append(res.Problems, fmt.Sprintf(format, a...)) }
	for _, f := range s.Files {
		if f.Skipped != "" {
			problem("%s: not kept (%s)", f.Path, f.Skipped)
			continue
		}
		if st.isKept(resolvePath(f.Path)) {
			problem("%s: in the deployment's own records, which are never rolled back", f.Path)
			continue
		}
		if now := resolvePath(filepath.Dir(f.Path)); now != f.Dir {
			problem("%s: its directory now resolves to %s, not %s; not restored through it", f.Path, now, f.Dir)
			continue
		}
		fsys, err := os.OpenRoot(f.Dir)
		if err != nil {
			problem("%s: %v", f.Path, err)
			continue
		}
		name := filepath.Base(f.Path)
		info, err := fsys.Lstat(name)
		exists := err == nil
		switch {
		case exists && info.IsDir():
			problem("%s: a directory is there now; not replaced", f.Path)
		case f.Absent:
			if exists {
				if dryRun {
					res.Removed++
				} else if err := fsys.Remove(name); err != nil {
					problem("%s: %v", f.Path, err)
				} else {
					res.Removed++
				}
			}
		default:
			if dryRun {
				res.Restored++
			} else if err := st.writeBack(fsys, name, f.Blob, f.Mode, f.Link); err != nil {
				problem("%s: %v", f.Path, err)
			} else {
				res.Restored++
			}
		}
		fsys.Close()
	}
	return res
}

// writeBack puts a file or a link at rel, within fsys, by renaming a new
// one over whatever is there: a link the agent left is replaced, never
// followed.
func (st *Store) writeBack(fsys *os.Root, rel, blob string, mode uint32, link string) error {
	tmp := filepath.Join(filepath.Dir(rel), ".aertun-restore-"+newID())
	if link != "" {
		if err := fsys.Symlink(link, tmp); err != nil {
			return err
		}
	} else {
		b, err := st.object(blob)
		if err != nil {
			return err
		}
		if mode == 0 {
			mode = 0o644
		}
		f, err := fsys.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fs.FileMode(mode))
		if err != nil {
			return err
		}
		_, werr := f.Write(b)
		cerr := f.Close()
		if err := errors.Join(werr, cerr); err != nil {
			fsys.Remove(tmp)
			return err
		}
		fsys.Chmod(tmp, fs.FileMode(mode))
	}
	if err := fsys.Rename(tmp, rel); err != nil {
		fsys.Remove(tmp)
		return err
	}
	return nil
}

type restorer struct {
	st     *Store
	root   string
	fs     *os.Root // nil only in a dry run of a root that is not there
	dryRun bool
	cache  map[string]cached
	res    Result
}

func (r *restorer) problem(err error) { r.res.Problems = append(r.res.Problems, err.Error()) }

func (r *restorer) lstat(rel string) (fs.FileInfo, error) {
	if r.fs == nil {
		return nil, fs.ErrNotExist
	}
	return r.fs.Lstat(rel)
}

// dir makes the directory rel what the tree h says: entries written back,
// entries made since removed, excluded and kept directories left alone.
func (r *restorer) dir(rel, h string) error {
	want, err := r.st.tree(h)
	if err != nil {
		return err
	}
	real, err := r.realDir(rel)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, e := range want {
		if e.Name == "" || strings.ContainsAny(e.Name, `/\`) || e.Name == "." || e.Name == ".." {
			return fmt.Errorf("the snapshot names %q, which is not a name in a directory", e.Name)
		}
		keep[e.Name] = true
		p := filepath.Join(rel, e.Name)
		if r.st.isKept(filepath.Join(r.root, p)) {
			continue
		}
		switch e.Kind {
		case "d":
			if err := r.dir(p, e.Hash); err != nil {
				return err
			}
		case "f":
			if r.same(p, e) {
				continue
			}
			if info, err := r.lstat(p); err == nil && info.IsDir() && !r.dryRun {
				if err := r.fs.RemoveAll(p); err != nil {
					r.problem(err)
					continue
				}
			}
			if !r.dryRun {
				if err := r.st.writeBack(r.fs, p, e.Hash, e.Mode, ""); err != nil {
					r.problem(err)
					continue
				}
			}
			r.res.Restored++
		case "l":
			if r.fs != nil {
				if cur, err := r.fs.Readlink(p); err == nil && cur == e.Link {
					continue
				}
			}
			if info, err := r.lstat(p); err == nil && info.IsDir() && !r.dryRun {
				r.fs.RemoveAll(p)
			}
			if !r.dryRun {
				if err := r.st.writeBack(r.fs, p, "", 0, e.Link); err != nil {
					r.problem(err)
					continue
				}
			}
			r.res.Restored++
		case "s":
			// Too large to keep: left as it is.
		}
	}
	if !real {
		return nil // made anew, with nothing made since in it
	}
	d, err := r.fs.Open(rel)
	if err != nil {
		return err
	}
	ents, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return err
	}
	for _, de := range ents {
		name := de.Name()
		t := de.Type()
		switch {
		case keep[name]:
		case t.IsDir() && (excludedDirs[name] || r.st.isKept(filepath.Join(r.root, rel, name))):
		case !t.IsDir() && !t.IsRegular() && t&fs.ModeSymlink == 0:
			// A socket, a pipe or a device: never recorded, so never removed.
		default:
			if !r.dryRun {
				if err := r.fs.RemoveAll(filepath.Join(rel, name)); err != nil {
					r.problem(err)
					continue
				}
			}
			r.res.Removed++
		}
	}
	return nil
}

// realDir makes rel a directory of its own: a link or a file in its place
// is removed, never followed. It reports whether rel is, or now is, a
// directory whose entries can be read.
func (r *restorer) realDir(rel string) (bool, error) {
	info, err := r.lstat(rel)
	switch {
	case err == nil && info.IsDir():
		return true, nil
	case err == nil:
		if r.dryRun {
			r.res.Removed++
			return false, nil
		}
		if err := r.fs.Remove(rel); err != nil {
			return false, err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return false, err
	}
	if r.dryRun {
		return false, nil
	}
	return true, r.fs.Mkdir(rel, 0o755)
}

// same reports whether the file at rel is already what e holds, by the
// stat cache, or else by reading it.
func (r *restorer) same(rel string, e entry) bool {
	info, err := r.lstat(rel)
	if err != nil || !info.Mode().IsRegular() || uint32(info.Mode().Perm()) != e.Mode {
		return false
	}
	if c, ok := r.cache[rel]; ok && c.Blob == e.Hash && c.Size == info.Size() &&
		c.MTime == info.ModTime().UnixNano() && info.ModTime().Before(r.st.now().Add(-2*time.Second)) {
		return true
	}
	if info.Size() > MaxFile {
		return false
	}
	b, err := r.fs.ReadFile(rel)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(b)
	return bytes.Equal([]byte(hex.EncodeToString(sum[:])), []byte(e.Hash))
}

// PruneDaily prunes when it has not in the last day, and the store is
// free now: it never waits.
func (st *Store) PruneDaily() {
	mark := filepath.Join(st.dir, "pruned")
	if info, err := os.Stat(mark); err == nil && st.now().Sub(info.ModTime()) < 24*time.Hour {
		return
	}
	if atomicfile.Held(filepath.Join(st.dir, "store.lock")) {
		return
	}
	if _, err := st.Prune(); err == nil {
		atomicfile.Write(mark, nil, 0o600)
	}
}

// Prune removes snapshots older than Retention, then, while the objects
// are past the store's bound, the oldest snapshots left, and every object
// no kept snapshot refers to.
func (st *Store) Prune() (removed int, err error) {
	unlock, err := st.lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	cutoff := st.now().Add(-Retention)
	snaps, err := st.List()
	if err != nil {
		return 0, err
	}
	var kept []*Snapshot
	for _, s := range snaps {
		if s.At.Before(cutoff) {
			if os.Remove(filepath.Join(st.dir, "snapshots", s.ID+".json")) == nil {
				removed++
			}
			continue
		}
		kept = append(kept, s)
	}
	for {
		size := st.sweep(kept)
		if size <= storeByteCap || len(kept) <= 1 {
			return removed, nil
		}
		oldest := kept[len(kept)-1] // List is newest first
		if os.Remove(filepath.Join(st.dir, "snapshots", oldest.ID+".json")) == nil {
			removed++
		}
		kept = kept[:len(kept)-1]
	}
}

// sweep removes every object the snapshots do not refer to, and returns
// the bytes the rest take. Under the store's lock, no snapshot is being
// taken that might be about to name one.
func (st *Store) sweep(snaps []*Snapshot) int64 {
	live := map[string]bool{}
	for _, s := range snaps {
		for _, f := range s.Files {
			live[f.Blob] = true
		}
		if s.Git != nil {
			for _, f := range s.Git.Files {
				live[f.Blob] = true
			}
		}
		if s.Tree != "" {
			st.mark(s.Tree, live)
		}
	}
	var size int64
	filepath.WalkDir(filepath.Join(st.dir, "objects"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		h := filepath.Base(filepath.Dir(p)) + d.Name()
		if !live[h] {
			os.Remove(p)
			return nil
		}
		if info, err := d.Info(); err == nil {
			size += info.Size()
		}
		return nil
	})
	return size
}

// mark adds a tree and everything under it to live.
func (st *Store) mark(h string, live map[string]bool) {
	if live[h] {
		return
	}
	live[h] = true
	es, err := st.tree(h)
	if err != nil {
		return
	}
	for _, e := range es {
		switch e.Kind {
		case "f":
			live[e.Hash] = true
		case "d":
			st.mark(e.Hash, live)
		}
	}
}
