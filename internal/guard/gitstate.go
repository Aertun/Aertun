// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package guard

// Git's own state, kept beside a tree.
//
// A tree snapshot leaves .git out: its objects are only ever added to,
// and a working tree is restored without them. But a reset, a commit, a
// checkout, a rebase or a branch deletion moves git's pointers, not its
// objects, and putting the files back without the pointers leaves the
// branch where the call took it. So a tree snapshot of a repository also
// keeps where HEAD points, every ref and reflog, the index, the
// configuration, and the state of an operation half done. These are small
// files, kept by their digests like any other. Only a .git directory at
// the snapshot's root is kept this way: a linked worktree or a submodule
// keeps its refs elsewhere, and the snapshot says it does not hold them.
//
// A restore puts them back only when git is not at work in the repository
// (no .lock file) and every commit the restored refs name is still in the
// repository: a ref put back to a commit a gc has since pruned would be a
// broken repository, and is refused with the reason.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// GitState is a repository's pointers as they were.
type GitState struct {
	Files []GitFile `json:"files"`
}

// GitFile is one file under .git, by its slash-separated path there.
type GitFile struct {
	Path string `json:"path"`
	Blob string `json:"blob"`
	Mode uint32 `json:"mode"`
}

// gitTop are the files at the top of .git a restore puts back as they were,
// or removes when they were not there.
var gitTop = []string{"HEAD", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "MERGE_MSG", "MERGE_MODE",
	"CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD", "AUTO_MERGE", "packed-refs", "index", "config", "shallow"}

// gitKeptDirs are the directories under .git kept whole: every ref, every
// reflog, and a rebase, an am or a sequence half done.
var gitKeptDirs = []string{"refs", "logs", "rebase-merge", "rebase-apply", "sequencer"}

// Bounds on git's state, variables so a test can lower them.
var (
	gitFileCap       = 20000
	gitByteCap int64 = 64 << 20
)

var objectID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// captureGit keeps root/.git's state through w, so its stat cache spares
// rereading what has not changed. It returns nil and "" for a directory
// that is no repository, and nil with the reason when the state is not
// held.
func captureGit(w *walker) (*GitState, string) {
	gitDir := filepath.Join(w.root, ".git")
	info, err := os.Lstat(gitDir)
	switch {
	case os.IsNotExist(err):
		return nil, ""
	case err != nil:
		return nil, "git's state could not be read: " + err.Error()
	case !info.IsDir():
		return nil, "its .git is a file or a link (a linked worktree or a submodule), so git's refs are kept " +
			"elsewhere and are not held"
	}
	g := &GitState{}
	var total int64
	keep := func(rel string, info fs.FileInfo) error {
		if !info.Mode().IsRegular() || strings.HasSuffix(rel, ".lock") {
			return nil
		}
		total += info.Size()
		switch {
		case len(g.Files) >= gitFileCap:
			return errTooBig(fmt.Sprintf("more than %d files of refs, reflogs and index", gitFileCap))
		case total > gitByteCap || info.Size() > MaxFile:
			return errTooBig(fmt.Sprintf("more than %d MB of refs, reflogs and index", gitByteCap>>20))
		}
		h, err := w.blob(filepath.Join(".git", filepath.FromSlash(rel)), info)
		if err != nil {
			return err
		}
		g.Files = append(g.Files, GitFile{Path: rel, Blob: h, Mode: uint32(info.Mode().Perm())})
		return nil
	}
	for _, name := range gitTop {
		info, err := os.Lstat(filepath.Join(gitDir, name))
		if err != nil {
			continue
		}
		if err := keep(name, info); err != nil {
			return nil, "git's state is not held: " + err.Error()
		}
	}
	for _, dir := range gitKeptDirs {
		err := filepath.WalkDir(filepath.Join(gitDir, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(gitDir, p)
			if err != nil {
				return err
			}
			return keep(filepath.ToSlash(rel), info)
		})
		if err != nil {
			return nil, "git's state is not held: " + err.Error()
		}
	}
	sort.Slice(g.Files, func(i, j int) bool { return g.Files[i].Path < g.Files[j].Path })
	return g, ""
}

// validGitPath is a path a snapshot may name under .git: one of the kept
// files, or under a kept directory, with no step out.
func validGitPath(p string) bool {
	if p == "" || path.Clean(p) != p || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == ".." || s == "." || s == "" {
			return false
		}
	}
	for _, t := range gitTop {
		if p == t {
			return true
		}
	}
	for _, d := range gitKeptDirs {
		if strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// restoreGit puts g back into the root's .git.
func (r *restorer) restoreGit(g *GitState) {
	if r.fs == nil {
		return
	}
	info, err := r.fs.Lstat(".git")
	if err != nil || !info.IsDir() {
		r.problem(fmt.Errorf("the repository's .git is not a directory now, so git's pointers are not put back"))
		return
	}
	want := map[string]GitFile{}
	for _, f := range g.Files {
		if !validGitPath(f.Path) {
			r.problem(fmt.Errorf("the snapshot names %q under .git, which it never keeps; git's pointers are not put back", f.Path))
			return
		}
		want[f.Path] = f
	}
	now, locks, err := r.gitFiles()
	if err != nil {
		r.problem(fmt.Errorf("git's state could not be read, so it is not put back: %w", err))
		return
	}
	if len(locks) > 0 {
		r.problem(fmt.Errorf("git is at work in this repository (%s is there), so its pointers are left as they are",
			locks[0]))
		return
	}
	if id, ref, missing := r.missingObject(g); missing {
		r.problem(fmt.Errorf("commit %s, which %s pointed to, is no longer in the repository (pruned since?), "+
			"so git's pointers are left as they are", id, ref))
		return
	}
	for _, p := range sortedGitPaths(want) {
		f := want[p]
		rel := filepath.Join(".git", filepath.FromSlash(p))
		if r.same(rel, entry{Hash: f.Blob, Mode: f.Mode}) {
			continue
		}
		if !r.dryRun {
			if err := r.fs.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
				r.problem(err)
				continue
			}
			if info, err := r.fs.Lstat(rel); err == nil && info.IsDir() {
				if err := r.fs.RemoveAll(rel); err != nil {
					r.problem(err)
					continue
				}
			}
			if err := r.st.writeBack(r.fs, rel, f.Blob, f.Mode, ""); err != nil {
				r.problem(err)
				continue
			}
		}
		r.res.Restored++
	}
	// What was made since goes: a branch the call created, a rebase it
	// left half done, the ORIG_HEAD a reset wrote.
	for _, p := range now {
		if _, ok := want[p]; ok {
			continue
		}
		if !r.dryRun {
			if err := r.fs.Remove(filepath.Join(".git", filepath.FromSlash(p))); err != nil {
				r.problem(err)
				continue
			}
		}
		r.res.Removed++
	}
}

func sortedGitPaths(m map[string]GitFile) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// gitFiles lists the kept files under .git as they are now, and any lock.
func (r *restorer) gitFiles() (files, locks []string, err error) {
	for _, name := range gitTop {
		if info, err := r.fs.Lstat(filepath.Join(".git", name)); err == nil && info.Mode().IsRegular() {
			files = append(files, name)
		}
		if _, err := r.fs.Lstat(filepath.Join(".git", name+".lock")); err == nil {
			locks = append(locks, ".git/"+name+".lock")
		}
	}
	for _, dir := range gitKeptDirs {
		err := fs.WalkDir(r.fs.FS(), path.Join(".git", dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			switch {
			case d.IsDir():
			case strings.HasSuffix(p, ".lock"):
				locks = append(locks, p)
			case d.Type().IsRegular():
				files = append(files, strings.TrimPrefix(p, ".git/"))
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return files, locks, nil
}

// missingObject finds a commit a restored ref names that the repository no
// longer has: HEAD when it is detached, each loose ref, each packed one.
func (r *restorer) missingObject(g *GitState) (id, ref string, missing bool) {
	gone := func(id string) bool { return objectID.MatchString(id) && !r.hasObject(id) }
	for _, f := range g.Files {
		if f.Path != "HEAD" && f.Path != "packed-refs" && !strings.HasPrefix(f.Path, "refs/") {
			continue
		}
		b, err := r.st.object(f.Blob)
		if err != nil {
			return "", f.Path, true
		}
		if f.Path != "packed-refs" {
			if v := strings.TrimSpace(string(b)); gone(v) {
				return v, f.Path, true
			}
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			line := sc.Text()
			if line == "" || line[0] == '#' {
				continue
			}
			v, name, _ := strings.Cut(strings.TrimPrefix(line, "^"), " ")
			if name == "" {
				name = "a peeled tag"
			}
			if gone(v) {
				return v, name, true
			}
		}
	}
	return "", "", false
}

// hasObject reports whether the repository holds an object: loose, in a
// pack, or in an alternate object store it borrows from.
func (r *restorer) hasObject(id string) bool {
	raw, err := hex.DecodeString(id)
	if err != nil {
		return false
	}
	if _, err := r.fs.Lstat(filepath.Join(".git", "objects", id[:2], id[2:])); err == nil {
		return true
	}
	if packsHold(r.fs.FS(), path.Join(".git", "objects", "pack"), raw) {
		return true
	}
	b, err := r.fs.ReadFile(filepath.Join(".git", "objects", "info", "alternates"))
	if err != nil {
		return false
	}
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if i >= 8 || line == "" || line[0] == '#' {
			continue
		}
		dir := line
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(r.root, ".git", "objects", dir)
		}
		if _, err := os.Lstat(filepath.Join(dir, id[:2], id[2:])); err == nil {
			return true
		}
		if packsHold(os.DirFS(dir), "pack", raw) {
			return true
		}
	}
	return false
}

// packsHold reports whether a pack index in dir names the object.
func packsHold(fsys fs.FS, dir string, raw []byte) bool {
	ents, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".idx") || !e.Type().IsRegular() {
			continue
		}
		f, err := fsys.Open(path.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		ra, ok := f.(io.ReaderAt)
		info, serr := f.Stat()
		found := ok && serr == nil && idxHolds(ra, info.Size(), raw)
		f.Close()
		if found {
			return true
		}
	}
	return false
}

// idxHolds looks an object up in a pack index: version 2 (a magic number,
// a version, a fan-out table, then the sorted names) or version 1 (the
// fan-out table, then each name after a four-byte offset).
func idxHolds(f io.ReaderAt, size int64, raw []byte) bool {
	var hdr [8]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return false
	}
	base, stride, at := int64(0), int64(4+len(raw)), int64(4)
	if bytes.Equal(hdr[:4], []byte{0xff, 't', 'O', 'c'}) {
		if binary.BigEndian.Uint32(hdr[4:]) != 2 {
			return false
		}
		base, stride, at = 8, int64(len(raw)), 0
	} else if len(raw) != 20 {
		return false // version 1 is SHA-1 only
	}
	var fan [256 * 4]byte
	if _, err := f.ReadAt(fan[:], base); err != nil {
		return false
	}
	b := int(raw[0])
	hi := int64(binary.BigEndian.Uint32(fan[b*4:]))
	lo := int64(0)
	if b > 0 {
		lo = int64(binary.BigEndian.Uint32(fan[(b-1)*4:]))
	}
	names := base + int64(len(fan))
	if lo > hi || names+hi*stride > size {
		return false
	}
	name := make([]byte, len(raw))
	for lo < hi {
		mid := lo + (hi-lo)/2
		if _, err := f.ReadAt(name, names+mid*stride+at); err != nil {
			return false
		}
		switch c := bytes.Compare(name, raw); {
		case c == 0:
			return true
		case c < 0:
			lo = mid + 1
		default:
			hi = mid
		}
	}
	return false
}
