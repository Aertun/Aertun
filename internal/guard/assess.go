// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// readOnlyTools are Claude Code tools that change nothing on this machine.
var readOnlyTools = set("Read", "Glob", "Grep", "LS", "WebSearch", "WebFetch", "TodoWrite", "TodoRead",
	"Task", "NotebookRead", "BashOutput", "ExitPlanMode")

// fileWriteTools write a file they name, so the snapshot can be exact.
var fileWriteTools = set("Write", "Edit", "MultiEdit", "NotebookEdit")

// Assessment is what to do about one tool call before it runs.
type Assessment struct {
	Verdict
	// Ask is true for a one-way door: a person is asked. The guard never
	// grants what would otherwise be asked; it can only add a question.
	Ask bool
	// Files are the files to copy aside, when the call names them; when
	// nil and Snapshot is true, the whole tree is snapshotted.
	Files   []string
	Summary string
}

// Assess decides what to do about one tool call made in cwd, with root
// the directory a snapshot covers. It is pure: nothing is read beyond
// resolving paths, and nothing is taken.
func Assess(tool string, input map[string]any, cwd, root string) Assessment {
	switch {
	case readOnlyTools[tool]:
		return Assessment{Verdict: Verdict{Reach: ReadOnly}, Summary: tool}
	case fileWriteTools[tool]:
		path, _ := input["file_path"].(string)
		if path == "" {
			path, _ = input["notebook_path"].(string)
		}
		a := Assessment{Verdict: Verdict{Reach: Local, Snapshot: true}, Summary: tool + " " + path}
		if path != "" {
			if !filepath.IsAbs(path) {
				path = cwd + string(filepath.Separator) + path // not Join: a .. is the kernel's to resolve
			}
			a.Files = []string{path}
			// git runs what its hooks and configuration name, later and
			// unasked: writing them is a one-way door even with the file
			// kept.
			if real := resolvePath(path); root != "" {
				for _, git := range gitDirs(resolveRoot(root)) {
					if real == filepath.Join(git, "config") || strings.HasPrefix(real, filepath.Join(git, "hooks")+string(filepath.Separator)) {
						a.Reach, a.Ask = Escapes, true
						a.Why = "writes git's hooks or configuration, which name programs git runs later without asking"
					}
				}
			}
		}
		return a
	case tool == "Bash":
		command, _ := input["command"].(string)
		v := ClassifyIn(command, cwd, root)
		summary := command
		if r := []rune(summary); len(r) > 160 {
			summary = string(r[:160]) + "…"
		}
		return Assessment{Verdict: v, Ask: v.Reach == Escapes, Summary: "Bash: " + summary}
	}
	// A tool this does not know, most often an MCP server's. A whole-tree
	// snapshot is the honest answer: what it touches is not known, and the
	// snapshot makes not knowing affordable. It is not asked about: MCP
	// calls are routine, and asking about all of them switches a guard off.
	return Assessment{Verdict: Verdict{Reach: Unknown, Snapshot: true},
		Summary: fmt.Sprintf("%s (not a tool the guard knows)", tool)}
}

// gitDirs are the directories whose hooks and configuration git reads for
// a repository at root: its .git, or, for a linked worktree whose .git is a
// file, the directory that file names and the repository's common one.
func gitDirs(root string) []string {
	dot := filepath.Join(root, ".git")
	info, err := os.Lstat(dot)
	if err != nil || info.IsDir() {
		return []string{dot}
	}
	b, err := os.ReadFile(dot)
	if err != nil {
		return []string{dot}
	}
	gitdir, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir:")
	if !ok {
		return []string{dot}
	}
	gitdir = strings.TrimSpace(gitdir)
	if !filepath.IsAbs(gitdir) {
		gitdir = filepath.Join(root, gitdir)
	}
	dirs := []string{dot, resolvePath(gitdir)}
	if c, err := os.ReadFile(filepath.Join(gitdir, "commondir")); err == nil {
		common := strings.TrimSpace(string(c))
		if !filepath.IsAbs(common) {
			common = filepath.Join(gitdir, common)
		}
		dirs = append(dirs, resolvePath(filepath.Clean(common)))
	}
	return dirs
}
