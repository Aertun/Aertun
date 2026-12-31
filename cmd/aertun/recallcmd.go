// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

// `aertun recall NODE`: a grant of authority taken back with everything
// delegated from it, and what was done under it put back as far as
// anything here can (internal/recall). Name an agent, a run or session, a
// token, a consent or a person, as `aertun lineage` takes them.
//
// Without --execute it plans and changes nothing. With it:
//  1. it revokes first, to stop the bleeding: each live agent under the
//     grant by the kill switch, each consent with the tokens issued under
//     it, and each token;
//  2. then it puts back, under one hold of the snapshot store: each step's
//     snapshot record checked against the digest the audit log holds, the
//     tree as it is snapshotted first, so the recall can itself be undone;
//  3. then it signs a certificate of what it revoked, put back and could
//     not: the actions that reached past this machine are named as
//     standing exposure, not passed over.
//
// `aertun recall verify FILE --public-key F` checks one offline.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/guard"
	"github.com/aertun/aertun/internal/inverse"
	"github.com/aertun/aertun/internal/lineage"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/recall"
	"github.com/aertun/aertun/internal/scitt"
)

const recallUsage = `usage:
  aertun recall NODE [--execute --why "…" --key F --issuer URI --out F] [--server TARGET=COMMAND ...]
  aertun recall verify FILE --public-key F`

func cmdRecall(root string, args []string) error {
	if len(args) > 0 && args[0] == "verify" {
		return recallVerify(args[1:])
	}
	fs := flag.NewFlagSet("recall", flag.ContinueOnError)
	execute := fs.Bool("execute", false, "revoke and put back; without it, the plan alone")
	why := fs.String("why", "", "why the grant is recalled, kept on the record and in the certificate")
	keyAt := fs.String("key", "", "the dual signing key the certificate is signed with")
	issuer := fs.String("issuer", "", "who signs the certificate: this deployment's identifier, a URI")
	outAt := fs.String("out", "", "where to write the certificate")
	var serverFlags multiFlag
	fs.Var(&serverFlags, "server", "TARGET=COMMAND: how to reach an MCP server to run its calls' undo, started with no shell (repeatable)")
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) != 1 {
		return errors.New(recallUsage)
	}
	caller := resolveCaller(root, flagToken)
	// Respond, as the kill switch is: a recall disables agents and revokes
	// what was granted, and puts files back.
	if err := authorise(root, caller, auth.ActRespond, auth.AreaSecurity); err != nil {
		return err
	}
	servers := map[string][]string{}
	for _, f := range serverFlags {
		target, command, ok := strings.Cut(f, "=")
		if !ok || target == "" || len(strings.Fields(command)) == 0 {
			return fmt.Errorf("--server %q is not TARGET=COMMAND", f)
		}
		servers[target] = strings.Fields(command)
	}
	var k *pack.Key
	if *execute {
		switch {
		case *why == "":
			return errors.New("a recall needs --why: the register is the review, and the certificate says why")
		case *keyAt == "" || *issuer == "" || *outAt == "":
			return errors.New("a recall carried out needs --key, --issuer and --out for its certificate")
		}
		if err := scitt.CheckClaim("issuer", *issuer); err != nil {
			return err
		}
		var err error
		if k, err = loadSigningKey(*keyAt); err != nil {
			return err
		}
		if _, err := os.Lstat(*outAt); err == nil {
			return fmt.Errorf("%s already exists; a certificate is not written over another", *outAt)
		}
		// Where it goes is checked before anything is changed: a recall
		// carried out with nowhere to put its certificate is one with no
		// account of itself.
		if fi, err := os.Stat(filepath.Dir(*outAt)); err != nil || !fi.IsDir() {
			return fmt.Errorf("the certificate's directory %s is not there", filepath.Dir(*outAt))
		}
	}
	n, held, plan, st, attempted, err := recallPlan(root, pos[0])
	if err != nil {
		return err
	}
	if !*execute {
		return recallReport(plan, nil)
	}
	// 1. Revoke first.
	recallRevoke(root, caller, &plan, *why)
	// 2. Put back, under one hold of the store.
	release, err := st.Hold()
	if err != nil {
		return err
	}
	clients := map[string]*inverse.Client{}
	for i := range plan.Undo {
		if plan.Undo[i].Kind == "inverse" {
			recallInverse(root, caller, &plan.Undo[i], n.ID, servers, clients, attempted)
			continue
		}
		recallUndo(root, caller, st, &plan.Undo[i], n.ID)
	}
	for _, c := range clients {
		c.Close()
	}
	release()
	// What is put back is what the steps done put back, not the plan.
	putBack := plan.Settle(n, held)
	// 3. The certificate.
	cert := recall.Certificate{At: time.Now().UTC(), By: caller.Name, Issuer: *issuer, Why: *why, Plan: plan}
	for _, u := range plan.Undo {
		if u.Kind == "tree" && u.Done {
			cert.Note = recall.TreeNote
		}
	}
	b, certErr := recall.Seal(cert, k)
	if certErr == nil {
		certErr = writeNew(*outAt, b)
	}
	revoked, undone := 0, 0
	for _, r := range plan.Revoke {
		if r.Done {
			revoked++
		}
	}
	for _, u := range plan.Undo {
		if u.Done {
			undone++
		}
	}
	// The record is made whether or not the certificate could be: what was
	// revoked and put back is on it either way, and the snapshots put back
	// are what a later recall leaves alone.
	detail := map[string]string{"node": n.ID, "why": *why, "revoked": fmt.Sprint(revoked), "undone": fmt.Sprint(undone),
		"standing": fmt.Sprint(cert.Standing()), "snapshots": strings.Join(putBack, " ")}
	outcome := audit.Success
	if certErr != nil {
		outcome, detail["error"] = audit.Failure, "the certificate was not written: "+certErr.Error()
	} else {
		sum := sha256.Sum256(b)
		detail["certificate_sha256"] = hex.EncodeToString(sum[:])
	}
	if err := recordE(root, caller.auditRecord("recall.done", n.ID, outcome, detail)); err != nil {
		return errors.Join(certErr, err)
	}
	if certErr != nil {
		recallReport(plan, &cert)
		return fmt.Errorf("the recall was carried out, but %s", detail["error"])
	}
	return recallReport(plan, &cert)
}

// writeNew writes a file that must not already be there, readable by its
// owner alone, and through to the disk.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// recallPlan plans the recall of the node named: the node, what the
// deployment holds that can put back what was done under it, the plan,
// the snapshot store, and which journal entries' undo was ever tried.
func recallPlan(root, name string) (*lineage.Node, recall.Held, recall.Plan, *guard.Store, map[string]bool, error) {
	fail := func(err error) (*lineage.Node, recall.Held, recall.Plan, *guard.Store, map[string]bool, error) {
		return nil, recall.Held{}, recall.Plan{}, nil, nil, err
	}
	recs, err := lineageRecords(root)
	if err != nil {
		return fail(err)
	}
	n, err := lineage.Build(recs).Resolve(name)
	if err != nil {
		return fail(err)
	}
	st, err := guardStore(root)
	if err != nil {
		return fail(err)
	}
	snaps, err := recallSnaps(root, st, n)
	if err != nil {
		return fail(err)
	}
	invs, attempted, err := recallJournal(root)
	if err != nil {
		return fail(err)
	}
	held := recall.Held{Snaps: snaps, Inverses: invs}
	return n, held, recall.Make(n, held), st, attempted, nil
}

// recallSnaps reads the snapshots of the guarded calls under n, each with
// the digest the audit log holds for its record.
func recallSnaps(root string, st *guard.Store, n *lineage.Node) (map[string]recall.Snap, error) {
	_, digests, err := guardedCalls(root, st)
	if err != nil {
		return nil, err
	}
	out := map[string]recall.Snap{}
	_, guarded := lineage.Under(n)
	for _, g := range guarded {
		if g.Snapshot == "" || g.Kind == "none" {
			continue
		}
		s, err := st.Load(g.Snapshot)
		if err != nil {
			continue // pruned past retention: nothing to put back, and the plan says so by its absence
		}
		rs := recall.Snap{ID: s.ID, Kind: s.Kind, Root: s.Root, At: s.At, Digest: digests[s.ID], Complete: s.Complete()}
		for _, f := range s.Files {
			if f.Skipped == "" {
				rs.Paths = append(rs.Paths, f.Path)
			}
		}
		out[s.ID] = rs
	}
	return out, nil
}

// drillKey names a tool of a server, by the server's address as the audit
// log writes it, under one inverse spec.
func drillKey(target, tool, spec string) string {
	return audit.WithoutCredentials(target) + "\x00" + tool + "\x00" + spec
}

// recallJournal reads the proxy's journal of MCP calls (internal/inverse),
// each entry with the digest the audit log holds for it and whether an
// earlier recall ran its undo, and which entries' undo was ever tried.
func recallJournal(root string) ([]recall.Inverse, map[string]bool, error) {
	events, err := audit.Read(auditPath(root))
	if err != nil {
		return nil, nil, err
	}
	digests, recalled, attempted := map[string]string{}, map[string]*time.Time{}, map[string]bool{}
	drills := map[string]map[string]string{} // target, tool and spec to the latest drill
	for _, e := range events {
		switch e.Action {
		case "drill.done":
			if e.Detail["result"] == inverse.DrillNoOp || e.Detail["result"] == inverse.DrillNotDrillable {
				continue // it proved nothing, so it neither replaces nor stands for a drill that did
			}
			d := map[string]string{"at": e.At}
			for k, v := range e.Detail {
				d[k] = v
			}
			// The log writes an address without its query, so both sides of
			// this are the target as the log has it: a drill that failed is
			// never missed for how its server's address was written.
			drills[drillKey(e.Detail["target"], e.Detail["tool"], e.Detail["spec_sha256"])] = d
		case "proxy.inverse":
			digests[e.Detail["journal"]] = e.Detail["journal_sha256"]
		case "recall.inverse":
			attempted[e.Detail["journal"]] = true
		case "recall.done":
			if at, err := time.Parse(time.RFC3339Nano, e.At); err == nil {
				for _, id := range strings.Fields(e.Detail["snapshots"]) {
					recalled[id] = &at
				}
			}
		}
	}
	files, err := filepath.Glob(filepath.Join(journalDir(root), "*.json"))
	if err != nil {
		return nil, nil, err
	}
	var out []recall.Inverse
	for _, f := range files {
		e, _, err := readJournal(f)
		if err != nil {
			continue // not an entry this reads: nothing to undo by it
		}
		v := recall.Inverse{ID: e.ID, Digest: digests[e.ID], Target: e.Target, Tool: e.Tool, Grant: e.Grant, At: e.At,
			Args: e.Args, Outcome: e.Outcome, Posture: string(e.Posture), Residue: e.Residue, Why: e.Why,
			Recalled: recalled[e.ID]}
		for _, st := range e.Undo {
			v.Steps = append(v.Steps, st.Tool)
		}
		v.Drill, v.DrillFailed = drillSays(drills[drillKey(e.Target, e.Tool, e.Spec)], time.Now())
		out = append(out, v)
	}
	return out, attempted, nil
}

// drillSays is what the latest drill of a tool's spec that proved
// something says of its undo, and whether it failed.
func drillSays(d map[string]string, now time.Time) (string, bool) {
	if d == nil {
		return "never drilled", false
	}
	day := d["at"]
	if t, err := time.Parse(time.RFC3339Nano, d["at"]); err == nil {
		day = t.UTC().Format("2006-01-02")
	}
	switch d["result"] {
	case inverse.DrillPass:
		if t, err := time.Parse(time.RFC3339, d["fresh_until"]); err == nil && now.After(t) {
			return "drilled " + day + ", past its window", false
		}
		return "drilled " + day, false
	case inverse.DrillFail:
		return "its last drill, " + day + ", failed", true
	}
	return "never drilled", false
}

// readJournal reads one journal entry, bounded, with the SHA-256 of its
// bytes.
func readJournal(path string) (*inverse.Entry, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxJournalEntry+1))
	if err != nil {
		return nil, "", err
	}
	if len(b) > maxJournalEntry {
		return nil, "", fmt.Errorf("%s is past %d bytes", path, maxJournalEntry)
	}
	var e inverse.Entry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, "", err
	}
	if e.ID+".json" != filepath.Base(path) {
		return nil, "", fmt.Errorf("%s holds entry %q", path, e.ID)
	}
	sum := sha256.Sum256(b)
	return &e, hex.EncodeToString(sum[:]), nil
}

// maxJournalEntry bounds one journal entry read back.
const maxJournalEntry = 16 << 20

// recallInverse runs one MCP call's undo: the entry held to the audit
// log's digest, its server started from --server, each step called in
// order, and the attempt recorded whatever came of it.
func recallInverse(root string, caller *Caller, u *recall.Undo, node string, servers map[string][]string,
	clients map[string]*inverse.Client, attempted map[string]bool) {
	e, sum, err := readJournal(filepath.Join(journalDir(root), filepath.Base(u.Snapshot)+".json"))
	switch {
	case err != nil:
		u.Problems = append(u.Problems, err.Error())
		return
	case u.Digest == "" || sum != u.Digest:
		u.Problems = append(u.Problems, "the journal entry is not the one the audit log holds, so its undo is not run")
		return
	case !e.Undoable():
		u.Problems = append(u.Problems, "the entry carries no undo to run")
		return
	case e.OneShot && attempted[e.ID]:
		u.Problems = append(u.Problems, "its undo was tried once already and is one-shot: a second try could do it twice")
		return
	}
	argv, ok := servers[e.Target]
	if !ok {
		u.Problems = append(u.Problems, "no --server is given for "+e.Target+", so its undo was not run")
		return
	}
	c := clients[e.Target]
	if c == nil {
		if c, err = inverse.Start(argv, serverEnv(os.Environ()), 30*time.Second); err != nil {
			u.Problems = append(u.Problems, err.Error())
			return
		}
		clients[e.Target] = c
	}
	ran := 0
	for _, st := range e.Undo {
		if _, err := c.CallTool(st.Tool, st.Args); err != nil {
			u.Problems = append(u.Problems, fmt.Sprintf("%s: %v", st.Tool, err))
			break
		}
		ran++
	}
	u.Done = ran == len(e.Undo)
	u.Restored = ran
	if rerr := recordE(root, caller.auditRecord("recall.inverse", e.Target, audit.Success, map[string]string{
		"journal": e.ID, "tool": e.Tool, "done": fmt.Sprint(u.Done), "steps_run": fmt.Sprint(ran),
		"recall": node})); rerr != nil {
		u.Problems = append(u.Problems, "not recorded in the audit log: "+rerr.Error())
	}
}

// recallRevoke takes back each live grant in the plan: agents by the kill
// switch, consents with their tokens, tokens with those exchanged from
// them. Agents and consents first, since each takes tokens with it.
func recallRevoke(root string, caller *Caller, plan *recall.Plan, why string) {
	note := func(action, name string, extra map[string]string) error {
		d := map[string]string{"agent": name}
		for k, v := range extra {
			d[k] = v
		}
		return recordE(root, caller.auditRecord(action, "/agents/"+name, audit.Success, d))
	}
	now := time.Now().UTC()
	for _, kind := range []string{"agent", "consent", "token"} {
		for i := range plan.Revoke {
			r := &plan.Revoke[i]
			if r.Kind != kind {
				continue
			}
			key := r.Node[len(kind)+1:]
			switch kind {
			case "agent":
				n, err := killAgent(root, caller, key, "recalled: "+why, note)
				r.Done, r.Detail = err == nil, fmt.Sprintf("disabled, %d token(s) revoked", max(n, 0))
				if err != nil {
					r.Detail = err.Error()
				}
			case "consent":
				c, err := consentStore(root).Revoke(key, caller.Name, now)
				if err != nil {
					r.Detail = err.Error()
					continue
				}
				// The consent is revoked, so no token is issued under it
				// again; those issued already go with it.
				killed, err := revokeGrantTokens(root, key)
				r.Done, r.Detail = err == nil, fmt.Sprintf("revoked, %d token(s) with it", killed)
				if err != nil {
					r.Detail = "revoked, but its tokens were not: " + err.Error()
				}
				if err := note("consent.revoke", c.Agent, map[string]string{"grant": key, "revoked": fmt.Sprint(killed)}); err != nil {
					r.Detail += "; not recorded in the audit log: " + err.Error()
				}
			case "token":
				ts, err := loadTokens(root)
				if err != nil {
					r.Detail = err.Error()
					continue
				}
				if t := tokenByID(ts, key); t != nil && t.Revoked {
					r.Done, r.Detail = true, "already revoked, with the grant above it"
					continue
				}
				sessions, err := ts.Revoke(key)
				if err == nil {
					err = saveTokens(root, ts)
				}
				if err != nil {
					r.Detail = err.Error()
					continue
				}
				record(root, caller.auditRecord("token.revoke", "/", audit.Success, map[string]string{
					"token": key, "why": "recalled: " + why, "sessions": fmt.Sprint(sessions)}))
				r.Done, r.Detail = true, fmt.Sprintf("revoked, %d exchanged from it", sessions)
			}
		}
	}
}

func revokeGrantTokens(root, grant string) (int, error) {
	ts, err := loadTokens(root)
	if err != nil {
		return 0, err
	}
	killed := ts.RevokeGrant(grant)
	return killed, saveTokens(root, ts)
}

func tokenByID(ts *auth.TokenStore, id string) *auth.Token {
	for i := range ts.Tokens {
		if ts.Tokens[i].ID == id {
			return &ts.Tokens[i]
		}
	}
	return nil
}

// recallUndo carries out one step: the snapshot held to the audit log's
// digest, the tree as it is kept first, then the restore, recorded as an
// undo is, so that aertun hook undo can put the step itself back.
func recallUndo(root string, caller *Caller, st *guard.Store, u *recall.Undo, node string) {
	s, err := st.Load(u.Snapshot)
	switch {
	case err != nil:
		u.Problems = append(u.Problems, err.Error())
		return
	case u.Digest == "" || s.Digest != u.Digest:
		u.Problems = append(u.Problems, "the snapshot record is not the one the audit log holds, so it is not restored")
		return
	}
	if s.Kind == "files" {
		// Only the files the plan names: the others are put back by a tree.
		keep := map[string]bool{}
		for _, p := range u.Paths {
			keep[p] = true
		}
		var files []guard.File
		for _, f := range s.Files {
			if keep[f.Path] {
				files = append(files, f)
			}
		}
		s.Files = files
	}
	var before *guard.Snapshot
	if s.Kind == "files" {
		before, err = st.TakeFiles(u.Paths, s.Root, "before recalling "+s.ID)
	} else {
		before, err = st.TakeTree(s.Root, "before recalling "+s.ID)
	}
	if err != nil || !before.Restorable() {
		why := "the state as it is could not be snapshotted first"
		if err != nil {
			why += ": " + err.Error()
		} else {
			why += ": " + before.Covers
		}
		u.Problems = append(u.Problems, why+"; not restored")
		return
	}
	u.Before = before.ID
	res, err := st.Restore(s, false)
	u.Restored, u.Removed, u.Problems = res.Restored, res.Removed, append(u.Problems, res.Problems...)
	if rerr := recordE(root, caller.auditRecord("hook.undone", s.Root, audit.Success, map[string]string{
		"snapshot": s.ID, "kind": s.Kind, "restored": fmt.Sprint(res.Restored), "removed": fmt.Sprint(res.Removed),
		"problems": fmt.Sprint(len(res.Problems)), "before": before.ID, "before_sha256": before.Digest,
		"recall": node})); rerr != nil {
		u.Problems = append(u.Problems, "not recorded in the audit log, so it cannot be undone by name: "+rerr.Error())
	}
	if err != nil {
		u.Problems = append(u.Problems, err.Error())
		return
	}
	u.Done = len(res.Problems) == 0
}

// recallReport prints a plan, or what a recall did.
func recallReport(plan recall.Plan, cert *recall.Certificate) error {
	if cert != nil {
		if w.JSON(cert) {
			return nil
		}
	} else if w.JSON(plan) {
		return nil
	}
	if cert == nil {
		w.Human("%srecall of %s%s %s(a plan: nothing is changed; --execute carries it out)%s\n", bold, plan.Node, reset, dim, reset)
	} else {
		w.Human("%srecalled %s%s\n", bold, plan.Node, reset)
	}
	for _, r := range plan.Revoke {
		mark := ""
		if cert != nil {
			mark = "  " + r.Detail
		}
		w.Human("  revoke    %s%s\n", r.Node, mark)
	}
	for _, u := range plan.Undo {
		what := "the tree at " + u.Root
		switch u.Kind {
		case "files":
			what = fmt.Sprint(u.Paths)
		case "inverse":
			what = strings.Join(u.Paths, ", ") + " on " + u.Root
		}
		record, counts := "snapshot", fmt.Sprintf("%d restored, %d removed%s", u.Restored, u.Removed, beforeNote(u))
		if u.Kind == "inverse" {
			record, counts = "journal", fmt.Sprintf("%d of %d call(s) of its undo run", u.Restored, len(u.Paths))
		}
		w.Human("  put back  %s  %s(%s, %s %s)%s\n", what, dim, u.Why, record, u.Snapshot, reset)
		if cert != nil {
			w.Human("            %s\n", counts)
			for _, p := range u.Problems {
				w.Human("            %s%s%s\n", yellow, p, reset)
			}
		}
	}
	covered := 0
	for _, it := range plan.Actions {
		if it.Covered {
			covered++
		}
	}
	w.Human("  %d action(s) under it: %d put back here, %d standing exposure\n", len(plan.Actions), covered,
		len(plan.Actions)-covered)
	for _, it := range plan.Actions {
		if !it.Covered {
			w.Human("    %s  %-7s %s  %s%s%s\n", it.At.UTC().Format(time.RFC3339), it.Vantage, it.Tool, yellow, it.Why, reset)
		}
	}
	return nil
}

func beforeNote(u recall.Undo) string {
	if u.Before == "" {
		return ""
	}
	return "; to undo this step: aertun hook undo " + u.Before
}

// recallVerify checks a certificate offline against a trusted key.
func recallVerify(args []string) error {
	fs := flag.NewFlagSet("recall verify", flag.ContinueOnError)
	pubAt := fs.String("public-key", "", "the signer's public key")
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) != 1 || *pubAt == "" {
		return errors.New(recallUsage)
	}
	pub, err := pack.LoadPublicKey(*pubAt)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	c, err := recall.Verify(b, pub)
	if err != nil {
		return err
	}
	undone := 0
	for _, u := range c.Undo {
		if u.Done {
			undone++
		}
	}
	if !w.JSON(c) {
		w.Human("verified: %s recalled %s at %s, by %s: %d grant(s) revoked, %d undo step(s) done, %d action(s) standing\n",
			c.Issuer, c.Node, c.At.Format(time.RFC3339), c.By, len(c.Revoke), undone, c.Standing())
	}
	return nil
}
