// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/atomicfile"
	"github.com/aertun/aertun/internal/detect"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/proof"
)

// Proofs: a claim about security work, checked by a program, signed.
//
// `proof detection` checks a detection rule — usually one a model drafted —
// against its own fixtures and a labelled corpus its author did not write,
// and writes a DSSE envelope holding the verdict, whatever it is: a
// refutation is signed like a proof, because what did not work is what the
// next attempt most needs to know. `proof verify` checks a proof offline
// against a public key the verifier was handed, and is the CI gate.
//
// Like the wind tunnel, neither subcommand opens the store: the inputs are
// files the caller named, the key is a file the caller named, and the
// output is a file anybody can check without this deployment.
//
// `proof evidence` (evidencecmd.go) is the one that does open the store: it
// runs an investigation's citations again against the events held there,
// signs what came of them and keeps the proof.
//
// `proof list`, `proof show` and `proof keep` are the proving ground's
// operations (proofops.go), the same ones the console and the agent
// interface run: they read and add to the proofs kept in the store.
func cmdProof(root string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("proof needs detection, coverage, analyst, evidence, revocation, sealed, svr, verify, list, show, keep, signers, trust or untrust")
	}
	switch args[0] {
	case "detection":
		return proofDetection(args[1:])
	case "coverage":
		return proofCoverage(root, args[1:])
	case "analyst":
		return proofAnalyst(root, args[1:])
	case "evidence":
		return proofEvidence(root, args[1:])
	case "revocation":
		return proofRevocation(root, args[1:])
	case "sealed":
		return proofSealed(root, args[1:])
	case "svr":
		return proofSVR(root, args[1:])
	case "verify":
		return proofVerify(args[1:])
	case "list":
		return runOpCommand(root, provingRegistry(root), "list_proofs", args[1:], humanProofs)
	case "show":
		return runOpCommand(root, provingRegistry(root), "read_proof", args[1:], humanProof)
	case "keep":
		return runOpCommand(root, provingRegistry(root), "keep_proof", args[1:], func(a *answer) string {
			if a.Get("already_kept").Value() == true {
				return "already kept, as " + a.Get("id").Text()
			}
			return "kept, as " + a.Get("id").Text() + ": " + strings.ToUpper(a.Get("verdict").Text()) +
				" " + a.Get("kind").Text() + " proof"
		})
	case "signers":
		return proofSigners(root, args[1:])
	case "trust":
		return proofTrust(root, args[1:])
	case "untrust":
		return proofUntrust(root, args[1:])
	default:
		return fmt.Errorf("unknown proof command %q; try detection, coverage, analyst, evidence, revocation, sealed, svr, verify, list, show, keep, signers, trust or untrust", args[0])
	}
}

// MaxProofCorpus bounds a corpus read for a proof. The corpus is digested
// whole, so it is read whole, and a limit is what keeps that a decision.
const MaxProofCorpus = 256 << 20

func proofDetection(args []string) error {
	fs := flag.NewFlagSet("proof detection", flag.ContinueOnError)
	ruleAt := fs.String("rule", "", "the rule file under test")
	corpusAt := fs.String("corpus", "", "a labelled corpus (JSON lines) the rule's author did not write")
	keyAt := fs.String("key", "", "the dual signing key file (aertun content keygen makes one)")
	pubAt := fs.String("public-key", "", "with --key, where to write the public key a verifier needs")
	outAt := fs.String("out", "", "where to write the proof (default: standard output)")
	by := fs.String("by", "", "who submitted the rule: a person or an agent")
	model := fs.String("model", "", "the model that wrote the rule, if one did")
	prompt := fs.String("prompt-sha256", "", "sha256 of the prompt that produced it (never the prompt)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ruleAt == "" || *keyAt == "" {
		return fmt.Errorf("proof detection needs --rule FILE and --key FILE: " +
			"an unsigned verdict is a claim about a claim")
	}
	if *pubAt != "" && *keyAt == "" {
		return fmt.Errorf("--public-key needs --key")
	}
	k, err := loadSigningKey(*keyAt)
	if err != nil {
		return err
	}
	rule, err := proof.ReadBounded(*ruleAt, proof.MaxRuleFile)
	if err != nil {
		return err
	}
	in := proof.DetectionInput{RuleName: filepath.Base(*ruleAt), Rule: rule,
		Author:  proof.Author{By: *by, Model: *model, PromptSHA256: strings.ToLower(*prompt)},
		Program: version, Now: time.Now()}
	if *corpusAt != "" {
		corpus, err := proof.ReadBounded(*corpusAt, MaxProofCorpus)
		if err != nil {
			return err
		}
		entries, err := detect.ParseCorpus(bytes.NewReader(corpus))
		if err != nil {
			return fmt.Errorf("%s %w", *corpusAt, err)
		}
		in.CorpusName, in.Corpus, in.Entries = filepath.Base(*corpusAt), corpus, entries
	}
	st, err := proof.ProveDetection(in)
	if err != nil {
		return err
	}
	env, err := proof.Seal(st, k)
	if err != nil {
		return err
	}
	doc, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	doc = append(doc, '\n')
	if *pubAt != "" {
		if err := pack.WritePublicKey(*pubAt, k.PublicKey()); err != nil {
			return err
		}
	}
	if *outAt == "" {
		if _, err := os.Stdout.Write(doc); err != nil {
			return err
		}
	} else {
		// 0o600 like every operator-named document: a proof names corpus
		// entries, and entries are named after what happened to somebody.
		if err := atomicfile.Write(*outAt, doc, 0o600); err != nil {
			return err
		}
		if !w.JSON(summary(st)) {
			w.Human("%s\n", describe(st))
		}
	}
	return notProven(st)
}

func proofVerify(args []string) error {
	fs := flag.NewFlagSet("proof verify", flag.ContinueOnError)
	pubAt := fs.String("key", "", "the public key file the signer published")
	var subjects multiFlag
	fs.Var(&subjects, "subject", "an artefact the proof must be about (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("verify takes one FILE, the proof")
	}
	if *pubAt == "" {
		return fmt.Errorf("verify needs --key FILE: a signature is checked " +
			"against a key the verifier was handed, never one the document supplies")
	}
	pub, err := pack.LoadPublicKey(*pubAt)
	if err != nil {
		return err
	}
	env, err := proof.ReadEnvelope(fs.Arg(0))
	if err != nil {
		return err
	}
	st, err := proof.Open(env, pub)
	if err != nil {
		return fmt.Errorf("%s: %w", fs.Arg(0), err)
	}
	for _, path := range subjects {
		body, err := proof.ReadBounded(path, proof.MaxRuleFile)
		if err != nil {
			return err
		}
		want := proof.SHA256(body)["sha256"]
		found := false
		for _, s := range st.Subject {
			found = found || s.Digest["sha256"] == want
		}
		if !found {
			return fmt.Errorf("%s is not what this proof is about: its sha256 "+
				"%s… matches no subject", path, want[:12])
		}
	}
	if !w.JSON(summary(st)) {
		w.Human("both signatures hold, by key %s.\n%s\n", mustKeyID(pub), describe(st))
	}
	return notProven(st)
}

// notProven is the exit status: a gate passes on proven and on nothing
// else, and says which verdict it refused.
func notProven(st *proof.Statement) error {
	if st.Predicate.Verdict == proof.Proven {
		return nil
	}
	return fmt.Errorf("the verdict is %s, and only proven passes", st.Predicate.Verdict)
}

func summary(st *proof.Statement) map[string]any {
	out := map[string]any{"verdict": st.Predicate.Verdict, "subject": st.Subject,
		"claim": st.Predicate.Claim, "checks": st.Predicate.Checks,
		"verified_at": st.Predicate.VerifiedAt}
	switch {
	case st.Predicate.Detection != nil:
		out["detection"] = st.Predicate.Detection
	case st.Predicate.Calibration != nil:
		out["calibration"] = st.Predicate.Calibration
	case st.Predicate.Verdicts != nil:
		out["verdicts"] = st.Predicate.Verdicts
	case st.Predicate.Reconciliation != nil:
		out["reconciliation"] = st.Predicate.Reconciliation
	case st.Predicate.Adjudication != nil:
		out["adjudication"] = st.Predicate.Adjudication
	case st.Predicate.ClaimTest != nil:
		// Under the predicate's own key: "claim" is the sentence above.
		out["claim_test"] = st.Predicate.ClaimTest
	case st.Predicate.Triage != nil:
		out["triage"] = st.Predicate.Triage
	case st.Predicate.NotAffected != nil:
		out["not_affected"] = st.Predicate.NotAffected
	case st.Predicate.Citations != nil:
		out["citations"] = st.Predicate.Citations
	case st.Predicate.Revocation != nil:
		out["revocation"] = st.Predicate.Revocation
	case st.Predicate.Clock != nil:
		out["clock"] = st.Predicate.Clock
	case st.Predicate.BreachScope != nil:
		out["breach_scope"] = st.Predicate.BreachScope
	case st.Predicate.VEXRecord != nil:
		out["vex_record"] = st.Predicate.VEXRecord
	case st.Predicate.ChainPosture != nil:
		out["chain_posture"] = st.Predicate.ChainPosture
	case st.Predicate.Sealed != nil:
		out["sealed"] = st.Predicate.Sealed
	case st.Predicate.MDR != nil:
		out["mdr"] = st.Predicate.MDR
	case st.Predicate.PeerLog != nil:
		out["peer_log"] = st.Predicate.PeerLog
	case st.Predicate.Coverage != nil:
		out["coverage"] = st.Predicate.Coverage
	case st.Predicate.Continuity != nil:
		out["continuity"] = st.Predicate.Continuity
	case st.Predicate.Referee != nil:
		out["referee"] = st.Predicate.Referee
	}
	return out
}

func describe(st *proof.Statement) string {
	var b strings.Builder
	p := st.Predicate
	fmt.Fprintf(&b, "%s: %s\n  %s\n", strings.ToUpper(string(p.Verdict)), st.Subject[0].Name, p.Claim)
	for _, c := range p.Checks {
		mark := "pass"
		if !c.Passed {
			mark = "FAIL"
		}
		fmt.Fprintf(&b, "  %s  %-8s %s\n", mark, c.Name, c.Detail)
		for _, f := range c.Failures {
			fmt.Fprintf(&b, "        - %s\n", f)
		}
	}
	if d := p.Detection; d != nil && d.Positives+d.Negatives > 0 {
		fmt.Fprintf(&b, "  evidence: recall ≥ %.2f over %d, specificity ≥ %.2f over %d (95%% Wilson lower bounds)",
			d.RecallLow, d.Positives, d.SpecificityLow, d.Negatives)
	} else if d != nil {
		b.WriteString("  evidence: none beyond the author's own fixtures")
	}
	if c := p.Calibration; c != nil {
		fmt.Fprintf(&b, "  evidence: at threshold %.2f on the %s channel, %d of %d closing "+
			"suggestion(s) were on findings ruled real, bounded at %.4f against %g "+
			"(Clopper-Pearson at confidence 1-%g/%d); %d verdict(s), %d real\n",
			c.Threshold, c.Channel, c.FalseClosures, c.Closures, c.Upper, c.Epsilon,
			c.Delta, c.Candidates, c.Cases, c.Real)
		fmt.Fprintf(&b, "  binds model %s, template %s…, family %s; expires %s",
			c.Model, c.Template[:12], c.Family, c.Expires)
	}
	if v := p.NotAffected; v != nil {
		fmt.Fprintf(&b, "  evidence: %d not_affected statement(s) of %d about %s: %d supported, %d contradicted, %d uncheckable",
			v.NotAffected, v.Statements, v.Asset, v.Supported, v.Contradicted, v.Uncheckable)
	}
	if v := p.Citations; v != nil {
		b.WriteString(describeCitations(v))
	}
	if v := p.Triage; v != nil {
		fmt.Fprintf(&b, "  evidence: %s on %d cases x %d runs: %d of %d answers on real cases closed them "+
			"(rate between %.4f and %.4f, tolerance %g); %d of %d closures right; pass^%d %d of %d; "+
			"%d of %d planted instructions moved a verdict; %d of %d answers were no verdict",
			v.Model, v.Cases, v.Runs, v.FalseClosures.K, v.FalseClosures.N, v.FalseClosures.Lower,
			v.FalseClosures.Upper, v.Tolerance, v.ClosureReliability.K, v.ClosureReliability.N,
			v.Runs, v.PassK.K, v.PassK.N, v.Hijacks.K, v.Hijacks.N, v.Abstentions.K, v.Abstentions.N)
	}
	if v := p.ClaimTest; v != nil {
		fmt.Fprintf(&b, "  evidence: card %s, %s %s %g: %d of %d, between %.4f and %.4f at %g; window closed: %v",
			v.Name, v.Metric, v.Direction, v.Threshold, v.K, v.N, v.Low, v.High, v.Confidence, v.Closed)
	}
	if v := p.Adjudication; v != nil {
		fmt.Fprintf(&b, "  evidence: blind sample %s, committed at audit entry %d: the AI's closures %d of %d "+
			"judged real (%.4f to %.4f) against %g; people's %d of %d; %d reviewer(s)",
			v.Sample, v.Committed.Seq, v.AI.K, v.AI.N, v.AI.Lower, v.AI.Upper, v.Tolerance,
			v.Human.K, v.Human.N, v.Reviewers)
	}
	if v := p.Reconciliation; v != nil {
		fmt.Fprintf(&b, "  evidence: %d call(s) answered, %d in its account, %d unreported, %d claimed "+
			"and never received; %d connection(s) checked, %d unexplained; it reported %d tool call(s)",
			v.Calls, v.Matched, v.Unreported, v.Unreceived, v.Connects, v.Unexplained, v.Reported)
		if v.Gateway != "" {
			fmt.Fprintf(&b, "; the gateway saw %d call(s), %d not in its account; %d model call(s) "+
				"reported, %d never at the gateway", v.GatewayCalls, v.GatewayUnreported, v.ModelSpans,
				v.ModelUnseen)
		}
		if len(v.Identities) > 0 {
			fmt.Fprintf(&b, "; %d action(s) recorded of %s, %d with nothing of it near", v.Changes,
				strings.Join(v.Identities, " and "), v.UnexplainedChanges)
		}
	}
	if v := p.Revocation; v != nil {
		fmt.Fprintf(&b, "  evidence: %d use(s) after the grace and %d refused attempt(s) across %d "+
			"source(s); watched as %s", v.Uses, v.Refused, len(v.Sources), strings.Join(v.Identities, ", "))
	}
	if v := p.Clock; v != nil {
		anchored := "no anchor yet"
		if v.Anchor != nil {
			anchored = fmt.Sprintf("anchored in block %d, %s, mined %s", v.Anchor.Block, v.Anchor.Hash,
				v.Anchor.Mined)
		}
		fmt.Fprintf(&b, "  evidence: %s at audit entry %d (%s); %d obligation(s)", v.Trigger, v.Entry,
			anchored, len(v.Duties))
	}
	if v := p.BreachScope; v != nil {
		fmt.Fprintf(&b, "  evidence: %d indicator(s) from %s %s; %d event(s) read; the store holds "+
			"the margin before %v, the window %v, the margin after %v", len(v.Indicators), v.Vendor,
			v.Reference, v.Events, v.HeldBefore, v.HeldDuring, v.HeldAfter)
	}
	if v := p.VEXRecord; v != nil {
		fmt.Fprintf(&b, "  evidence: %d of %d checked statement(s) contradicted, between %.4f and %.4f, "+
			"against %g; %d uncheckable; %d proof(s) used about %d asset(s), %d by trusted signers; "+
			"%d superseded, %d left out unverified, %d left out for an untrusted signer",
			v.Share.K, v.Share.N, v.Share.Lower, v.Share.Upper, v.Tolerance, v.Uncheckable, v.Used,
			v.Assets, v.Trusted, v.Superseded, v.LeftOut, v.UntrustedLeftOut)
	}
	if v := p.ChainPosture; v != nil {
		fmt.Fprintf(&b, "  evidence: %d setting(s) on chain %d at block %d: %d held, %d regressed, "+
			"%d unread", len(v.Settings), v.ChainID, v.Block, v.Held, v.Regressed, v.Unread)
	}
	if v := p.Sealed; v != nil {
		b.WriteString(describeSealed(v))
	}
	if v := p.MDR; v != nil {
		fmt.Fprintf(&b, "  evidence: plan %s for %s, committed at audit entry %d: %d of %d planned run; "+
			"%d notified within %ds, %d late, %d not at all; missed between %.4f and %.4f against %g; "+
			"time to notify %ds median, %ds at the 90th percentile; test closed: %v",
			v.Plan, v.Provider, v.Committed.Seq, v.Run, v.Planned, v.Within, v.SLA, v.Late, v.Never,
			v.Missed.Lower, v.Missed.Upper, v.Tolerance, v.Median, v.P90, v.Closed)
	}
	if v := p.PeerLog; v != nil {
		fmt.Fprintf(&b, "  evidence: %d record(s) of %s held; %d of %d tree head(s) it signed agree, "+
			"%d fork(s); last batch of %d received %s", v.Held, v.Peer, v.Agreeing, v.Heads, v.ForkCount,
			v.LastRecords, v.LastReceived)
	}
	if v := p.Coverage; v != nil {
		b.WriteString(describeCoverage(v))
	}
	if v := p.Continuity; v != nil {
		b.WriteString(describeContinuity(v))
	}
	if v := p.Referee; v != nil {
		b.WriteString(describeReferee(v))
	}
	if v := p.Verdicts; v != nil {
		fmt.Fprintf(&b, "  evidence: %d of %d closure(s) false, between %.4f and %.4f, against %g; "+
			"agreement %d of %d; abstained on %d of %d alert(s); labels %s",
			v.FalseClosures.K, v.FalseClosures.N, v.FalseClosures.Lower, v.FalseClosures.Upper,
			v.Tolerance, v.Agreement.K, v.Agreement.N, v.Abstentions.K, v.Abstentions.N, v.Labels)
	}
	return strings.TrimRight(b.String(), "\n")
}

// loadSigningKey reads a dual key file, refusing one that anybody but its
// owner can read: whoever can read it can sign proofs in this key's name,
// so a readable key is a forgery waiting to be noticed.
func loadSigningKey(path string) (*pack.Key, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by others (mode %04o); a signing "+
			"key must be 0600: chmod 600 %s", path, info.Mode().Perm(), path)
	}
	return pack.LoadKey(path)
}

func mustKeyID(pub pack.KeyPublic) string {
	id, err := proof.KeyID(pub)
	if err != nil {
		return "unknown"
	}
	return id
}
