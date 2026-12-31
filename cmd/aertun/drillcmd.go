// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

// `aertun drill TOOL`: an MCP tool's declared undo proved on a canary
// (internal/inverse). The server is started from --server with no shell;
// the state is read, the call made with --args, the state read again, the
// undo run, and the state read a third time. The attestation is signed,
// written to --out, and recorded (drill.done), and a recall says of each
// undo it runs whether, and when, it was drilled: a failing drill keeps a
// recall from running it at all.
//
// `aertun drill verify FILE --public-key F` checks an attestation offline.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/inverse"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/scitt"
	"github.com/aertun/aertun/internal/toolpolicy"
)

const drillUsage = `usage:
  aertun drill TOOL --inverses F --server "COMMAND" --args JSON --key F --issuer URI --out F [--window 720h]
  aertun drill verify FILE --public-key F`

func cmdDrill(root string, args []string) error {
	if len(args) > 0 && args[0] == "verify" {
		return drillVerify(args[1:])
	}
	fs := flag.NewFlagSet("drill", flag.ContinueOnError)
	specAt := fs.String("inverses", "", "the server's inverse spec (aertun/inverse/v1)")
	server := fs.String("server", "", "the server's command, split on spaces and started with no shell: point it at a canary")
	argsJSON := fs.String("args", "", "the call's arguments, a JSON object: a canary the call changes")
	keyAt := fs.String("key", "", "the dual signing key the attestation is signed with")
	issuer := fs.String("issuer", "", "who signs the attestation: this deployment's identifier, a URI")
	outAt := fs.String("out", "", "where to write the attestation")
	window := fs.Duration("window", 30*24*time.Hour, "how long the attestation counts as fresh")
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) != 1 || *specAt == "" || *server == "" || *argsJSON == "" || *keyAt == "" || *issuer == "" || *outAt == "" {
		return errors.New(drillUsage)
	}
	if *window < time.Hour || *window > 366*24*time.Hour {
		return errors.New("--window is between 1h and 366 days")
	}
	if err := scitt.CheckClaim("issuer", *issuer); err != nil {
		return err
	}
	caller := resolveCaller(root, flagToken)
	// Tune, as the proxy: it makes calls on a server in this deployment's
	// name and signs what came of them.
	if err := authorise(root, caller, auth.ActTune, auth.AreaSecurity); err != nil {
		return err
	}
	b, err := readPolicy(*specAt)
	if err != nil {
		return err
	}
	spec, err := inverse.Parse(b)
	if err != nil {
		return fmt.Errorf("%s: %w", *specAt, err)
	}
	tool, ok := spec.Tools[pos[0]]
	if !ok {
		return fmt.Errorf("%s names no tool %q", *specAt, pos[0])
	}
	callArgs, err := toolpolicy.DecodeArgs([]byte(*argsJSON))
	if err != nil {
		return fmt.Errorf("--args: %w", err)
	}
	k, err := loadSigningKey(*keyAt)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(*outAt); err == nil {
		return fmt.Errorf("%s already exists; an attestation is not written over another", *outAt)
	}
	if fi, err := os.Stat(filepath.Dir(*outAt)); err != nil || !fi.IsDir() {
		return fmt.Errorf("the attestation's directory %s is not there", filepath.Dir(*outAt))
	}
	c, err := inverse.Start(strings.Fields(*server), serverEnv(os.Environ()), 30*time.Second)
	if err != nil {
		return err
	}
	r := inverse.Drill(c, pos[0], tool, callArgs)
	c.Close()
	now := time.Now().UTC()
	a := inverse.Attestation{At: now, FreshUntil: now.Add(*window), By: caller.Name, Issuer: *issuer, Target: spec.Target,
		Tool: pos[0], Spec: tool.Digest(), Posture: tool.Posture, Server: c.Server, DrillResult: r}
	sealed, err := inverse.SealDrill(a, k)
	if err != nil {
		return err
	}
	if err := writeNew(*outAt, sealed); err != nil {
		return err
	}
	sum := sha256.Sum256(sealed)
	if err := recordE(root, caller.auditRecord("drill.done", spec.Target, audit.Success, map[string]string{
		"target": spec.Target, "tool": pos[0], "spec_sha256": a.Spec, "result": r.Result,
		"fresh_until": a.FreshUntil.Format(time.RFC3339), "server": c.Server,
		"attestation_sha256": hex.EncodeToString(sum[:])})); err != nil {
		return err
	}
	if !w.JSON(a) {
		w.Human("%s: %s%s%s on %s (%s): %s\n", pos[0], bold, r.Result, reset, spec.Target, c.Server, r.Why)
	}
	switch r.Result {
	case inverse.DrillPass, inverse.DrillNotDrillable:
		return nil
	}
	return fmt.Errorf("the drill did not pass: %s", r.Why)
}

// drillVerify checks an attestation offline against a trusted key.
func drillVerify(args []string) error {
	fs := flag.NewFlagSet("drill verify", flag.ContinueOnError)
	pubAt := fs.String("public-key", "", "the signer's public key")
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) != 1 || *pubAt == "" {
		return errors.New(drillUsage)
	}
	pub, err := pack.LoadPublicKey(*pubAt)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	a, err := inverse.VerifyDrill(b, pub)
	if err != nil {
		return err
	}
	if !w.JSON(a) {
		w.Human("verified: %s drilled %s on %s at %s: %s, fresh until %s\n", a.Issuer, a.Tool, a.Target,
			a.At.Format(time.RFC3339), a.Result, a.FreshUntil.Format(time.RFC3339))
	}
	return nil
}
