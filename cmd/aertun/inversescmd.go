// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

// `aertun inverses`: the reversibility registry (internal/reversibility).
//
//	index DIR     every inverse spec, drill attestation and policy under DIR,
//	              by path, kind and digest, in an index signed as the registry
//	verify INDEX  the index checked against the registry's key, and with
//	              --dir each file held to it
//	install INDEX the files of a verified index copied into the store
//	              (inverse/registry), each the one the registry signed, for
//	              the proxy's --inverses and its --policy to name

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

	"github.com/aertun/aertun/internal/atomicfile"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/proof"
	"github.com/aertun/aertun/internal/reversibility"
	"github.com/aertun/aertun/internal/scitt"
)

const inversesUsage = `usage:
  aertun inverses index DIR --name URI --key F --issuer URI --out F
  aertun inverses verify INDEX --public-key F [--dir DIR]
  aertun inverses install INDEX --public-key F --dir DIR`

// registryDir is where installed registry files are kept.
func registryDir(root string) string { return filepath.Join(root, "inverse", "registry") }

func cmdInverses(root string, args []string) error {
	if len(args) == 0 {
		return errors.New(inversesUsage)
	}
	switch args[0] {
	case "index":
		return inversesIndex(root, args[1:])
	case "verify":
		return inversesVerify(args[1:])
	case "install":
		return inversesInstall(root, args[1:])
	}
	return errors.New(inversesUsage)
}

func inversesIndex(root string, args []string) error {
	fs := flag.NewFlagSet("inverses index", flag.ContinueOnError)
	name := fs.String("name", "", "the registry's name, a URI")
	keyAt := fs.String("key", "", "the registry's dual signing key")
	issuer := fs.String("issuer", "", "who signs the index, a URI")
	outAt := fs.String("out", "", "where to write the index")
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) != 1 || *name == "" || *keyAt == "" || *issuer == "" || *outAt == "" {
		return errors.New(inversesUsage)
	}
	for _, c := range []struct{ what, v string }{{"name", *name}, {"issuer", *issuer}} {
		if err := scitt.CheckClaim(c.what, c.v); err != nil {
			return err
		}
	}
	// Tune: it signs, in the registry's name, what a deployment will undo by.
	if err := authorise(root, resolveCaller(root, flagToken), auth.ActTune, auth.AreaSecurity); err != nil {
		return err
	}
	k, err := loadSigningKey(*keyAt)
	if err != nil {
		return err
	}
	idx, err := reversibility.Build(pos[0], *name, *issuer, time.Now())
	if err != nil {
		return err
	}
	b, err := reversibility.Seal(idx, k)
	if err != nil {
		return err
	}
	if err := writeNew(*outAt, b); err != nil {
		return err
	}
	if !w.JSON(idx) {
		w.Human("indexed %d file(s) under %s as %s\n", len(idx.Entries), pos[0], *name)
	}
	return nil
}

// readIndex reads and verifies an index file against the registry's key.
func readIndex(indexAt, pubAt string) (*reversibility.Index, []byte, error) {
	pub, err := pack.LoadPublicKey(pubAt)
	if err != nil {
		return nil, nil, err
	}
	b, err := proof.ReadBounded(indexAt, reversibility.MaxIndex)
	if err != nil {
		return nil, nil, err
	}
	idx, err := reversibility.Verify(b, pub)
	return idx, b, err
}

func inversesVerify(args []string) error {
	fs := flag.NewFlagSet("inverses verify", flag.ContinueOnError)
	pubAt := fs.String("public-key", "", "the registry's public key")
	dir := fs.String("dir", "", "the registry's files, each held to the index")
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) != 1 || *pubAt == "" {
		return errors.New(inversesUsage)
	}
	idx, _, err := readIndex(pos[0], *pubAt)
	if err != nil {
		return err
	}
	var problems []string
	if *dir != "" {
		problems = reversibility.Check(idx, *dir)
	}
	if !w.JSON(map[string]any{"index": idx, "problems": problems}) {
		w.Human("verified: %s, signed by %s at %s, names %d file(s)\n", idx.Name, idx.Issuer,
			idx.At.Format(time.RFC3339), len(idx.Entries))
		for _, p := range problems {
			w.Human("  %s%s%s\n", yellow, p, reset)
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d file(s) are not what the registry signed", len(problems))
	}
	return nil
}

func inversesInstall(root string, args []string) error {
	fs := flag.NewFlagSet("inverses install", flag.ContinueOnError)
	pubAt := fs.String("public-key", "", "the registry's public key")
	dir := fs.String("dir", "", "the registry's files")
	pos, rest := leadingArgs(args, 1)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	pos = append(pos, fs.Args()...)
	if len(pos) != 1 || *pubAt == "" || *dir == "" {
		return errors.New(inversesUsage)
	}
	caller := resolveCaller(root, flagToken)
	// Tune: what is installed decides how calls are undone, and are held.
	if err := authorise(root, caller, auth.ActTune, auth.AreaSecurity); err != nil {
		return err
	}
	idx, raw, err := readIndex(pos[0], *pubAt)
	if err != nil {
		return err
	}
	if problems := reversibility.Check(idx, *dir); len(problems) > 0 {
		return fmt.Errorf("nothing was installed: %s", strings.Join(problems, "; "))
	}
	dest := registryDir(root)
	for _, e := range idx.Entries {
		b, err := proof.ReadBounded(filepath.Join(*dir, filepath.FromSlash(e.Path)), reversibility.MaxFile)
		if err != nil {
			return err
		}
		// Read again and held again: what is written is what was checked.
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != e.SHA256 {
			return fmt.Errorf("%s changed while it was installed", e.Path)
		}
		to := filepath.Join(dest, filepath.FromSlash(e.Path))
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return err
		}
		if err := atomicfile.Write(to, b, 0o600); err != nil {
			return err
		}
	}
	sum := sha256.Sum256(raw)
	if err := recordE(root, caller.auditRecord("inverses.install", idx.Name, audit.Success, map[string]string{
		"registry": idx.Name, "issuer": idx.Issuer, "files": fmt.Sprint(len(idx.Entries)),
		"index_sha256": hex.EncodeToString(sum[:])})); err != nil {
		return err
	}
	if !w.JSON(idx) {
		w.Human("installed %d file(s) from %s into %s\n", len(idx.Entries), idx.Name, dest)
	}
	return nil
}
