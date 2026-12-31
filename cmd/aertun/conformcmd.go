// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/aep"
	"github.com/aertun/aertun/internal/pack"
	"github.com/aertun/aertun/internal/recall"
	"github.com/aertun/aertun/spec/aep/v1/vectors"
	recallvectors "github.com/aertun/aertun/spec/recall/v1/vectors"
)

// `aertun conform`: the evidence protocol's test vectors (spec/aep/v1) and
// the recall certificate's (spec/recall/v1), run against this program's
// verifier or any other. A verifier conforms when it accepts every vector
// marked valid and refuses every other. A recall vector is the one that
// carries a certificate.
//
// Another implementation is run as a command given one vector file per
// run, with no shell between: it must exit 0 exactly when it accepts.

const conformUsage = `usage: aertun conform [--vectors DIR] [--verifier "CMD ARG..."] [--timeout 30s]`

// MaxVector bounds a vector file.
const MaxVector = 1 << 20

func cmdConform(args []string) error {
	fset := flag.NewFlagSet("conform", flag.ContinueOnError)
	dir := fset.String("vectors", "", "a directory of vectors (default: the protocol's and the recall certificate's, built in)")
	verifier := fset.String("verifier", "", "a verifier to run on each vector file, split on spaces, never through a shell")
	timeout := fset.Duration("timeout", 30*time.Second, "how long one run of the verifier may take")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if fset.NArg() != 0 {
		return errors.New(conformUsage)
	}
	// Each suite's files, named as the report shows them.
	type suite struct {
		prefix string
		files  fs.FS
	}
	suites := []suite{{"", vectors.FS}, {"recall/", recallvectors.FS}}
	if *dir != "" {
		suites = []suite{{"", os.DirFS(*dir)}}
	}
	type vectorFile struct {
		suite suite
		name  string
	}
	var all []vectorFile
	for _, s := range suites {
		names, err := fs.Glob(s.files, "*.json")
		if err != nil {
			return err
		}
		sort.Strings(names)
		for _, n := range names {
			all = append(all, vectorFile{s, n})
		}
	}
	if len(all) == 0 {
		return errors.New("no vectors (*.json) to run")
	}
	var cmd []string
	if *verifier != "" {
		cmd = strings.Fields(*verifier)
	}
	scratch := ""
	if cmd != nil && *dir == "" {
		// A command reads files, and the built-in vectors are not files.
		var err error
		if scratch, err = os.MkdirTemp("", "aertun-conform-"); err != nil {
			return err
		}
		defer os.RemoveAll(scratch)
	}
	type row struct {
		Name     string `json:"name"`
		Valid    bool   `json:"valid"`
		Accepted bool   `json:"accepted"`
		Pass     bool   `json:"pass"`
		Detail   string `json:"detail,omitempty"`
	}
	var rows []row
	failed := 0
	for _, f := range all {
		name := f.suite.prefix + f.name
		body, err := fs.ReadFile(f.suite.files, f.name)
		if err != nil {
			return err
		}
		if len(body) > MaxVector {
			return fmt.Errorf("%s is past %d bytes", name, MaxVector)
		}
		valid, check, err := readVector(body)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		var accepted bool
		var detail string
		if cmd == nil {
			err := check()
			accepted = err == nil
			if err != nil {
				detail = err.Error()
			}
		} else {
			path := filepath.Join(*dir, f.name)
			if scratch != "" {
				path = filepath.Join(scratch, strings.ReplaceAll(name, "/", "-"))
				if err := os.WriteFile(path, body, 0o600); err != nil {
					return err
				}
			}
			accepted, detail = runVerifier(cmd, path, *timeout)
		}
		r := row{Name: name, Valid: valid, Accepted: accepted, Pass: accepted == valid, Detail: detail}
		if !r.Pass {
			failed++
		}
		rows = append(rows, r)
	}
	if !w.JSON(map[string]any{"vectors": rows, "failed": failed}) {
		for _, r := range rows {
			mark := "pass"
			if !r.Pass {
				mark = "FAIL"
			}
			want := "accept"
			if !r.Valid {
				want = "refuse"
			}
			w.Human("%s  %-44s should %s", mark, r.Name, want)
			if !r.Pass && r.Detail != "" {
				w.Human(": %s", r.Detail)
			}
			w.Human("\n")
		}
		w.Human("%d of %d vectors as the protocol requires\n", len(rows)-failed, len(rows))
	}
	if failed > 0 {
		return fmt.Errorf("%d vectors were not decided as the protocol requires", failed)
	}
	return nil
}

// readVector reads one vector of either suite: whether it is valid, and
// how this program's own verifier checks it.
func readVector(body []byte) (bool, func() error, error) {
	var probe struct {
		Certificate *string `json:"certificate"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return false, nil, err
	}
	if probe.Certificate != nil {
		var v struct {
			Valid       bool           `json:"valid"`
			PublicKey   pack.KeyPublic `json:"public_key"`
			Certificate string         `json:"certificate"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			return false, nil, err
		}
		return v.Valid, func() error {
			_, err := recall.Verify([]byte(v.Certificate), v.PublicKey)
			return err
		}, nil
	}
	var v aep.Vector
	if err := json.Unmarshal(body, &v); err != nil {
		return false, nil, err
	}
	return v.Valid, func() error { return aep.CheckVector(v) }, nil
}

// runVerifier runs another implementation on one vector: exit 0 accepts.
func runVerifier(cmd []string, path string, timeout time.Duration) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, cmd[0], append(cmd[1:], path)...)
	out, err := c.CombinedOutput()
	if ctx.Err() != nil {
		return false, "the verifier ran past " + timeout.String()
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return false, err.Error()
	}
	detail := strings.TrimSpace(string(out))
	if len(detail) > 300 {
		detail = detail[:300] + "…"
	}
	return err == nil, detail
}
