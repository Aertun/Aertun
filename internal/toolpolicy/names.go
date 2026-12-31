// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package toolpolicy

// Member names, as the parsers downstream read them.
//
// RFC 8785 refuses two members of one name, and a server that reads names
// exactly then reads what was examined here. A server written in Go with
// encoding/json does not read names exactly: it matches a member to a
// field whatever its case, under Unicode simple folding (so "paramſ" is
// params), and the last such member wins. Given {"path":"/tmp/x",
// "PATH":"/etc/cron.d/x"}, a policy reading path sees /tmp and the server
// writes /etc. So two members whose names fold alike are refused, in any
// object at any depth, and with that settled a policy's field is found
// whatever its case: a lone "Path" is the path a folding server reads.

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"unicode"
)

// FoldKey is the name every spelling that folds alike shares: each rune
// replaced by the smallest rune in its simple-folding orbit.
func FoldKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		min := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < min {
				min = f
			}
		}
		b.WriteRune(min)
	}
	return b.String()
}

// CheckNames refuses a JSON value, as decoded, in which an object has two
// members whose names fold alike.
func CheckNames(v any) error {
	switch x := v.(type) {
	case map[string]any:
		seen := make(map[string]string, len(x))
		for k, e := range x {
			f := FoldKey(k)
			if other, ok := seen[f]; ok {
				return fmt.Errorf("the members %q and %q differ only in case, and a server may read either", other, k)
			}
			seen[f] = k
			if err := CheckNames(e); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range x {
			if err := CheckNames(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// lookup finds a member by its exact name, or else by its folded one.
func lookup(m map[string]any, name string) (string, any, bool) {
	if v, ok := m[name]; ok {
		return name, v, true
	}
	f := FoldKey(name)
	for k, v := range m {
		if FoldKey(k) == f {
			return k, v, true
		}
	}
	return "", nil, false
}

// exactMembers refuses an object any of whose member names is not
// byte-equal to a json tag of the struct v points to. Go's decoder alone
// would match "TOOLS" to tools, and a policy whose reviewer reads one
// value would mean another.
func exactMembers(b []byte, v any) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	allowed := map[string]bool{}
	t := reflect.TypeOf(v).Elem()
	for i := 0; i < t.NumField(); i++ {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "" {
			allowed[name] = true
		}
	}
	for k := range m {
		if !allowed[k] {
			return fmt.Errorf("unknown member %q (names are exact)", k)
		}
	}
	return nil
}
