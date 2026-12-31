// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"sync"
	"time"

	"github.com/aertun/aertun/internal/auth"
)

// Keeping a long-running server's credentials current.
//
// The store is one directory shared by the server and every command-line
// invocation, and a credential revoked by one has to stop working in the
// other without a restart.
//
// A stat rather than a watch. fsnotify is a dependency this program does not
// have, and a poll on a timer has a staleness window by construction. A stat
// is a few microseconds, happens on the request that is about to make a
// decision, and reloads only when the file has actually changed — so the
// common case costs one syscall and no parsing.
func tokenReloader(root string, ts *auth.TokenStore) func() {
	var (
		mu      sync.Mutex
		lastMod time.Time
		lastLen int64
	)
	path := tokensPath(root)
	return func() {
		mu.Lock()
		defer mu.Unlock()

		fi, err := os.Stat(path)
		if err != nil {
			// Gone or unreadable. Deliberately not clearing the in-memory
			// set: a store whose token file has been deleted should keep
			// enforcing what it last knew, because the alternative is that
			// removing a file is a way to make every credential invalid and
			// lock everybody out at once.
			return
		}
		// Size as well as time. A same-second write of a same-size file is the
		// case mtime alone misses, and revocation writes a file that is very
		// nearly the same size as the one before it.
		if fi.ModTime().Equal(lastMod) && fi.Size() == lastLen {
			return
		}
		var fresh auth.TokenStore
		if err := loadJSON(path, &fresh); err != nil {
			// A half-written file, most likely: another process is mid-save.
			// Keeping what we have and trying again next request is right —
			// the write is atomic, so the next stat will see the finished one.
			return
		}
		lastMod, lastLen = fi.ModTime(), fi.Size()
		ts.Replace(fresh.Tokens)
	}
}
