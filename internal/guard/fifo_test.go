// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package guard

import "syscall"

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }
