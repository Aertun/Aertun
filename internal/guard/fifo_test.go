// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package guard

import "syscall"

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }
