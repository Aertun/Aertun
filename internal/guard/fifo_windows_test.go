// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: Apache-2.0

package guard

import "errors"

func mkfifo(string) error { return errors.New("no named pipes in the file system here") }
