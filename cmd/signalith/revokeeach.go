// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io/fs"
)

// revokeEach calls revoke for every path and reports whether each one was
// dealt with: revoked, nothing to revoke, or no longer there. A path that
// could not be checked makes it false, so the caller does not note the
// work as done and the next upgrade or repair tries again.
func revokeEach(paths []string, revoke func(string) error) bool {
	all := true
	for _, p := range paths {
		if err := revoke(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			all = false
		}
	}
	return all
}
