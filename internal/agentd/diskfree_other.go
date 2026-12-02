// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package agentd

import "golang.org/x/sys/unix"

// freeSpace is the space free at path's file system to programs other
// than root's, so the buffer leaves the reserve for root alone.
func freeSpace(path string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}
