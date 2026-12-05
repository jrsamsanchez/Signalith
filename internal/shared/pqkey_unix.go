// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package shared

import (
	"os"
	"syscall"
)

// ownLikeNodeKey gives the file at path the owner of the node key at
// like, when this process runs as root and the two differ. Lchown never
// follows a link put in its place.
func ownLikeNodeKey(path, like string) {
	if os.Geteuid() != 0 {
		return
	}
	fi, err := os.Lstat(like)
	if err != nil {
		return
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return
	}
	_ = os.Lchown(path, int(st.Uid), int(st.Gid))
}
