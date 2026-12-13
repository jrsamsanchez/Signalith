// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"errors"
	"os"
	"syscall"
)

// giveToOwnerOf gives path the owner and group of the folder dir, when
// running as root: a restore run with sudo writes files the service's
// account must read. Elsewhere new files already belong to whoever runs.
func giveToOwnerOf(path, dir string) {
	if os.Geteuid() != 0 {
		return
	}
	st, err := os.Stat(dir)
	if err != nil {
		return
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		_ = os.Lchown(path, int(s.Uid), int(s.Gid))
	}
}

// chownLike gives rel in root the owner and group of like, when running
// as root: a restore run with sudo writes files the service's account
// must read, and a file it replaces keeps that file's owner and group.
func chownLike(root *os.Root, rel string, like os.FileInfo) {
	if os.Geteuid() != 0 {
		return
	}
	if s, ok := like.Sys().(*syscall.Stat_t); ok {
		_ = root.Lchown(rel, int(s.Uid), int(s.Gid))
	}
}

// keepModeAndOwner gives path back the mode, owner and group it had
// (before), after a tool rewrote it as a new file.
func keepModeAndOwner(path string, before os.FileInfo) {
	_ = os.Chmod(path, before.Mode().Perm())
	if os.Geteuid() != 0 {
		return
	}
	if s, ok := before.Sys().(*syscall.Stat_t); ok {
		_ = os.Lchown(path, int(s.Uid), int(s.Gid))
	}
}

func isReadOnly(err error) bool { return errors.Is(err, syscall.EROFS) }
