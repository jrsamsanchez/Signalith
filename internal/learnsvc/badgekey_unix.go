// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package learnsvc

import (
	"os"
	"syscall"
)

// keyOpenFlags open the badge key without following a link, and without
// blocking on a FIFO put in its place (FB-13).
const keyOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// syncDir fsyncs a directory, so a file just made in it survives a crash.
func syncDir(dir string) error {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	serr := d.Sync()
	if cerr := d.Close(); serr == nil {
		serr = cerr
	}
	return serr
}

// keyModeMask: the key file may not be readable or writable by group or others.
const keyModeMask = 0o077
