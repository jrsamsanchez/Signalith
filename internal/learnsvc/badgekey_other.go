// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package learnsvc

// The service runs on Linux only; elsewhere the package builds for its
// tests and tools, without these flags.
const keyOpenFlags = 0

// syncDir does nothing where directories cannot be synced.
func syncDir(string) error { return nil }

// keyModeMask is 0: Windows reports Unix permission bits that do not
// reflect its ACLs, so only the file type and size are checked there.
const keyModeMask = 0
