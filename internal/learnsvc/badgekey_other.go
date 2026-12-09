// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package learnsvc

// The service runs on Linux only; elsewhere the package builds for its
// tests and tools, without these flags.
const keyOpenFlags = 0

// syncDir does nothing where directories cannot be synced.
func syncDir(string) error { return nil }
