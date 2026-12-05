// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package shared

// ownLikeNodeKey: outside Unix the keys folder's access list covers a new
// file.
func ownLikeNodeKey(path, like string) {}
