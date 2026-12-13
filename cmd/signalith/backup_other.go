// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package main

import "os"

// giveToOwnerOf does nothing here: on Windows a new file takes its
// folder's access list.
func giveToOwnerOf(path, dir string) {}

// giveOwnerOfFile does nothing here, as giveToOwnerOf.
func giveOwnerOfFile(path string, old os.FileInfo) {}

func isReadOnly(err error) bool { return false }
