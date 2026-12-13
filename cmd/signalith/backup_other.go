// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package main

import "os"

// giveToOwnerOf does nothing here: on Windows a new file takes its
// folder's access list.
func giveToOwnerOf(path, dir string) {}

// chownLike does nothing here, as giveToOwnerOf.
func chownLike(root *os.Root, rel string, like os.FileInfo) {}

// keepModeAndOwner does nothing here: the file keeps its access list.
func keepModeAndOwner(path string, before os.FileInfo) {}

func isReadOnly(err error) bool { return false }
