// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

// Command learnsvc runs only on Linux (the course server). On other
// systems it builds to a stub so the whole module still builds and vets.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "learnsvc runs only on Linux")
	os.Exit(2)
}
