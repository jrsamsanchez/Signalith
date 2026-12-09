// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build race

package learnfinal

// raceOn: the race detector makes building thousands of scenarios take
// tens of minutes and starves other packages' timing tests, so the large
// sweeps run in the normal test jobs only.
const raceOn = true
