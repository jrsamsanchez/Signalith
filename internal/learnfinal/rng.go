// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"time"
)

// rng is the only source of chance in a scenario: a ChaCha8 generator
// keyed from the plan's seed, read in a fixed order, so the same (seed,
// end) always gives the same scenario, byte for byte. Nothing in the
// package iterates a map where the order could reach the output.
//
// ChaCha8 is a cryptographic generator: the many random values the exam
// file shows (GUIDs, hashes, names) do not give its state, or the seed,
// away, as a PCG's outputs would (FB-08). Format 1 used a PCG; no Format
// 1 plan was ever stored by a running server.
type rng struct{ r *rand.Rand }

// rngLabel separates the generator's key from any other use of a seed.
// Changing it changes every scenario, which needs a new Format.
const rngLabel = "signalith learnfinal rng v2\x00"

// rngKey is the generator's 256-bit key: SHA-256 over the label and the
// seed, big-endian.
func rngKey(seed uint64) [32]byte {
	b := make([]byte, 0, len(rngLabel)+8)
	b = append(b, rngLabel...)
	b = binary.BigEndian.AppendUint64(b, seed)
	return sha256.Sum256(b)
}

func newRNG(seed uint64) *rng { return &rng{rand.New(rand.NewChaCha8(rngKey(seed)))} }

// intn is a number in [0, n).
func (g *rng) intn(n int) int { return g.r.IntN(n) }

// between is a number in [lo, hi].
func (g *rng) between(lo, hi int) int { return lo + g.r.IntN(hi-lo+1) }

// chance is true with probability p.
func (g *rng) chance(p float64) bool { return g.r.Float64() < p }

// dur is a duration in [lo, hi], to the millisecond.
func (g *rng) dur(lo, hi time.Duration) time.Duration {
	ms := int(lo / time.Millisecond)
	return time.Duration(g.between(ms, int(hi/time.Millisecond))) * time.Millisecond
}

// pick is one element of xs.
func pick[T any](g *rng, xs []T) T { return xs[g.intn(len(xs))] }

// shuffled is a shuffled copy of xs.
func shuffled[T any](g *rng, xs []T) []T {
	out := append([]T(nil), xs...)
	g.r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// hex is n random lower-case hex digits.
func (g *rng) hex(n int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = digits[g.intn(16)]
	}
	return string(b)
}

// guid is a random GUID in braces, as Windows writes one.
func (g *rng) guid() string {
	h := g.hex(32)
	return fmt.Sprintf("{%s-%s-%s-%s-%s}", h[:8], h[8:12], h[12:16], h[16:20], h[20:])
}

// alnum is n random letters and digits.
func (g *rng) alnum(n int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[g.intn(len(chars))]
	}
	return string(b)
}

// upper is n random upper-case letters and digits.
func (g *rng) upper(n int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[g.intn(len(chars))]
	}
	return string(b)
}
