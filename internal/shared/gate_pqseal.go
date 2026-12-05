// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package shared

// Level 15 seals the copies of a new cluster key that a key rotation
// hands each member with the hybrid post-quantum KEM (MLKEM768-X25519)
// to members whose keyring entry carries an ML-KEM key. A version that
// reads only the level below opens only X25519 copies, so a server that
// listed its ML-KEM key and was then taken back to that version would
// miss the rotation. So these copies are made only once every server seen
// lately reads this level, and an older version refuses to start once the
// cluster is at it. Join answers and approvals go to the server that
// asked, which reads both, and need no level.
const LevelPQSeal = 15

// PQSealing reports whether key rotations seal copies with the hybrid
// KEM: the cluster is at LevelPQSeal.
func (rt *Runtime) PQSealing() bool {
	return rt.sharedAt(LevelPQSeal)
}
