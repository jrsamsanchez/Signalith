// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package syslog

import "testing"

func TestParseUDPDrops(t *testing.T) {
	table := []byte("   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n" +
		"  123: 00000000:0202 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 41234 2 0000000000000000 0\n" +
		"  456: 0100007F:B3C1 00000000:0000 07 00000000:00040000 00:00000000 00000000  1000        0 98765 2 ffff8f2a3c1b2000 24117\n")
	for _, c := range []struct {
		inode uint64
		want  int64
		ok    bool
	}{
		{98765, 24117, true},
		{41234, 0, true},
		{9876, 0, false}, // a prefix of another inode is not it
		{1, 0, false},
	} {
		if n, ok := parseUDPDrops(table, c.inode); n != c.want || ok != c.ok {
			t.Errorf("inode %d: %d %v, want %d %v", c.inode, n, ok, c.want, c.ok)
		}
	}
	// IPv6 rows have the same columns.
	v6 := []byte("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n" +
		"  789: 00000000000000000000000000000000:0202 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 5555 2 0000000000000000 7\n")
	if n, ok := parseUDPDrops(v6, 5555); n != 7 || !ok {
		t.Errorf("ipv6: %d %v", n, ok)
	}
	if _, ok := parseUDPDrops([]byte("  1: a b c d e f g h 77 i j notanumber\n"), 77); ok {
		t.Error("a bad drops column was read")
	}
	if _, ok := parseUDPDrops(nil, 1); ok {
		t.Error("an empty table")
	}
}
