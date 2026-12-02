// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package syslog

import (
	"bufio"
	"bytes"
	"strconv"
)

// parseUDPDrops returns the drops column of the socket with inode in a
// Linux /proc/net/udp or /proc/net/udp6 table: the datagrams the kernel
// dropped because the socket's buffer was full (or it ran out of memory)
// before the receiver read them, counted since the socket was opened.
func parseUDPDrops(table []byte, inode uint64) (int64, bool) {
	want := strconv.FormatUint(inode, 10)
	sc := bufio.NewScanner(bytes.NewReader(table))
	first := true
	for sc.Scan() {
		f := bytes.Fields(sc.Bytes())
		if first {
			// The header names the columns.
			first = false
			if len(f) > 0 && string(f[0]) == "sl" {
				continue
			}
		}
		//  sl local rem st tx:rx tr:when retrnsmt uid timeout inode ref pointer drops
		if len(f) < 13 || string(f[9]) != want {
			continue
		}
		n, err := strconv.ParseInt(string(f[12]), 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}
