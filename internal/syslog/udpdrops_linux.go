// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package syslog

import (
	"net"
	"os"
	"syscall"
)

// udpSocketID returns the inode of c's socket, which names it in
// /proc/net/udp; 0 when it cannot be read.
func udpSocketID(c *net.UDPConn) uint64 {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	var ino uint64
	_ = rc.Control(func(fd uintptr) {
		var st syscall.Stat_t
		if syscall.Fstat(int(fd), &st) == nil {
			ino = st.Ino
		}
	})
	return ino
}

// udpKernelDrops returns how many datagrams the kernel dropped for the
// socket with inode id because its buffer was full.
func udpKernelDrops(id uint64) (int64, bool) {
	if id == 0 {
		return 0, false
	}
	for _, table := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		b, err := os.ReadFile(table)
		if err != nil {
			continue
		}
		if n, ok := parseUDPDrops(b, id); ok {
			return n, true
		}
	}
	return 0, false
}
