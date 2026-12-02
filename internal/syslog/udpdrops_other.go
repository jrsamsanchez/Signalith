// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package syslog

import "net"

// udpSocketID is 0: only Linux says how many datagrams its kernel
// dropped for a socket.
func udpSocketID(*net.UDPConn) uint64 { return 0 }

// udpKernelDrops is not known outside Linux and Windows.
func udpKernelDrops(uint64) (int64, bool) { return 0, false }
