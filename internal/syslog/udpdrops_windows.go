// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package syslog

import (
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows keeps no count of the datagrams it dropped for one socket, only
// of the UDP datagrams the whole computer received with errors, a full
// socket buffer among them (GetUdpStatisticsEx's dwInErrors). The count
// since the syslog socket opened stands in for its drops: on a syslog
// server that is busy over UDP, the syslog socket is where most of them
// are (ING3-09).
var procGetUDPStatisticsEx = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetUdpStatisticsEx")

// mibUDPStats is MIB_UDPSTATS.
type mibUDPStats struct {
	InDatagrams, NoPorts, InErrors, OutDatagrams, NumAddrs uint32
}

// udpInErrors returns the computer's UDP receive errors over IPv4 and
// IPv6, as Windows counts them (32 bits each, wrapping).
func udpInErrors() (uint32, bool) {
	if procGetUDPStatisticsEx.Find() != nil {
		return 0, false
	}
	var total uint32
	ok := false
	for _, family := range []uintptr{windows.AF_INET, windows.AF_INET6} {
		var s mibUDPStats
		if r, _, _ := procGetUDPStatisticsEx.Call(uintptr(unsafe.Pointer(&s)), family); r == 0 {
			total += s.InErrors
			ok = true
		}
	}
	return total, ok
}

// udpSocketID returns the computer's UDP receive errors when the socket
// opened, marked so it is never 0; 0 when they cannot be read.
func udpSocketID(*net.UDPConn) uint64 {
	n, ok := udpInErrors()
	if !ok {
		return 0
	}
	return 1<<32 | uint64(n)
}

// udpKernelDrops returns the computer's UDP receive errors since the
// socket with id opened (see udpSocketID).
func udpKernelDrops(id uint64) (int64, bool) {
	if id == 0 {
		return 0, false
	}
	n, ok := udpInErrors()
	if !ok {
		return 0, false
	}
	return int64(n - uint32(id)), true
}
