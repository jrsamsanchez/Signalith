// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package syslog

import (
	"net"
	"testing"
)

// On Windows the UDP receive errors since the socket opened are read
// (ING3-09).
func TestUDPKernelDropsWindows(t *testing.T) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id := udpSocketID(c)
	if id == 0 {
		t.Fatal("no UDP statistics")
	}
	if n, ok := udpKernelDrops(id); !ok || n < 0 {
		t.Errorf("drops %d %v", n, ok)
	}
	if _, ok := udpKernelDrops(0); ok {
		t.Error("an unknown socket has drops")
	}
}
