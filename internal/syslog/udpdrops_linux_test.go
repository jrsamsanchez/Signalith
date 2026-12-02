// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package syslog

import (
	"net"
	"os"
	"testing"
	"time"
)

// A UDP socket nobody reads, with a small buffer, loses what does not
// fit, and the kernel's count of it is read.
func TestUDPKernelDropsCounted(t *testing.T) {
	if _, err := os.Stat("/proc/net/udp"); err != nil {
		t.Skip("no /proc/net/udp")
	}
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadBuffer(4096)
	id := udpSocketID(c)
	if id == 0 {
		t.Fatal("no socket inode")
	}
	if n, ok := udpKernelDrops(id); !ok || n != 0 {
		t.Fatalf("before: %d %v", n, ok)
	}
	out, err := net.DialUDP("udp", nil, c.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	msg := make([]byte, 1000)
	for range 500 {
		out.Write(msg)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, ok := udpKernelDrops(id)
		if ok && n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after 500 unread messages: %d %v", n, ok)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
