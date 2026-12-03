// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package syslog

import (
	"bytes"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// addrListener is a net.Listener that only says where it listens.
type addrListener struct {
	net.Listener
	addr net.Addr
}

func (l addrListener) Addr() net.Addr { return l.addr }

// A listener other computers can reach, with no syslog.allow, is named in
// a warning as the receiver starts; one on loopback, or any with an allow
// list, is not (ING-05).
func TestOpenListenersWarned(t *testing.T) {
	var logged bytes.Buffer
	r := New(Config{}, nil, slog.New(slog.NewTextHandler(&logged, nil)))
	r.lns = []net.Listener{
		addrListener{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1514}},
		addrListener{addr: &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 6514}},
	}
	r.listeners = []Listener{{Protocol: "tcp", Address: "127.0.0.1:1514"}, {Protocol: "tls", Address: "0.0.0.0:6514"}}
	if got := r.openListeners(); len(got) != 1 || got[0] != "tls 0.0.0.0:6514" {
		t.Fatalf("open listeners = %q", got)
	}
	r.warnOpen()
	if !strings.Contains(logged.String(), "syslog.allow is empty") || !strings.Contains(logged.String(), "tls 0.0.0.0:6514") {
		t.Errorf("logged %q", logged.String())
	}
	// In a container, the warning says Docker may hide senders' real
	// addresses, so the private-only default may take anyone (SH-20).
	logged.Reset()
	r.cfg.InContainer = true
	r.warnOpen()
	if !strings.Contains(logged.String(), "runs in a container") || !strings.Contains(logged.String(), "firewall") || !strings.Contains(logged.String(), "tls 0.0.0.0:6514") {
		t.Errorf("in a container, logged %q", logged.String())
	}
	r.cfg.InContainer = false
	r.cfg.Allow = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if got := r.openListeners(); got != nil {
		t.Errorf("with an allow list, open listeners = %q", got)
	}
	// An allow list that takes every sender is named too (SH-20).
	logged.Reset()
	r.cfg.Allow = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::/0")}
	if got := r.openListeners(); len(got) != 1 {
		t.Errorf("with ::/0, open listeners = %q", got)
	}
	r.warnOpen()
	if !strings.Contains(logged.String(), "0.0.0.0/0 or ::/0") {
		t.Errorf("logged %q", logged.String())
	}
}

// With syslog.allow empty, only private, loopback and link-local senders
// are taken; others are dropped with a warning that names the setting
// (SH-20).
func TestEmptyAllowTakesLocalSendersOnly(t *testing.T) {
	var logged bytes.Buffer
	r := New(Config{}, nil, slog.New(slog.NewTextHandler(&logged, nil)))
	for _, c := range []struct {
		addr string
		ok   bool
	}{
		{"127.0.0.1", true}, {"::1", true}, {"10.1.2.3", true}, {"172.16.0.9", true}, {"172.32.0.1", false},
		{"192.168.1.1", true}, {"169.254.1.1", true}, {"fe80::1", true}, {"fd00::5", true},
		{"::ffff:192.168.1.1", true}, {"::ffff:203.0.113.7", false},
		{"203.0.113.7", false}, {"8.8.8.8", false}, {"2001:db8::1", false}, {"100.64.0.1", false},
	} {
		if got := r.allowed(netip.MustParseAddr(c.addr)); got != c.ok {
			t.Errorf("%s allowed = %v, want %v", c.addr, got, c.ok)
		}
	}
	r.rejectSender(netip.MustParseAddr("203.0.113.7"))
	if !strings.Contains(logged.String(), "syslog.allow is empty") || !strings.Contains(logged.String(), "203.0.113.7") {
		t.Errorf("logged %q", logged.String())
	}
	if s := r.Stats(); s.RejectedBy.NotAllowed != 1 || s.LastNotAllowed != "203.0.113.7" {
		t.Errorf("stats %+v", s.RejectedBy)
	}
	// 0.0.0.0/0 takes every sender.
	r.cfg.Allow = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if !r.allowed(netip.MustParseAddr("203.0.113.7")) {
		t.Error("0.0.0.0/0 refused a public sender")
	}
}
