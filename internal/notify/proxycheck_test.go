// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
)

// WEB-04: through a proxy, a channel's host is still checked after this
// server resolves it.
func TestProxiedRequestsAreCheckedAfterLookup(t *testing.T) {
	proxyURL, _ := url.Parse("http://proxy.example:3128")
	proxy := func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "meta.example":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		case "home.example":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "hooks.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return nil, errors.New("no such host")
	}
	d := newDialer(false, nil)
	check := d.proxyFor(proxy, lookup)
	for host, ok := range map[string]bool{
		"meta.example": false, "home.example": false, "metadata.google.internal": false,
		"hooks.example": true, "only-the-proxy-knows.example": true,
	} {
		req, _ := http.NewRequest("POST", "https://"+host+"/hook", nil)
		u, err := check(req)
		if got := err == nil && u != nil; got != ok {
			t.Errorf("%s: allowed = %v (%v)", host, got, err)
		}
	}
}
