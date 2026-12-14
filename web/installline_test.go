// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"strings"
	"testing"
)

// A "not found" for the install line with no message of Signalith's own
// came from a reverse proxy that closes the route; the page says so
// instead of "it may have been removed". Signalith's own errors show as
// they are.
func TestInstallLineNamesAProxyNotFound(t *testing.T) {
	src := readScript(t, "app.js")
	fn := cut(t, src, "function plainStatus(status) {", "}") +
		cut(t, src, "function installLineError(e, route) {", "}")
	var got map[string]string
	runNode(t, fn+`
const proxy = Object.assign(new Error(plainStatus(404)), { status: 404, data: {} });
const own = Object.assign(new Error('no such token'), { status: 404, data: { error: 'no such token' } });
const field = Object.assign(new Error('must be https'), { status: 400, data: { error: 'must be https' } });
console.log(JSON.stringify({
  proxy: installLineError(proxy, '/api/agent/install'),
  own: installLineError(own, '/api/agent/install'),
  field: installLineError(field, '/api/agent/install'),
}));`, &got)
	if !strings.Contains(got["proxy"], "reverse proxy") || !strings.Contains(got["proxy"], "/api/agent/install") || strings.Contains(got["proxy"], "removed") {
		t.Errorf("proxy 404 says %q", got["proxy"])
	}
	if got["own"] != "no such token" || got["field"] != "must be https" {
		t.Errorf("Signalith's own errors changed: %q, %q", got["own"], got["field"])
	}
	for _, name := range []string{"agent-setup.js", "sensor-setup.js"} {
		if s := readScript(t, name); !strings.Contains(s, "sentence(installLineError(S.error, '/api/") {
			t.Errorf("%s does not explain its install line error with installLineError", name)
		}
	}
}
