// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"strings"
	"testing"
)

// UI-ADM-01: the certificate authority card on the Servers page shows its
// actions (Download, and Replace, Switch or Retire), and no part of it is
// turned into text such as "[object HTMLDivElement]", in every state of a
// rotation.
func TestCertificateAuthorityCardShowsItsActions(t *testing.T) {
	src := readScript(t, "servers-ca.js")
	code := cut(t, src, "  function published(rep) {", "  }") +
		cut(t, src, "  const STEPS = {", "  };") +
		cut(t, src, "  function rotation(rep) {", "  }")
	var got map[string]string
	runNode(t, `
class N { constructor(tag, attrs, kids) { this.tag = tag; this.attrs = attrs || {}; this.kids = kids; } }
// el turns a child that is not a node into text, as the browser's append does.
const el = (tag, attrs, ...kids) => new N(tag, attrs, kids.filter((k) => k != null).map((k) => (k instanceof N ? k : String(k))));
const text = (n) => (n instanceof N ? n.kids.map(text).join(' ') : n == null ? '' : String(n));
const buttons = (n) => (n instanceof N ? (n.tag === 'button' || n.tag === 'a' ? [text(n)] : []).concat(...n.kids.map(buttons)) : []);
const facts = (rows) => el('dl', {}, ...rows.map(([k, v]) => el('div', {}, k, v)));
const icon = () => el('svg', {});
const plural = (n, a, b) => n + ' ' + (n === 1 ? a : b);
const dayText = (d) => String(d);
const fpEl = (f) => el('span', {}, f);
const alertBox = (tone, title, txt) => el('div', {}, title, txt);
const serverAlerts = () => null;
const agentsText = () => 'some';
const cap = (t) => t;
const confirmStep = () => {};
const SCOPE = {};
const S = {};
`+code+`
const ca = { ca_sha256: 'ab', subject: 'CN=x', published_by: 'admin', published_at: 'd', names: [] };
const out = {};
for (const [state, rot] of Object.entries({
  none: { state: 'none', blockers: [] },
  prepared: { state: 'prepared', blockers: [], next: { ca_sha256: 'cd', at: 'd', not_after: 'e' }, agents: { have_new: 1, managed: 2, reporting: 2 } },
  switched: { state: 'switched', blockers: [], previous: { ca_sha256: 'ef', at: 'd' } },
})) {
  const body = el('div', {}, ...[].concat(published({ ca, servers: [], rotation: rot, retired: [] })).filter(Boolean));
  out[state + '.text'] = text(body);
  out[state + '.buttons'] = buttons(body).join('|');
}
console.log(JSON.stringify(out));
`, &got)
	want := map[string]string{"none": "Replace it…", "prepared": "Switch to it…", "switched": "Retire the old one…"}
	for state, button := range want {
		if txt := got[state+".text"]; strings.Contains(txt, "[object") {
			t.Errorf("%s: the card shows %q", state, txt)
		}
		b := got[state+".buttons"]
		if !strings.Contains(b, button) {
			t.Errorf("%s: no %q among %q", state, button, b)
		}
		if !strings.Contains(b, "Download") {
			t.Errorf("%s: no Download link among %q", state, b)
		}
	}
}
