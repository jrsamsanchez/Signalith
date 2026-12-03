// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"testing"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// Audit records only ever go as a create of their own ID, never as a
// write over a stored one.
func TestCreateOnly(t *testing.T) {
	ok := []store.IndexedDoc{{Index: "p_audit-2026.12", ID: "a"}}
	if err := createOnly(ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []store.IndexedDoc{{Index: "p_audit-2026.12"}, {Index: "p_audit-2026.12", ID: "a", Replace: true}} {
		if createOnly([]store.IndexedDoc{bad}) == nil {
			t.Errorf("%+v let through", bad)
		}
	}
}
