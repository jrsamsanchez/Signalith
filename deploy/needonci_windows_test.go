// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"os"
	"testing"
)

// needOnCI skips a test that cannot run here (no elevation, no links), but
// fails it in CI, where the Windows runner can run it: a test that
// quietly skips there would check nothing.
func needOnCI(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("CI") == "true" {
		t.Fatalf("cannot run in CI: "+format, args...)
	}
	t.Skipf(format, args...)
}
