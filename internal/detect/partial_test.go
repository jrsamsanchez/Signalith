// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/search"
)

// A run whose search left part of its data out says what, so the rule's
// health shows it rather than the run looking complete.
func TestPartialNote(t *testing.T) {
	if n := partialNote(&search.Result{}); n != "" {
		t.Errorf("complete run: %q", n)
	}
	n := partialNote(&search.Result{MixedFields: []string{"flag", "grp"}, MixedCompared: []string{"flag"}, SkippedIndices: []string{"signalith-x-2026.11.30"}})
	if !strings.Contains(n, "flag") || strings.Contains(n, "grp") || !strings.Contains(n, "signalith-x-2026.11.30") {
		t.Errorf("note %q", n)
	}
	if n := partialNote(&search.Result{IntelCaseLimited: []string{"my_domain"}}); !strings.Contains(n, "threatmatch") || !strings.Contains(n, "my_domain") {
		t.Errorf("intel note %q", n)
	}
	st := runStateOf(DetState{Partial: n})
	if st.Partial != n {
		t.Errorf("run state drops the note: %q", st.Partial)
	}
}
