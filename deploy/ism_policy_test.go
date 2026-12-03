// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/audit"
)

// load-security.sh writes the audit retention policy for Docker and the
// Helm chart; signalith opensearch install writes it for the packages,
// and retention reads it back (internal/audit, ISMPolicy). Both must
// write the same policy.
func TestLoadSecurityAuditPolicy(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	b, err := os.ReadFile("docker/opensearch/load-security.sh")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "ism_policy() {")
	end := strings.Index(src[start:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatal("no ism_policy in load-security.sh")
	}
	fn := src[start : start+end+3]
	for _, c := range []struct {
		prefix string
		days   int
	}{{"signalith", 400}, {"signalith", 0}, {"signalith_lab", 30}} {
		out, err := exec.Command(sh, "-c", fn+"ism_policy \"$0\" \"$1\"", c.prefix, strconv.Itoa(c.days)).Output()
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		w, _ := json.Marshal(audit.ISMPolicy(c.prefix, c.days))
		json.Unmarshal(w, &want)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s %d:\nscript %s\nGo     %s", c.prefix, c.days, out, w)
		}
		if days, ok := audit.ISMKeepDays(out, c.prefix); !ok || days != c.days {
			t.Errorf("%s %d: read back %d, %v", c.prefix, c.days, days, ok)
		}
	}
}
