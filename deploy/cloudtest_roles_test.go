// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

// The AWS test script runs on its own in CloudShell, so it writes out the
// OpenSearch roles it gives Signalith's user. They must stay the roles
// roles.yml defines.
func TestAWSTestRolesMatchRolesYML(t *testing.T) {
	script, err := os.ReadFile("cloudtest/aws.sh")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../internal/ospki/security/roles.yml")
	if err != nil {
		t.Fatal(err)
	}
	var roles map[string]map[string]any
	if err := yaml.Unmarshal(raw, &roles); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"signalith_server", "signalith_audit_writer"} {
		m := regexp.MustCompile(`api/roles/` + name + ` '([^']*)'`).FindSubmatch(script)
		if m == nil {
			t.Errorf("aws.sh does not create %s", name)
			continue
		}
		var got map[string]any
		if err := json.Unmarshal(m[1], &got); err != nil {
			t.Fatalf("%s in aws.sh: %v", name, err)
		}
		want := map[string]any{}
		for _, k := range []string{"cluster_permissions", "index_permissions"} {
			if v, ok := roles[name][k]; ok {
				want[k] = v
			}
		}
		// Compare as JSON values, so YAML and JSON types line up.
		w, _ := json.Marshal(want)
		var wantJSON map[string]any
		_ = json.Unmarshal(w, &wantJSON)
		if !reflect.DeepEqual(got, wantJSON) {
			t.Errorf("%s in aws.sh differs from roles.yml:\n got %s\nwant %s", name, m[1], w)
		}
		user := map[string]string{"signalith_server": "signalith", "signalith_audit_writer": "signalith-audit"}[name]
		if !regexp.MustCompile(`rolesmapping/` + name + ` '\{"users":\["` + regexp.QuoteMeta(user) + `"\]\}'`).Match(script) {
			t.Errorf("aws.sh does not map %s to its user", name)
		}
	}
}
