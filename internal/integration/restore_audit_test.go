// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

// TestMainLoginCannotRestoreAuditIndices checks, on a real OpenSearch with
// the cold storage mapping (which lets Signalith's own login restore
// snapshots), that the login still cannot restore a snapshot into an
// audit index: OpenSearch's security checks write rights on the indices a
// restore makes, and the login has none on the audit indices. The admin
// certificate (SIGNALITH_TEST_OPENSEARCH_CERT here) makes an audit index
// and snapshots it into SIGNALITH_TEST_SNAPSHOT_REPO; Signalith's own
// certificate is SIGNALITH_TEST_MAIN_CERT and _KEY.
func TestMainLoginCannotRestoreAuditIndices(t *testing.T) {
	repo, mainCert, mainKey := os.Getenv("SIGNALITH_TEST_SNAPSHOT_REPO"), os.Getenv("SIGNALITH_TEST_MAIN_CERT"), os.Getenv("SIGNALITH_TEST_MAIN_KEY")
	if repo == "" || mainCert == "" || mainKey == "" {
		t.Skip("SIGNALITH_TEST_SNAPSHOT_REPO, SIGNALITH_TEST_MAIN_CERT and SIGNALITH_TEST_MAIN_KEY not set")
	}
	_, _, prefix := setup(t)
	url, ca := os.Getenv("SIGNALITH_TEST_OPENSEARCH"), os.Getenv("SIGNALITH_TEST_OPENSEARCH_CA")
	adminCert, adminKey := os.Getenv("SIGNALITH_TEST_OPENSEARCH_CERT"), os.Getenv("SIGNALITH_TEST_OPENSEARCH_KEY")
	admin := func(method, path, body string) {
		t.Helper()
		code, out, err := osAs(url, ca, adminCert, adminKey, method, path, body)
		if err != nil || code/100 != 2 {
			t.Fatalf("admin %s %s: %d %s %v", method, path, code, out, err)
		}
	}
	idx, renamed, snap := prefix+"_audit-2999.01", prefix+"_audit-2999.02", prefix+"-auditrestore"
	own, ownCopy := prefix+"-restoreprobe", prefix+"-restoreprobe-copy"
	t.Cleanup(func() {
		_, _, _ = osAs(url, ca, adminCert, adminKey, http.MethodDelete, "/_snapshot/"+repo+"/"+snap, "")
		_, _, _ = osAs(url, ca, adminCert, adminKey, http.MethodDelete, "/"+idx+","+renamed+","+own+","+ownCopy+"?ignore_unavailable=true", "")
	})
	admin(http.MethodPut, "/"+idx+"/_doc/probe?refresh=true", `{"message":"probe"}`)
	admin(http.MethodPut, "/"+own+"/_doc/probe?refresh=true", `{"message":"probe"}`)
	admin(http.MethodPut, "/_snapshot/"+repo+"/"+snap+"?wait_for_completion=true", `{"indices":"`+idx+`,`+own+`","include_global_state":false}`)

	// The control: the same login restores one of its own indices, so the
	// refusals below are about the audit indices, not a restore right it
	// lacks.
	code, out, err := osAs(url, ca, mainCert, mainKey, http.MethodPost, "/_snapshot/"+repo+"/"+snap+"/_restore?wait_for_completion=true",
		`{"indices":"`+own+`","include_global_state":false,"rename_pattern":"(.+)","rename_replacement":"`+ownCopy+`"}`)
	if err != nil || code != http.StatusOK {
		t.Fatalf("Signalith's own certificate cannot restore one of its own indices, so this test shows nothing: %d %s %v", code, out, err)
	}

	refused := func(what, body string) {
		t.Helper()
		code, out, err := osAs(url, ca, mainCert, mainKey, http.MethodPost, "/_snapshot/"+repo+"/"+snap+"/_restore?wait_for_completion=true", body)
		if err != nil {
			t.Fatal(err)
		}
		if code != http.StatusForbidden && !strings.Contains(string(out), "security_exception") {
			t.Errorf("Signalith's own certificate may restore %s: %d %s", what, code, out)
		}
	}
	// Into a new audit index name.
	refused("into "+renamed, `{"indices":"`+idx+`","include_global_state":false,"rename_pattern":"(.+)","rename_replacement":"`+renamed+`"}`)
	// Over the audit index itself, once it is gone.
	admin(http.MethodDelete, "/"+idx, "")
	refused("over "+idx, `{"indices":"`+idx+`","include_global_state":false}`)
	for _, name := range []string{idx, renamed} {
		if code, _, _ := osAs(url, ca, adminCert, adminKey, http.MethodHead, "/"+name, ""); code == http.StatusOK {
			t.Errorf("%s exists after a refused restore", name)
		}
	}
}
