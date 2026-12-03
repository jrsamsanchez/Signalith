// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration && linux

package integration

// Each server's own OpenSearch certificate (internal/clusterpki): the
// Docker quick start's OpenSearch CA, handed to the founder in its import
// folder, is kept by the cluster; the founder then signs in with
// CN=signalith-server-<name> instead of the shared CN=signalith, and so
// does a second server that starts with the shared one.
//
// The CI cluster job runs it against the quick start it started, with
// COMPOSE set to its docker compose command.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/audit"
	"github.com/jrsamsanchez/signalith/internal/ospki"
)

// exportedCA hands the quick start's OpenSearch CA over with
// bootstrap-docker -export-ca-key and returns its certificate and key.
func exportedCA(t *testing.T, compose []string) (certPEM, keyPEM []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	top, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) []byte {
		t.Helper()
		all := append(slices.Clone(compose[1:]), args...)
		cmd := exec.CommandContext(ctx, compose[0], all...)
		cmd.Dir = top
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v\n%s%s", strings.Join(all, " "), err, out, stderr.String())
		}
		return out
	}
	importDir := "/signalith-data/" + ospki.ImportDir + "/"
	t.Cleanup(func() {
		cmd := exec.Command(compose[0], append(slices.Clone(compose[1:]), "run", "--rm", "-T", "--entrypoint", "rm", "setup", "-f",
			importDir+ospki.ExportCAFile, importDir+ospki.ExportCAKeyFile)...)
		cmd.Dir = top
		cmd.Run()
	})
	run("run", "--rm", "-T", "setup", "bootstrap-docker", "-export-ca-key")
	return run("run", "--rm", "-T", "--entrypoint", "cat", "setup", importDir+ospki.ExportCAFile),
		run("run", "--rm", "-T", "--entrypoint", "cat", "setup", importDir+ospki.ExportCAKeyFile)
}

// ownCertificate waits until the server s signs in with its own
// certificate, and returns its common name.
func ownCertificate(t *testing.T, s *testServer, within time.Duration) *x509.Certificate {
	t.Helper()
	path := filepath.Join(s.dir, "opensearch", "client.pem")
	var c *x509.Certificate
	waitUntil(t, within, s.name+" signs in with its own OpenSearch certificate", func() bool {
		b, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		block, _ := pem.Decode(b)
		if block == nil {
			return false
		}
		c, err = x509.ParseCertificate(block.Bytes)
		return err == nil
	})
	return c
}

// signsInAs asks OpenSearch who the pair in dir signs in as.
func signsInAs(t *testing.T, url, caFile, dir string) (string, []string) {
	t.Helper()
	user, roles, err := trySignIn(url, caFile, dir)
	if err != nil {
		t.Fatal(err)
	}
	return user, roles
}

// trySignIn asks OpenSearch who the pair in dir signs in as, and says
// why it could not.
func trySignIn(url, caFile, dir string) (string, []string, error) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "client.pem"), filepath.Join(dir, "client-key.pem"))
	if err != nil {
		return "", nil, err
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return "", nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cl := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}}}
	defer cl.CloseIdleConnections()
	resp, err := cl.Get(strings.TrimSuffix(url, "/") + "/_plugins/_security/authinfo")
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("status %d: %s", resp.StatusCode, body)
	}
	var info struct {
		User  string   `json:"user_name"`
		Roles []string `json:"roles"`
	}
	json.Unmarshal(body, &info)
	return info.User, info.Roles, nil
}

// signInWith asks OpenSearch who the certificate cert, with key, signs
// in as.
func signInWith(url, caFile, cert, key string) (string, []string, error) {
	code, body, err := osAs(url, caFile, cert, key, http.MethodGet, "/_plugins/_security/authinfo", "")
	if err != nil {
		return "", nil, err
	}
	if code != http.StatusOK {
		return "", nil, fmt.Errorf("status %d: %s", code, body)
	}
	var info struct {
		User  string   `json:"user_name"`
		Roles []string `json:"roles"`
	}
	json.Unmarshal(body, &info)
	return info.User, info.Roles, nil
}

// osAs sends one request to OpenSearch with the certificate cert and its
// key, and returns the status and body.
func osAs(url, caFile, cert, key, method, path, body string) (int, []byte, error) {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return 0, nil, err
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return 0, nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cl := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}}}
	defer cl.CloseIdleConnections()
	req, err := http.NewRequest(method, strings.TrimSuffix(url, "/")+path, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
		if strings.HasSuffix(strings.SplitN(path, "?", 2)[0], "_bulk") {
			req.Header.Set("Content-Type", "application/x-ndjson")
		}
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

// certDoer sends audit's requests with a certificate, through osAs.
type certDoer struct{ url, caFile, cert, key string }

func (d certDoer) Do(_ context.Context, method, path string, body, out any) error {
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return err
		}
	}
	code, raw, err := osAs(d.url, d.caFile, d.cert, d.key, method, path, string(b))
	if err != nil {
		return err
	}
	if code/100 != 2 {
		return fmt.Errorf("%s %s: %d %s", method, path, code, raw)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// auditRecordsAppendOnly checks, against the security settings the CI
// loads (roles.yml), that a's audit records reach OpenSearch through its
// audit certificate, that its own certificate may read them but not
// write, change or delete one, and that the audit certificate may add
// one but not read or delete any. This is where OpenSearch itself proves
// the regular expression in signalith_server's index patterns.
func auditRecordsAppendOnly(t *testing.T, h *clusterHarness, a *testServer, url, caFile, osDir string) {
	t.Helper()
	waitUntil(t, 2*time.Minute, "siem-a keeps its audit records in OpenSearch", func() bool {
		v, ok := a.audit("size=1")
		return ok && v.Enabled
	})
	a.addUser("audited", "analyst", "a-long-password-for-the-audit-login")
	waitUntil(t, time.Minute, "siem-a's audit record in OpenSearch", func() bool {
		v, _ := a.audit("server=siem-a&size=200")
		for _, e := range v.Events {
			if e.Target == "audited" {
				return true
			}
		}
		return false
	})
	mainCert, mainKey := filepath.Join(osDir, "client.pem"), filepath.Join(osDir, "client-key.pem")
	auditCert, auditKey := filepath.Join(osDir, "audit.pem"), filepath.Join(osDir, "audit-key.pem")
	pattern := h.prefix + "_audit-*"
	code, body, err := osAs(url, caFile, mainCert, mainKey, http.MethodPost, "/"+pattern+"/_search?size=1", `{"query":{"match_all":{}}}`)
	if err != nil || code != http.StatusOK {
		t.Fatalf("siem-a's own certificate cannot read the audit records: %d %s %v", code, body, err)
	}
	var res struct {
		Hits struct {
			Hits []struct {
				Index string `json:"_index"`
				ID    string `json:"_id"`
			} `json:"hits"`
		} `json:"hits"`
	}
	json.Unmarshal(body, &res)
	if len(res.Hits.Hits) == 0 {
		t.Fatalf("no audit record: %s", body)
	}
	idx, id := res.Hits.Hits[0].Index, res.Hits.Hits[0].ID
	refused := func(who, cert, key, method, path, body string) {
		t.Helper()
		code, out, err := osAs(url, caFile, cert, key, method, path, body)
		if err != nil {
			t.Fatalf("%s %s %s: %v", who, method, path, err)
		}
		if code == http.StatusOK && strings.Contains(path, "_bulk") && strings.Contains(string(out), `"status":403`) {
			return
		}
		if code != http.StatusForbidden {
			t.Errorf("%s may %s %s: %d %s", who, method, path, code, out)
		}
	}
	own := "siem-a's own certificate"
	refused(own, mainCert, mainKey, http.MethodDelete, "/"+idx+"/_doc/"+id, "")
	refused(own, mainCert, mainKey, http.MethodPost, "/"+idx+"/_update/"+id, `{"doc":{"message":"changed"}}`)
	refused(own, mainCert, mainKey, http.MethodPut, "/"+idx+"/_doc/"+id, `{"message":"replaced"}`)
	refused(own, mainCert, mainKey, http.MethodPost, "/"+pattern+"/_delete_by_query", `{"query":{"match_all":{}}}`)
	refused(own, mainCert, mainKey, http.MethodPost, "/"+pattern+"/_update_by_query", `{"query":{"match_all":{}}}`)
	refused(own, mainCert, mainKey, http.MethodPost, "/_bulk", `{"delete":{"_index":"`+idx+`","_id":"`+id+`"}}`+"\n")
	refused(own, mainCert, mainKey, http.MethodPost, "/_bulk", `{"create":{"_index":"`+idx+`","_id":"probe-main"}}`+"\n"+`{"message":"probe"}`+"\n")
	// Nor delete, close, block or change a whole audit index, nor make
	// next month's ahead of the writer, nor change the retention policy.
	refused(own, mainCert, mainKey, http.MethodDelete, "/"+idx, "")
	refused(own, mainCert, mainKey, http.MethodPut, "/"+idx+"/_settings", `{"index":{"blocks":{"write":true}}}`)
	refused(own, mainCert, mainKey, http.MethodPut, "/"+idx+"/_settings", `{"index":{"default_pipeline":"none"}}`)
	refused(own, mainCert, mainKey, http.MethodPost, "/"+idx+"/_close", "")
	refused(own, mainCert, mainKey, http.MethodPut, "/"+idx+"/_block/write", "")
	refused(own, mainCert, mainKey, http.MethodPut, "/"+idx+"/_mapping", `{"properties":{"message":{"type":"keyword","index":false}}}`)
	refused(own, mainCert, mainKey, http.MethodPut, "/"+h.prefix+"_audit-2999.01", `{"settings":{"index":{"blocks":{"write":true}}}}`)
	// Nor alias an audit index or take it out of its name, nor copy
	// records into one, nor restore a snapshot over one.
	refused(own, mainCert, mainKey, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"`+idx+`","alias":"`+h.prefix+`_aliasprobe-main"}}]}`)
	refused(own, mainCert, mainKey, http.MethodPost, "/_aliases", `{"actions":[{"remove_index":{"index":"`+idx+`"}}]}`)
	// A record to copy, so the reindex has something to write.
	if code, out, err := osAs(url, caFile, mainCert, mainKey, http.MethodPut, "/"+h.prefix+"_runtime/_doc/reindex-probe?refresh=true", `{"probe":true}`); err != nil || code/100 != 2 {
		t.Fatalf("siem-a's own certificate cannot write its runtime index: %d %s %v", code, out, err)
	}
	if code, out, err := osAs(url, caFile, mainCert, mainKey, http.MethodPost, "/_reindex?refresh=true",
		`{"source":{"index":"`+h.prefix+`_runtime"},"dest":{"index":"`+idx+`"}}`); err != nil {
		t.Fatal(err)
	} else if code != http.StatusForbidden && !strings.Contains(string(out), "security_exception") && !strings.Contains(string(out), `"status":403`) {
		t.Errorf("%s may reindex into %s: %d %s", own, idx, code, out)
	}
	// Without the cold storage mapping it may not restore at all; with it,
	// OpenSearch checks write rights on the indices a restore makes.
	refused(own, mainCert, mainKey, http.MethodPost, "/_snapshot/probe-repo/probe-snap/_restore",
		`{"indices":"`+idx+`","include_global_state":false}`)
	policy := "/_plugins/_ism/policies/" + audit.ISMPolicyID(h.prefix)
	refused(own, mainCert, mainKey, http.MethodPut, policy, `{"policy":{"description":"x","default_state":"a","states":[{"name":"a","actions":[{"delete":{}}],"transitions":[]}]}}`)
	refused(own, mainCert, mainKey, http.MethodDelete, policy, "")
	// It may read the policy, which the quick start's security loader
	// makes, so that the Data retention page can show it.
	if code, out, err := osAs(url, caFile, mainCert, mainKey, http.MethodGet, policy, ""); err != nil {
		t.Errorf("reading the audit retention policy: %v", err)
	} else if code == http.StatusOK {
		if days, ok := audit.ISMKeepDays(out, h.prefix); !ok || days <= 0 {
			t.Errorf("the audit retention policy is not Signalith's: %d %v %s", days, ok, out)
		}
	} else if code != http.StatusNotFound {
		t.Errorf("siem-a's own certificate cannot read the audit retention policy: %d %s", code, out)
	}
	// The audit template as the servers put it reads as untouched (no
	// false alarm against a real OpenSearch).
	if code, out, err := osAs(url, caFile, mainCert, mainKey, http.MethodGet, "/_index_template/"+audit.TemplateName(h.prefix), ""); err != nil || code != http.StatusOK {
		t.Errorf("reading the audit template: %d %s %v", code, out, err)
	} else {
		var tpl struct {
			IndexTemplates []struct {
				IndexTemplate struct {
					Template struct {
						Settings struct {
							Index struct {
								Replicas string `json:"auto_expand_replicas"`
							} `json:"index"`
						} `json:"settings"`
					} `json:"template"`
				} `json:"index_template"`
			} `json:"index_templates"`
		}
		json.Unmarshal(out, &tpl)
		replicas := ""
		if len(tpl.IndexTemplates) > 0 {
			replicas = tpl.IndexTemplates[0].IndexTemplate.Template.Settings.Index.Replicas
		}
		diffs, err := audit.TemplateTampered(context.Background(), certDoer{url, caFile, mainCert, mainKey}, h.prefix, replicas, time.Now())
		if err != nil || len(diffs) > 0 {
			t.Errorf("the audit template as Signalith puts it reads as changed: %q %v", diffs, err)
		}
	}
	// The rest of its indices stay its own.
	if code, out, err := osAs(url, caFile, mainCert, mainKey, http.MethodPut, "/"+h.prefix+"_runtime/_doc/audit-probe", `{"probe":true}`); err != nil || code/100 != 2 {
		t.Errorf("siem-a's own certificate cannot write its runtime index: %d %s %v", code, out, err)
	}
	writer := "siem-a's audit certificate"
	refused(writer, auditCert, auditKey, http.MethodPost, "/"+pattern+"/_search", `{"query":{"match_all":{}}}`)
	refused(writer, auditCert, auditKey, http.MethodGet, "/"+idx+"/_doc/"+id, "")
	refused(writer, auditCert, auditKey, http.MethodDelete, "/"+idx+"/_doc/"+id, "")
	refused(writer, auditCert, auditKey, http.MethodPost, "/_bulk", `{"delete":{"_index":"`+idx+`","_id":"`+id+`"}}`+"\n")
	refused(writer, auditCert, auditKey, http.MethodPost, "/"+pattern+"/_delete_by_query", `{"query":{"match_all":{}}}`)
	refused(writer, auditCert, auditKey, http.MethodPut, "/"+idx+"/_settings", `{"index":{"number_of_replicas":0}}`)
	refused(writer, auditCert, auditKey, http.MethodDelete, "/"+idx, "")
	refused(writer, auditCert, auditKey, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"`+idx+`","alias":"`+h.prefix+`_aliasprobe-writer"}}]}`)
	refused(writer, auditCert, auditKey, http.MethodPost, "/_bulk", `{"create":{"_index":"`+h.prefix+`_runtime","_id":"probe-writer"}}`+"\n"+`{"probe":true}`+"\n")
	// It may add one: a record of no chain, which the integrity check
	// counts as unsigned.
	code, out, err := osAs(url, caFile, auditCert, auditKey, http.MethodPost, "/_bulk",
		`{"create":{"_index":"`+idx+`","_id":"probe-writer"}}`+"\n"+`{"message":"probe","node_id":"integration-probe","@timestamp":"`+time.Now().UTC().Format(time.RFC3339)+`"}`+"\n")
	if err != nil || code != http.StatusOK || strings.Contains(string(out), `"errors":true`) {
		t.Errorf("siem-a's audit certificate cannot add an audit record: %d %s %v", code, out, err)
	}
	auditAliasRedirect(t, h, url, caFile, mainCert, mainKey, auditCert, auditKey)
}

// auditAliasRedirect checks, on a real OpenSearch, what Signalith's own
// login can do with index templates, which OpenSearch keeps at cluster
// level: a template for its own indices that gives them an alias named
// like next month's audit index, and one above the audit template that
// matches an audit index name. Both are found (StrayTemplates), the alias
// is found once an index has it (AliasTampered), and the audit login's
// explicit create of that month's index, which the sink does before it
// writes to a new month, fails rather than write through the alias.
func auditAliasRedirect(t *testing.T, h *clusterHarness, url, caFile, mainCert, mainKey, auditCert, auditKey string) {
	t.Helper()
	main := certDoer{url, caFile, mainCert, mainKey}
	ctx := context.Background()
	now := time.Now().UTC()
	next := audit.IndexName(h.prefix, time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC))
	redirect, probe := h.prefix+"_aliasprobe", h.prefix+"_aliasprobe-1"
	above := h.prefix + "_aboveprobe"
	defer func() {
		_ = audit.DeleteTemplate(ctx, main, redirect)
		_ = audit.DeleteTemplate(ctx, main, above)
		_, _, _ = osAs(url, caFile, mainCert, mainKey, http.MethodDelete, "/"+probe, "")
	}()
	put := func(name, body string) {
		t.Helper()
		if code, out, err := osAs(url, caFile, mainCert, mainKey, http.MethodPut, "/_index_template/"+name, body); err != nil || code != http.StatusOK {
			t.Fatalf("siem-a's own certificate cannot put the index template %s: %d %s %v", name, code, out, err)
		}
	}
	put(redirect, `{"index_patterns":["`+redirect+`-*"],"priority":1,"template":{"aliases":{"`+next+`":{"is_write_index":true}}}}`)
	put(above, `{"index_patterns":["`+h.prefix+`_audit-2998.01"],"priority":1000,"template":{"settings":{"index":{"blocks":{"read_only_allow_delete":true}}}}}`)
	stray, err := audit.StrayTemplates(ctx, main, h.prefix)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, st := range stray {
		found[st.Name] = true
	}
	if !found[redirect] || !found[above] {
		t.Errorf("the templates that would change where or how audit records are stored: %+v", stray)
	}
	code, out, err := osAs(url, caFile, mainCert, mainKey, http.MethodPut, "/"+probe, "")
	if err != nil {
		t.Fatal(err)
	}
	if code != http.StatusOK {
		// OpenSearch's security checked the template's alias: the
		// redirect cannot be made at all.
		t.Logf("OpenSearch refused an index whose template names an audit alias: %d %s", code, out)
	} else {
		lines, err := audit.AliasTampered(ctx, main, h.prefix, now)
		if err != nil || len(lines) != 1 || !strings.Contains(lines[0], probe) {
			t.Errorf("an audit index name that is an alias: %q %v", lines, err)
		}
		code, out, err = osAs(url, caFile, auditCert, auditKey, http.MethodPut, "/"+next, `{"settings":{"number_of_shards":1}}`)
		if err != nil || code/100 == 2 || strings.Contains(string(out), "resource_already_exists_exception") {
			t.Errorf("the audit certificate's create of %s, an alias: %d %s %v", next, code, out, err)
		}
	}
	for _, name := range []string{redirect, above} {
		if err := audit.DeleteTemplate(ctx, main, name); err != nil {
			t.Errorf("siem-a's own certificate cannot delete the index template %s: %v", name, err)
		}
	}
}

// putCRL puts the revocation list b where the quick start's OpenSearch
// reads it, and returns what was there.
func putCRL(t *testing.T, compose []string, b []byte) []byte {
	t.Helper()
	top, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	run := func(stdin []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, compose[0], append(slices.Clone(compose[1:]), append([]string{"run", "--rm", "-T"}, args...)...)...)
		cmd.Dir = top
		cmd.Stdin = bytes.NewReader(stdin)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v\n%s%s", err, out, stderr.String())
		}
		return out
	}
	old := run(nil, "--entrypoint", "cat", "setup", "/opensearch-crl/"+ospki.CRLFile)
	run(b, "--entrypoint", "sh", "setup", "-c",
		"cat > /opensearch-crl/.crl && chmod 644 /opensearch-crl/.crl && chown 65532:65532 /opensearch-crl/.crl && mv /opensearch-crl/.crl /opensearch-crl/"+ospki.CRLFile)
	return old
}

func TestClusterOSIdentity(t *testing.T) {
	compose := strings.Fields(os.Getenv("COMPOSE"))
	url := os.Getenv("SIGNALITH_TEST_OPENSEARCH")
	caFile := os.Getenv("SIGNALITH_TEST_OPENSEARCH_CA")
	if len(compose) == 0 || url == "" || caFile == "" {
		t.Skip("COMPOSE, SIGNALITH_TEST_OPENSEARCH and SIGNALITH_TEST_OPENSEARCH_CA are not set")
	}
	certPEM, keyPEM := exportedCA(t, compose)
	h := newClusterHarness(t)

	// The founder finds the CA in its import folder, as the quick start's
	// server would after bootstrap-docker -export-ca-key.
	a := h.add("siem-a", serverOptions{})
	// siem-a keeps a revocation list of its own, here outside OpenSearch.
	cfgFile := filepath.Join(a.dir, "signalith.yaml")
	cfg, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg = []byte(strings.Replace(string(cfg), "opensearch:\n", fmt.Sprintf("opensearch:\n  crl_file: %q\n", filepath.Join(a.dir, "crl.pem")), 1))
	if err := os.WriteFile(cfgFile, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	imp := filepath.Join(a.dir, ospki.ImportDir)
	if err := os.MkdirAll(imp, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(imp, ospki.ExportCAFile), certPEM, 0o600)
	os.WriteFile(filepath.Join(imp, ospki.ExportCAKeyFile), keyPEM, 0o600)
	a.start()
	c := ownCertificate(t, a, 2*time.Minute)
	if c.Subject.CommonName != "signalith-server-siem-a" {
		t.Fatalf("siem-a signs in as %s", c.Subject.CommonName)
	}
	if d := time.Until(c.NotAfter); d < 89*24*time.Hour || d > 91*24*time.Hour {
		t.Errorf("siem-a's certificate lasts %v", d)
	}
	if _, err := os.Stat(filepath.Join(imp, ospki.ExportCAKeyFile)); !os.IsNotExist(err) {
		t.Errorf("the handed-over key file is still there: %v", err)
	}
	if user, roles := signsInAs(t, url, caFile, filepath.Join(a.dir, "opensearch")); user != "signalith-server-siem-a" || !slices.Contains(roles, "signalith_server") {
		t.Errorf("OpenSearch lets siem-a's certificate in as %q with %v", user, roles)
	}
	// It still works with it.
	waitUntil(t, 30*time.Second, "siem-a ready with its own certificate", func() bool { return a.readyz() == http.StatusOK })

	// Next to it, an audit certificate that may only add audit records
	// (ASVS V7.3.3, AU-9), which OpenSearch lets in with
	// signalith_audit_writer alone.
	osDir := filepath.Join(a.dir, "opensearch")
	auditCert, auditKey := filepath.Join(osDir, "audit.pem"), filepath.Join(osDir, "audit-key.pem")
	waitUntil(t, 2*time.Minute, "siem-a's audit certificate", func() bool {
		_, err := os.Stat(auditCert)
		return err == nil
	})
	if user, roles, err := signInWith(url, caFile, auditCert, auditKey); err != nil || user != "signalith-audit-siem-a" ||
		!slices.Contains(roles, "signalith_audit_writer") || slices.Contains(roles, "signalith_server") {
		t.Errorf("OpenSearch lets siem-a's audit certificate in as %q with %v (%v)", user, roles, err)
	}

	// A second server that starts with the shared certificate gets its
	// own too.
	b := h.start("siem-b", serverOptions{noJobs: true})
	if c := ownCertificate(t, b, 2*time.Minute); c.Subject.CommonName != "signalith-server-siem-b" {
		t.Fatalf("siem-b signs in as %s", c.Subject.CommonName)
	}
	if user, _ := signsInAs(t, url, caFile, filepath.Join(b.dir, "opensearch")); user != "signalith-server-siem-b" {
		t.Errorf("OpenSearch lets siem-b's certificate in as %q", user)
	}

	// The audit records: siem-a writes them with its audit certificate,
	// as its own may not, and neither can delete one.
	auditRecordsAppendOnly(t, h, a, url, caFile, osDir)

	// Revoking siem-b: the revocation list siem-a keeps names its
	// certificate, and once OpenSearch reads it, siem-b's certificate is
	// refused at once while siem-a's still works.
	crlFile := filepath.Join(a.dir, "crl.pem")
	if out, err := a.cli("", "cluster", "opensearch-ca", "revoke", "-yes", "siem-b"); err != nil {
		t.Fatalf("revoke: %v\n%s", err, out)
	}
	bSerial := readCertFile(t, filepath.Join(b.dir, "opensearch", "client.pem")).SerialNumber
	caCert := readCertFile(t, caFile)
	var list []byte
	waitUntil(t, time.Minute, "siem-a's revocation list to name siem-b", func() bool {
		var err error
		if list, err = os.ReadFile(crlFile); err != nil {
			return false
		}
		l, err := ospki.ParseCRL(list, caCert, time.Now())
		return err == nil && slices.ContainsFunc(l.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(bSerial) == 0 })
	})
	old := putCRL(t, compose, list)
	t.Cleanup(func() { putCRL(t, compose, old) })
	// Every node checks it: with several (SIGNALITH_TEST_OPENSEARCH_URLS,
	// the other nodes' addresses), a node that skips the list would still
	// let siem-b in.
	nodes := []string{url}
	for _, u := range strings.Split(os.Getenv("SIGNALITH_TEST_OPENSEARCH_URLS"), ",") {
		if u = strings.TrimSpace(u); u != "" {
			nodes = append(nodes, u)
		}
	}
	for _, node := range nodes {
		if _, _, err := trySignIn(node, caFile, filepath.Join(b.dir, "opensearch")); err == nil {
			t.Errorf("OpenSearch at %s still lets siem-b's revoked certificate in", node)
		}
		if user, _ := signsInAs(t, node, caFile, filepath.Join(a.dir, "opensearch")); user != "signalith-server-siem-a" {
			t.Errorf("after revoking siem-b, siem-a signs in at %s as %q", node, user)
		}
	}
}

func readCertFile(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatalf("%s holds no PEM", path)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
