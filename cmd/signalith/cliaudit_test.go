// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A command's audit line reaches the server's audit log through the inbox
// of its audit spool (SH-09).
func TestCommandAuditLinesReachTheServer(t *testing.T) {
	state := t.TempDir()
	cliAudit(newLogger(io.Discard), state, "cli:alice", "join token revoked", "token", "jt_1")
	cliAudit(newLogger(io.Discard), state, "cli:alice", "exported the cluster key", "cluster_key", "k9")
	dir := filepath.Join(state, auditSpoolDir, auditInboxDir)
	os.WriteFile(filepath.Join(dir, "00000000000000000000-bad.json"), []byte("{not json"), 0o600)
	// A file too large to be a line is set aside unread.
	os.WriteFile(filepath.Join(dir, "00000000000000000001-big.json"), bytes.Repeat([]byte(" "), maxInboxLine+1), 0o600)

	var logs bytes.Buffer
	drainAuditInbox(filepath.Join(state, auditSpoolDir), slog.New(slog.NewTextHandler(&logs, nil)))
	out := logs.String()
	for _, want := range []string{`msg="join token revoked"`, "token=jt_1", `msg="exported the cluster key"`, "audit=true", "by=cli:alice", `via="command line"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s:\n%s", want, out)
		}
	}
	if strings.Index(out, "join token revoked") > strings.Index(out, "exported the cluster key") {
		t.Errorf("lines out of order:\n%s", out)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(left) != 0 {
		t.Errorf("left in the inbox: %v", left)
	}
	for _, f := range []string{"00000000000000000000-bad.json.bad", "00000000000000000001-big.json.bad"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s not set aside: %v", f, err)
		}
	}
}

// Inbox names keep the order lines were left in, even when the clock
// has not moved between them.
func TestInboxStampRises(t *testing.T) {
	prev := inboxStamp()
	for range 1000 {
		n := inboxStamp()
		if n <= prev {
			t.Fatalf("stamp %d after %d", n, prev)
		}
		prev = n
	}
}

// AUTH-03: commands that copy keys, change secrets or settings, or read
// events leave an audit line with who ran them and whether it worked;
// help and read-only subcommands leave none.
func TestPrivilegedCommandsLeaveAnAuditLine(t *testing.T) {
	state := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", state)
	cfg := filepath.Join(t.TempDir(), "signalith.yaml")
	if err := os.WriteFile(cfg, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd  string
		args []string
		want bool
	}{
		{"backup", []string{"-c", cfg, "-include-master-key"}, true},
		{"restore", []string{"-c=" + cfg, "b.zip"}, true},
		{"secrets", []string{"decrypt", "-c", cfg}, true},
		{"secrets", []string{"status", "-c", cfg}, false},
		{"settings", []string{"reset", "-c", cfg, "auth.mfa_required"}, true},
		{"settings", []string{"list", "-c", cfg}, false},
		{"report", []string{"revoke-key", "-c", cfg, "k1"}, true},
		{"content", []string{"install", "-c", cfg, "x.tar.gz"}, true},
		{"sample-data", []string{"load", "-c", cfg}, true},
		{"archive", []string{"decrypt", "-c", cfg, "d"}, true},
		{"archive", []string{"list", "-c", cfg}, false},
		{"query", []string{"-c", cfg, "datamodel=Authentication | stats count"}, true},
		{"query", []string{"-h"}, false},
		{"version", nil, false},
	} {
		dir := filepath.Join(state, auditSpoolDir, auditInboxDir)
		os.RemoveAll(dir)
		auditCLICommand(tc.cmd, tc.args, nil)
		left, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		if got := len(left) == 1; got != tc.want {
			t.Errorf("%s %v: audit line left = %v", tc.cmd, tc.args, got)
			continue
		}
		if !tc.want {
			continue
		}
		data, _ := os.ReadFile(left[0])
		if !strings.Contains(string(data), `"message":"command run: signalith `+tc.cmd) || !strings.Contains(string(data), `"result":"done"`) {
			t.Errorf("%s: line %s", tc.cmd, data)
		}
	}
	os.RemoveAll(filepath.Join(state, auditSpoolDir, auditInboxDir))
	auditCLICommand("secrets", []string{"set", "-c", cfg, "ingest.tokens"}, os.ErrPermission)
	left, _ := filepath.Glob(filepath.Join(state, auditSpoolDir, auditInboxDir, "*.json"))
	if len(left) != 1 {
		t.Fatalf("a failed run left %d lines", len(left))
	}
	if data, _ := os.ReadFile(left[0]); !strings.Contains(string(data), `"result":"failed"`) {
		t.Errorf("failed run: %s", data)
	}
}
