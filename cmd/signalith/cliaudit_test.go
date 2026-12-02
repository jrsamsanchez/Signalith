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

// Inbox files of one command sort in the order they were written, even
// when the clock has not moved between them (Windows: ~15ms steps).
func TestInboxStampsOnlyGrow(t *testing.T) {
	last := inboxStamp()
	for i := 0; i < 10000; i++ {
		n := inboxStamp()
		if n <= last {
			t.Fatalf("stamp %d after %d", n, last)
		}
		last = n
	}
}
