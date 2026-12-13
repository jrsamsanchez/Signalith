// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/config"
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
// events leave an audit line before they run and one with the result
// after; read-only subcommands leave none, and a word "help" among the
// arguments does not turn the audit off.
func TestPrivilegedCommandsLeaveAuditLines(t *testing.T) {
	state := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", state)
	cfg := filepath.Join(t.TempDir(), "signalith.yaml")
	if err := os.WriteFile(cfg, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(state, auditSpoolDir, auditInboxDir)
	lines := func() []string {
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		var out []string
		for _, f := range files {
			b, _ := os.ReadFile(f)
			out = append(out, string(b))
		}
		return out
	}
	for _, tc := range []struct {
		cmd  string
		args []string
		want bool
	}{
		{"backup", []string{"-c", cfg, "-include-master-key"}, true},
		{"backup", []string{"-c", cfg, "-o", "help"}, true},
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
		{"query", []string{"-c", cfg, "event.action=x", "help"}, true},
		{"opensearch", []string{"snapshot", "-c", cfg, "restore", "s1"}, true},
		{"opensearch", []string{"snapshot", "delete", "s1", "-c", cfg}, true},
		{"opensearch", []string{"audit-retention", "-c", cfg, "1"}, true},
		{"opensearch", []string{"snapshot-role", "-c", cfg, "on"}, true},
		{"opensearch", []string{"remove", "-c", cfg}, true},
		{"opensearch", []string{"status", "-c", cfg}, false},
		{"version", nil, false},
	} {
		os.RemoveAll(dir)
		finished := auditCLICommand(tc.cmd, tc.args)
		if len(lines()) != 0 {
			t.Errorf("%s %v left a line before it read its config", tc.cmd, tc.args)
		}
		if _, err := config.LoadUnchecked(cfg); err != nil { // as the command does
			t.Fatal(err)
		}
		started := lines()
		finished(nil)
		all := lines()
		if !tc.want {
			if len(all) != 0 {
				t.Errorf("%s %v left %d lines", tc.cmd, tc.args, len(all))
			}
			continue
		}
		if len(started) != 1 || !strings.Contains(started[0], `"message":"command started: signalith `+tc.cmd) {
			t.Errorf("%s %v: before it ran: %v", tc.cmd, tc.args, started)
		}
		if len(all) != 2 || !strings.Contains(strings.Join(all, ""), `"result":"done"`) {
			t.Errorf("%s %v: after it ran: %v", tc.cmd, tc.args, all)
		}
	}
	os.RemoveAll(dir)
	auditCLICommand("secrets", []string{"set", "-c", cfg, "ingest.tokens"})(os.ErrPermission)
	if got := strings.Join(lines(), ""); !strings.Contains(got, `"result":"failed"`) {
		t.Errorf("failed run: %s", got)
	}

	// The lines follow the config the command reads, not the first -c,
	// and share one run id.
	os.RemoveAll(dir)
	finished := auditCLICommand("backup", []string{"-c", filepath.Join(t.TempDir(), "none.yaml"), "-c", cfg, "-o", "a.zip"})
	if _, err := config.LoadUnchecked(cfg); err != nil {
		t.Fatal(err)
	}
	finished(nil)
	got := lines()
	if len(got) != 2 {
		t.Fatalf("two -c: %v", got)
	}
	runOf := func(l string) string {
		var v struct {
			Fields map[string]string `json:"fields"`
		}
		json.Unmarshal([]byte(l), &v)
		return v.Fields["run"]
	}
	if runOf(got[0]) == "" || runOf(got[0]) != runOf(got[1]) {
		t.Errorf("the two lines do not share a run id: %v", got)
	}
}
