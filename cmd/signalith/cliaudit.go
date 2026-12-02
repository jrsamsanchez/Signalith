// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Commands run on a server (signalith cluster, tokens, passwd) change
// what the server does, but have no audit log of their own: a line
// printed to the terminal is no audit record (SH-09, SH-13). So each one
// also leaves its audit line in the inbox of the server's audit spool,
// and the server logs it as an audit line, with the rest of its own,
// within a few seconds, or when it next starts if it is stopped. The
// server chains and signs it like every other.

// auditInboxDir is the inbox's folder in the audit spool folder.
const auditInboxDir = "inbox"

// auditInboxEvery is how often a server reads the inbox.
var auditInboxEvery = 5 * time.Second

// maxInboxFiles caps the lines read from the inbox at once, and
// maxInboxLine one line's size.
const (
	maxInboxFiles = 1000
	maxInboxLine  = 64 << 10
)

// inboxLine is an audit line a command left.
type inboxLine struct {
	Time    time.Time         `json:"time"`
	By      string            `json:"by"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
}

// cliAudit prints an audit line of a command to log, and leaves it in the
// inbox of the server whose state folder is stateDir. It never fails the
// command: a line it cannot leave is said on the terminal.
func cliAudit(log *slog.Logger, stateDir, by, msg string, args ...any) {
	log.Info(msg, append([]any{"audit", true, "by", by}, args...)...)
	if stateDir == "" {
		return
	}
	if err := leaveAuditLine(stateDir, by, msg, args...); err != nil {
		log.Warn("could not leave this audit line for the server; it is only in this output", "err", err)
	}
}

// leaveAuditLine writes one audit line into the inbox.
func leaveAuditLine(stateDir, by, msg string, args ...any) error {
	f := map[string]string{}
	for i := 0; i+1 < len(args); i += 2 {
		if k, ok := args[i].(string); ok && k != "audit" && k != "by" {
			f[k] = fmt.Sprint(args[i+1])
		}
	}
	data, err := json.Marshal(inboxLine{Time: time.Now().UTC(), By: by, Message: msg, Fields: f})
	if err != nil {
		return err
	}
	spool := filepath.Join(stateDir, auditSpoolDir)
	dir := filepath.Join(spool, auditInboxDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	giveToOwnerOf(spool, stateDir)
	giveToOwnerOf(dir, spool)
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := filepath.Join(dir, fmt.Sprintf("%020d-%s.json", inboxStamp(), hex.EncodeToString(b)))
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	giveToOwnerOf(tmp, dir)
	return os.Rename(tmp, name)
}

// readAuditInbox logs, as audit lines, the lines commands left in the
// inbox of the spool folder, and deletes them, every auditInboxEvery
// until ctx ends.
func readAuditInbox(ctx context.Context, spool string, log *slog.Logger) {
	for {
		drainAuditInbox(spool, log)
		select {
		case <-ctx.Done():
			return
		case <-time.After(auditInboxEvery):
		}
	}
}

// drainAuditInbox logs and deletes the lines in the inbox, oldest first.
func drainAuditInbox(spool string, log *slog.Logger) {
	dir := filepath.Join(spool, auditInboxDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names[:min(len(names), maxInboxFiles)] {
		p := filepath.Join(dir, n)
		// Only plain files of a line's size are read: never a link, or a
		// file too large to be a line.
		st, err := os.Lstat(p)
		if err != nil {
			continue
		}
		var data []byte
		if st.Mode().IsRegular() && st.Size() <= maxInboxLine {
			if data, err = os.ReadFile(p); err != nil {
				continue
			}
		}
		var l inboxLine
		if data == nil || len(data) > maxInboxLine || json.Unmarshal(data, &l) != nil || l.Message == "" {
			log.Warn("an audit line left by a command could not be read; it was set aside", "file", n)
			_ = os.Rename(p, p+".bad")
			continue
		}
		args := []any{"audit", true, "by", l.By, "via", "command line", "ran_at", l.Time.UTC().Format(time.RFC3339)}
		keys := make([]string, 0, len(l.Fields))
		for k := range l.Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			switch k {
			case "audit", "by", "via", "ran_at":
				continue
			}
			args = append(args, k, l.Fields[k])
		}
		log.Info(l.Message, args...)
		if err := os.Remove(p); err != nil {
			log.Warn("could not remove an audit line a command left, after logging it", "file", n, "err", err)
		}
	}
}

// lastInboxStamp is the last stamp inboxStamp gave in this process.
var lastInboxStamp atomic.Int64

// inboxStamp is the time in nanoseconds that names an inbox file, made
// larger than the last one when the clock has not moved since: on Windows
// it moves in steps of about 15ms, and two lines of one command would
// otherwise be read in the order of their random suffixes.
func inboxStamp() int64 {
	for {
		last := lastInboxStamp.Load()
		now := time.Now().UnixNano()
		if now <= last {
			now = last + 1
		}
		if lastInboxStamp.CompareAndSwap(last, now) {
			return now
		}
	}
}
