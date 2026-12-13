// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/jrsamsanchez/signalith/internal/config"
)

// Commands that copy key material, change settings and secrets, or read
// events straight from OpenSearch leave an audit line too (AUTH-03), as
// the cluster commands, tokens and passwd do: the server logs who ran
// what, and whether it worked. Running them needs a shell on the server,
// but the audit log is meant to show what was done there.

// auditedSubcommands lists, by command, the subcommands that leave an
// audit line; nil means every use of the command.
var auditedSubcommands = map[string][]string{
	"backup":      nil,
	"restore":     nil,
	"query":       nil,
	"secrets":     {"encrypt", "set", "rotate-master", "decrypt"},
	"settings":    {"reset"},
	"report":      {"revoke-key"},
	"content":     {"install", "remove", "import-revocations"},
	"sample-data": {"load", "remove"},
	"archive":     {"decrypt", "restore"},
	// OpenSearch's admin certificate: snapshots replace or remove every
	// index, the audit records' too, and audit-retention decides when
	// OpenSearch deletes those (FIN-AUTH-01). Every snapshot use, list
	// too, as flags may stand between its words.
	"opensearch": {"snapshot", "audit-retention", "snapshot-role", "remove"},
}

// maxAuditedArgs caps the arguments kept in the audit line.
const maxAuditedArgs = 1024

// auditedCommand returns the name a command run is audited under, such as
// "secrets decrypt", or false when it leaves no line (a subcommand that
// only reads what the server shows anyway). Help is not guessed from the
// arguments: a word "help" can be a file name or a search term, so every
// run of an audited command leaves its lines (AUTH-03).
func auditedCommand(cmd string, args []string) (string, bool) {
	subs, ok := auditedSubcommands[cmd]
	if !ok {
		return "", false
	}
	if subs == nil {
		return cmd, true
	}
	if len(args) == 0 || !slices.Contains(subs, args[0]) {
		return "", false
	}
	return cmd + " " + args[0], true
}

// configPathOf returns the config file a command's arguments name with
// -c, or the default one.
func configPathOf(args []string) string {
	for i, a := range args {
		for _, f := range []string{"-c", "--c"} {
			if a == f && i+1 < len(args) {
				return args[i+1]
			}
			if v, ok := strings.CutPrefix(a, f+"="); ok {
				return v
			}
		}
	}
	return defaultConfigPath()
}

// clip cuts s to maxAuditedArgs bytes.
func clip(s string) string {
	if len(s) > maxAuditedArgs {
		return s[:maxAuditedArgs] + "…"
	}
	return s
}

// auditCLICommand leaves the audit lines of an audited command run: one
// when the command reads its config, before it does anything with it, so
// a command that is stopped part way (Ctrl-C, a closed pipe) still leaves
// what was started, by whom, and one after with whether it worked. Both
// carry the same run id, so a start without a result shows a run that was
// stopped. The lines go to the state folder of the config the command
// reads, not one guessed from its arguments (AUTH-03). It returns the
// function that leaves the second; for a command that is not audited, one
// that does nothing. It never changes the command's result; a line it
// cannot leave is said on standard error.
func auditCLICommand(cmd string, args []string) (finished func(error)) {
	name, ok := auditedCommand(cmd, args)
	if !ok {
		return func(error) {}
	}
	run := newRunID()
	by, shown := cliUser(), clip(strings.Join(args, " "))
	leave := func(state, msg string, fields ...any) {
		if err := leaveAuditLine(state, by, msg, fields...); err != nil {
			fmt.Fprintln(os.Stderr, "Note: could not leave the audit line for the server:", err)
		}
	}
	var mu sync.Mutex
	var states []string
	start := func(c *config.Config) {
		state := c.StateDir()
		mu.Lock()
		defer mu.Unlock()
		if state == "" || slices.Contains(states, state) {
			return
		}
		states = append(states, state)
		leave(state, "command started: signalith "+name, "command", "signalith "+name, "args", shown, "run", run, "config", c.Path())
	}
	config.OnFileRead(start)
	return func(runErr error) {
		config.OnFileRead(nil)
		mu.Lock()
		none := len(states) == 0
		mu.Unlock()
		if none {
			// The command read no config: leave the lines where its
			// arguments point, as well as can be told.
			path := configPathOf(args)
			useServiceEnv(path, io.Discard)
			c, err := config.LoadUnchecked(path)
			if err != nil || c.StateDir() == "" {
				fmt.Fprintln(os.Stderr, "Note: no audit line can be left for the server, as its config could not be read:", err)
				return
			}
			start(c)
		}
		fields := []any{"command", "signalith " + name, "args", shown, "run", run, "result", "done"}
		if runErr != nil {
			fields = []any{"command", "signalith " + name, "args", shown, "run", run, "result", "failed", "error", clip(runErr.Error())}
		}
		mu.Lock()
		defer mu.Unlock()
		for _, state := range states {
			leave(state, "command run: signalith "+name, fields...)
		}
	}
}

// newRunID returns a short random id tying a run's audit lines together.
func newRunID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}
