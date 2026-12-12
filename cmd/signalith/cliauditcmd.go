// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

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
}

// maxAuditedArgs caps the arguments kept in the audit line.
const maxAuditedArgs = 1024

// auditedCommand returns the name a command run is audited under, such as
// "secrets decrypt", or false when it leaves no line (help, or a
// subcommand that only reads what the server shows anyway).
func auditedCommand(cmd string, args []string) (string, bool) {
	subs, ok := auditedSubcommands[cmd]
	if !ok {
		return "", false
	}
	for _, a := range args {
		if a == "-h" || a == "-help" || a == "--help" || a == "help" {
			return "", false
		}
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

// auditCLICommand leaves the audit line of an audited command run, after
// it ran: what was run, by whom, and whether it worked. It never changes
// the command's result.
func auditCLICommand(cmd string, args []string, runErr error) {
	name, ok := auditedCommand(cmd, args)
	if !ok {
		return
	}
	path := configPathOf(args)
	useServiceEnv(path, io.Discard)
	c, err := config.LoadUnchecked(path)
	if err != nil || c.StateDir() == "" {
		if runErr == nil {
			fmt.Fprintln(os.Stderr, "Note: no audit line could be left for the server, as its config could not be read:", err)
		}
		return
	}
	shown := strings.Join(args, " ")
	if len(shown) > maxAuditedArgs {
		shown = shown[:maxAuditedArgs] + "…"
	}
	result, detail := "done", ""
	if runErr != nil {
		result, detail = "failed", runErr.Error()
		if len(detail) > maxAuditedArgs {
			detail = detail[:maxAuditedArgs] + "…"
		}
	}
	fields := []any{"command", "signalith " + name, "args", shown, "result", result}
	if detail != "" {
		fields = append(fields, "error", detail)
	}
	cliAudit(newLogger(io.Discard), c.StateDir(), cliUser(), "command run: signalith "+name, fields...)
}
