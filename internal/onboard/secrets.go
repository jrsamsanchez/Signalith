// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package onboard

import "github.com/jrsamsanchez/signalith/internal/redact"

// MaskSecrets replaces credentials in a sample line with [masked] before
// the line is sent to an AI model (see redact.Secrets).
func MaskSecrets(line string) string { return redact.Secrets(line) }

// MaskSecretLines masks each line, and every line inside a private key
// block that spans lines (see redact.SecretLines).
func MaskSecretLines(lines []string) []string { return redact.SecretLines(lines) }
