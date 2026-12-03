// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The one-time revoke is noted as done only when every path was dealt
// with: a path that is gone counts as dealt with, any other failure does
// not, and the remaining paths are still tried.
func TestRevokeEach(t *testing.T) {
	_, statErr := os.Stat(filepath.Join(t.TempDir(), "gone"))
	if !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("stat of a missing path: %v", statErr)
	}
	for _, tc := range []struct {
		name string
		errs map[string]error
		want bool
	}{
		{"all revoked", nil, true},
		{"one gone", map[string]error{"b": fmt.Errorf("open: %w", statErr)}, true},
		{"one failed", map[string]error{"b": errors.New("access is denied")}, false},
		{"first failed", map[string]error{"a": errors.New("access is denied")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tried []string
			got := revokeEach([]string{"a", "b", "c"}, func(p string) error {
				tried = append(tried, p)
				return tc.errs[p]
			})
			if got != tc.want {
				t.Errorf("revokeEach = %v, want %v", got, tc.want)
			}
			if !reflect.DeepEqual(tried, []string{"a", "b", "c"}) {
				t.Errorf("tried %v, want every path", tried)
			}
		})
	}
	if !revokeEach(nil, func(string) error { return errors.New("not called") }) {
		t.Error("no paths: want done")
	}
}
