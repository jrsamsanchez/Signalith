// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCapBuffer(t *testing.T) {
	conf := "[SERVICE]\n    storage.path /x/buffer\n\n[OUTPUT]\n    Name http\n    storage.total_limit_size 1G\n    Retry_Limit False\n\n[OUTPUT]\n    Name http\n"
	lim := func(v string) string { return "    storage.total_limit_size " + v }
	for _, c := range []struct {
		limit int64
		want  []string
		total int64
	}{
		// A small disk lowers both, sharing the limit, and the output
		// without one gets one (INS3-03).
		{100 << 20, []string{lim("50M"), lim("50M")}, 100 << 20},
		{12 << 20, []string{lim("6M"), lim("6M")}, 12 << 20},
		// Never under a megabyte each.
		{1 << 20, []string{lim("1M"), lim("1M")}, 2 << 20},
		// A roomy one keeps 1G each; unknown keeps it too.
		{8 << 30, []string{lim("1G"), lim("1G")}, 2 << 30},
		{0, []string{lim("1G"), lim("1G")}, 2 << 30},
	} {
		got, total := capBuffer(conf, c.limit)
		if strings.Count(got, c.want[0]) != 2 || strings.Count(got, "storage.total_limit_size") != 2 || total != c.total {
			t.Errorf("limit %d: total %d\n%s", c.limit, total, got)
		}
		// Nothing else changes, and the limit stays where it was.
		if !strings.Contains(got, "    Name http\n"+c.want[0]+"\n    Retry_Limit False\n") || !strings.HasPrefix(got, "[SERVICE]\n    storage.path /x/buffer\n") {
			t.Errorf("limit %d moved things:\n%s", c.limit, got)
		}
	}
	// Windows line ends stay.
	got, _ := capBuffer(strings.ReplaceAll(conf, "\n", "\r\n"), 100<<20)
	if strings.Count(got, "\r\n") != strings.Count(got, "\n") || strings.Count(got, lim("50M")+"\r\n") != 2 {
		t.Errorf("CRLF: %q", got)
	}
	// Outputs that ask for different limits are lowered in proportion.
	two := "[OUTPUT]\n    Name http\n    storage.total_limit_size 3G\n[OUTPUT]\n    Name http\n    storage.total_limit_size 1G\n"
	if got, total := capBuffer(two, 400<<20); !strings.Contains(got, lim("300M")) || !strings.Contains(got, lim("100M")) || total != 400<<20 {
		t.Errorf("proportion: total %d\n%s", total, got)
	}
	// Together under the limit, they keep what they ask.
	if got, total := capBuffer(two, 8<<30); !strings.Contains(got, lim("3G")) || !strings.Contains(got, lim("1G")) || total != 4<<30 {
		t.Errorf("roomy: total %d\n%s", total, got)
	}
	if storagePath(conf) != "/x/buffer" || storagePath("[OUTPUT]\n    storage.path /y\n") != "" {
		t.Error("storagePath")
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"1G": 1 << 30, "4g": 4 << 30, "500M": 500 << 20, "64k": 64 << 10, "2MB": 2 << 20, "1234": 1234} {
		if n, ok := parseSize(in); !ok || n != want {
			t.Errorf("%s = %d %v", in, n, ok)
		}
	}
	for _, in := range []string{"", "lots", "-1G", "1T", "99999999999999999G"} {
		if _, ok := parseSize(in); ok {
			t.Errorf("%q read", in)
		}
	}
	if formatSize(1<<30) != "1G" || formatSize(300<<20+5) != "300M" || formatSize(10) != "1M" {
		t.Error("formatSize")
	}
}

// INS3-03: on a small disk the buffer gets a quarter of the free space
// (what it holds counts as free), at least 64 MB or, on a disk with less
// than 128 MB, half of it, so it never fills the disk.
func TestBufferCap(t *testing.T) {
	old := diskFree
	defer func() { diskFree = old }()
	dir := filepath.Join(t.TempDir(), "buffer")
	if err := os.MkdirAll(filepath.Join(dir, "tail.0"), 0o700); err != nil {
		t.Fatal(err)
	}
	chunk := filepath.Join(dir, "tail.0", "1-2.flb")
	if err := os.WriteFile(chunk, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(chunk, 4<<20); err != nil {
		t.Fatal(err)
	}
	var asked string
	free := int64(400 << 20)
	diskFree = func(p string) (int64, error) { asked = p; return free, nil }
	if got := bufferCap(dir); got != 101<<20 || asked != dir {
		t.Errorf("400 MB free: %d at %s", got, asked)
	}
	free = 200 << 20
	if got := bufferCap(dir); got != bufferFloor {
		t.Errorf("200 MB free: %d", got)
	}
	// The audit's 24 MB file system: half of it, not 64 MB.
	free = 20 << 20
	if got := bufferCap(dir); got != 12<<20 {
		t.Errorf("20 MB free: %d", got)
	}
	free = 0
	if got := bufferCap(dir); got != 2<<20 {
		t.Errorf("nothing free: %d", got)
	}
	// A buffer folder not made yet is measured where it will be.
	if bufferCap(filepath.Join(dir, "new", "deeper")); asked != dir {
		t.Errorf("asked about %s", asked)
	}
	diskFree = func(string) (int64, error) { return 0, errors.New("no") }
	if got := bufferCap(dir); got != 0 {
		t.Errorf("unknown: %d", got)
	}
	if n, c := bufferUsed(dir); n != 4<<20 || c != 1 {
		t.Errorf("used %d in %d", n, c)
	}
}

// A full disk leaves empty chunk files; they go before Fluent Bit starts.
func TestRemoveEmptyChunks(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, "tail.0", name)
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	empty, full, other := write("a.flb", ""), write("b.flb", "chunk"), write("c.txt", "")
	if n := removeEmptyChunks(dir); n != 1 {
		t.Errorf("removed %d", n)
	}
	if _, err := os.Stat(empty); !os.IsNotExist(err) {
		t.Error("the empty chunk is still there")
	}
	for _, p := range []string{full, other} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
	if removeEmptyChunks("") != 0 {
		t.Error("no folder")
	}
}

// The agent writes the limit into Fluent Bit's configuration and reports
// the backlog, the limit and Fluent Bit's lines about lost data.
func TestAgentReportsBuffer(t *testing.T) {
	old := diskFree
	defer func() { diskFree = old }()
	diskFree = func(string) (int64, error) { return 200 << 20, nil }
	// Resolved: the check refuses Windows short names (RUNNER~1).
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := Paths{Conf: filepath.Join(dir, "conf"), State: filepath.Join(dir, "state"), FluentBit: "fluent-bit"}
	for _, d := range []string{p.Conf, p.State} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a := &Agent{Paths: p, Settings: Settings{Server: "https://127.0.0.1:7779"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), started: time.Now()}
	a.fluentBit = newProc("fluentbit", a.Log, time.Now, func() {})
	buf := filepath.Join(p.State, "fluent-bit", "buffer")
	conf := "[SERVICE]\n    storage.path " + buf + "\n\n[INPUT]\n    " + testTail + "\n\n[OUTPUT]\n    storage.total_limit_size 1G\n    Name http\n    Match *\n    Host 127.0.0.1\n    tls On\n    tls.verify On\n"
	if err := a.writeFluentBitConf(conf); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p.fluentBitConf()); !strings.Contains(string(b), "    storage.total_limit_size 64M\n") {
		t.Errorf("fluent-bit.conf:\n%s", b)
	}
	if err := os.MkdirAll(filepath.Join(buf, "tail.0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(buf, "tail.0", "1.flb"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.noteFluentBitLine("[2026/11/28 22:10:00] [error] [storage] [cio file] could not create chunk file: tail.0/1-2.flb")
	a.noteFluentBitLine("[error] [input chunk] no available chunk")
	a.noteFluentBitLine("[ info] [input:tail:tail.0] inotify_fs_add(): inode=1 watch_fd=1 name=/var/log/auth.log")
	st := a.Status()
	if len(st.Components) != 1 {
		t.Fatalf("components %+v", st.Components)
	}
	if fb := st.Components[0]; fb.BufferBytes != 5 || fb.BufferLimit != 64<<20 || fb.Dropped != 2 {
		t.Errorf("fluentbit = %+v", fb)
	}
}
