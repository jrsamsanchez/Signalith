// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Fluent Bit keeps what it cannot send yet in its buffer on disk, up to
// each output's storage.total_limit_size, and drops the oldest past it.
// The server's configuration sets 1 GB, which on a computer with less
// free space fills the disk first: Fluent Bit then cannot write new
// chunks and loses them, and other programs there fail too. So the
// agent lowers the limit to a share of the free space where the buffer
// is, each time it writes the configuration (a new one, and at start).
// The share is for all the outputs together: each output has its own
// limit, and they share the one folder.
const (
	// bufferShare: the buffer may take a quarter of the free space (the
	// space it already holds counts as free).
	bufferShare = 4
	// bufferFloor is the least it gets, so a nearly full disk still
	// buffers a short outage; on a disk with less than twice that free,
	// half the free space, so the buffer never fills it.
	bufferFloor = 64 << 20
	// bufferMin is the least an output gets, however little is free:
	// Fluent Bit's limit is in whole megabytes.
	bufferMin = 1 << 20
	// bufferDefault is the limit of an output that sets none.
	bufferDefault = 1 << 30
)

// diskFree is the space free at path's file system; tests
// replace it.
var diskFree = freeSpace

// storagePath is the [SERVICE] storage.path of the Fluent Bit
// configuration conf, "" when it sets none.
func storagePath(conf string) string {
	sec, path := "", ""
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			sec = strings.ToLower(line)
			continue
		}
		if k, v, _ := strings.Cut(strings.Join(strings.Fields(line), " "), " "); sec == "[service]" && strings.EqualFold(k, "storage.path") {
			path = v
		}
	}
	return path
}

// bufferCap is the most the buffer in dir may hold, for all outputs
// together: a share of the free space on its file system, counting what
// it holds already, with a floor of at most half that space; 0 when the
// free space cannot be told, which leaves the configuration's limits as
// they are.
func bufferCap(dir string) int64 {
	if dir == "" {
		return 0
	}
	free, err := diskFree(existingParent(dir))
	if err != nil || free < 0 {
		return 0
	}
	used, _ := bufferUsed(dir)
	space := free + used
	return max(space/bufferShare, min(bufferFloor, space/2), bufferMin)
}

// existingParent is dir, or the nearest folder above it that exists.
func existingParent(dir string) string {
	for {
		if _, err := os.Stat(dir); err == nil {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			return dir
		}
		dir = up
	}
}

// capBuffer sets the [OUTPUT]s' storage.total_limit_size in conf so that
// together they hold at most limit: each keeps what it says (or
// bufferDefault when it sets none or none the agent can read), and when
// they add up to more, each is lowered in proportion, to at least
// bufferMin. With limit 0 they keep what they say. It returns the
// configuration and the total of the limits it set.
func capBuffer(conf string, limit int64) (string, int64) {
	lines := strings.Split(conf, "\n")
	key := func(l string) (string, string) {
		k, v, _ := strings.Cut(strings.Join(strings.Fields(l), " "), " ")
		return strings.ToLower(k), v
	}
	// Which outputs set a limit (the section's header line), and what.
	sets := map[int]bool{}
	asked := map[int]int64{}
	size := func(v string) int64 {
		n, ok := parseSize(v)
		if !ok || n <= 0 {
			n = bufferDefault
		}
		return n
	}
	out := -1
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") {
			out = -1
			if strings.EqualFold(t, "[OUTPUT]") {
				out = i
				asked[i] = bufferDefault
			}
			continue
		}
		if k, v := key(t); out >= 0 && k == "storage.total_limit_size" {
			sets[out] = true
			asked[out] = size(v)
		}
	}
	var sum int64
	for _, n := range asked {
		sum = min(sum, 1<<62-n) + n
	}
	var total int64
	set := func(v string) string {
		n := size(v)
		if limit > 0 && sum > limit {
			n = max(int64(float64(n)/float64(sum)*float64(limit)), bufferMin)
		}
		f := formatSize(n)
		m, _ := parseSize(f)
		total += m
		return fmt.Sprintf("    %-20s %s", "storage.total_limit_size", f)
	}
	var b strings.Builder
	out = -1
	for i, l := range lines {
		if i > 0 {
			b.WriteString("\n")
		}
		t := strings.TrimSpace(l)
		cr := ""
		if strings.HasSuffix(l, "\r") {
			cr = "\r"
		}
		switch k, v := key(t); {
		case strings.HasPrefix(t, "["):
			out = -1
			b.WriteString(l)
			if strings.EqualFold(t, "[OUTPUT]") {
				out = i
				if !sets[i] {
					b.WriteString("\n" + set("") + cr)
				}
			}
		case out >= 0 && k == "storage.total_limit_size":
			b.WriteString(set(v) + cr)
		default:
			b.WriteString(l)
		}
	}
	return b.String(), total
}

// parseSize reads a Fluent Bit size: a number of bytes, or of K, M or G
// (with or without a B, any case).
func parseSize(v string) (int64, bool) {
	v = strings.ToUpper(strings.TrimSpace(v))
	v = strings.TrimSuffix(v, "B")
	mult := int64(1)
	switch {
	case strings.HasSuffix(v, "K"):
		mult = 1 << 10
	case strings.HasSuffix(v, "M"):
		mult = 1 << 20
	case strings.HasSuffix(v, "G"):
		mult = 1 << 30
	}
	if mult > 1 {
		v = v[:len(v)-1]
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > (1<<62)/mult {
		return 0, false
	}
	return n * mult, true
}

// formatSize writes n bytes as Fluent Bit reads it, in whole megabytes
// (at least one) unless it is whole gigabytes.
func formatSize(n int64) string {
	if n >= 1<<30 && n%(1<<30) == 0 {
		return strconv.FormatInt(n>>30, 10) + "G"
	}
	return strconv.FormatInt(max(n>>20, 1), 10) + "M"
}

// bufferUsed is the size and number of the chunk files (*.flb) in the
// buffer folder dir.
func bufferUsed(dir string) (int64, int) {
	var size int64
	n := 0
	walkChunks(dir, func(_ string, info fs.FileInfo) {
		size += info.Size()
		n++
	})
	return size, n
}

// removeEmptyChunks removes the empty chunk files in dir, which Fluent
// Bit leaves when it could not write them (a full disk) and then reads
// at every start; it returns how many.
func removeEmptyChunks(dir string) int {
	n := 0
	walkChunks(dir, func(path string, info fs.FileInfo) {
		if info.Size() == 0 && os.Remove(path) == nil {
			n++
		}
	})
	return n
}

// walkChunks calls f with each chunk file (*.flb, a plain file, not a
// link) in dir and the folders in it.
func walkChunks(dir string, f func(string, fs.FileInfo)) {
	if dir == "" {
		return
	}
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || !strings.EqualFold(filepath.Ext(path), ".flb") {
			return nil
		}
		if info, err := d.Info(); err == nil {
			f(path, info)
		}
		return nil
	})
}

// dropLines are what Fluent Bit writes when it loses data it could not
// buffer: chunks it could not create on a full disk, and the oldest it
// removed to keep under the limit.
var dropLines = []string{
	"could not create chunk",
	"no available chunk",
	"space in filesystem to buffer chunk",
	"[input chunk] remove chunk",
}

// noteFluentBitLine counts the lines Fluent Bit writes that say it lost
// data.
func (a *Agent) noteFluentBitLine(line string) {
	l := strings.ToLower(line)
	for _, d := range dropLines {
		if strings.Contains(l, d) {
			a.dropped.Add(1)
			return
		}
	}
}

// writeFluentBitConf writes Fluent Bit's configuration conf, with its
// buffer limited to what the disk holds (see bufferCap), checked again
// after that change.
func (a *Agent) writeFluentBitConf(conf string) error {
	dir := storagePath(conf)
	capped, limit := capBuffer(conf, bufferCap(dir))
	if err := checkFluentBit(capped, a.fluentBitRules()); err != nil {
		return err
	}
	if err := writeFile(a.Paths.fluentBitConf(), []byte(capped), 0o600); err != nil {
		return err
	}
	a.mu.Lock()
	a.fbBuffer, a.fbLimit = dir, limit
	a.mu.Unlock()
	return nil
}
