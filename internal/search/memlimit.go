// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"bufio"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
)

// memoryLimit is the least of the memory limits the server runs under, in
// bytes, as far as it can tell: GOMEMLIMIT, the cgroup's (a container or
// a systemd service) and the machine's; 0 when it knows none.
func memoryLimit() int64 {
	limit := int64(math.MaxInt64)
	if n := debug.SetMemoryLimit(-1); n > 0 {
		limit = n
	}
	for _, f := range append(ownCgroupFiles(), "/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes") {
		if n := readLimit(f); n > 0 && n < limit {
			limit = n
		}
	}
	if n := memTotal(); n > 0 && n < limit {
		limit = n
	}
	if limit == math.MaxInt64 {
		return 0
	}
	return limit
}

// ownCgroupFiles are the memory.max files of the cgroup v2 the process
// runs in and of those above it (a systemd service's MemoryMax on a host
// without a cgroup namespace is not at the root).
func ownCgroupFiles() []string {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil
	}
	var files []string
	for _, line := range strings.Split(string(b), "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok || !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
			continue
		}
		for dir := path; dir != "/" && dir != "."; dir = filepath.Dir(dir) {
			files = append(files, filepath.Join("/sys/fs/cgroup", dir, "memory.max"))
		}
	}
	return files
}

// readLimit reads a cgroup memory limit; 0 for none ("max", or v1's
// near-max number).
func readLimit(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n <= 0 || n >= 1<<62 {
		return 0
	}
	return n
}

// memTotal is the machine's memory from /proc/meminfo; 0 elsewhere.
func memTotal() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil || kb <= 0 {
				return 0
			}
			return kb << 10
		}
	}
	return 0
}
