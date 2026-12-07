// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

// The root helper does the two things the sandboxed service may not:
// install a new version and install a restored backup. The service asks
// by leaving an empty "update" file, or the opened "restore" bundle, in
// its request folder; a systemd path unit starts `learnsvc helper run`.
// The helper takes no parameters from the service: it finds the version
// to install itself (G-04), and it never parses the service's database.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jrsamsanchez/signalith/internal/learnsvc"
)

const buildDir = "/var/cache/learnsvc-build"

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func serviceIDs() (int, int, error) {
	u, err := user.Lookup("learnsvc")
	if err != nil {
		return 0, 0, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

func chownService(path string) error {
	uid, gid, err := serviceIDs()
	if err != nil {
		return err
	}
	return os.Lchown(path, uid, gid)
}

// writeOwned writes a file into the service's folder as root without
// following anything the service may have planted there, then renames it
// into place and hands it to the service user.
func writeOwned(path string, data []byte) error {
	tmp := path + ".helper-tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	uid, gid, err := serviceIDs()
	if err == nil {
		err = f.Chown(uid, gid)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// takeRequest reads and removes one request file, refusing anything that
// is not a plain file of sensible size.
func takeRequest(name string, max int64) ([]byte, bool, error) {
	path := filepath.Join(requestsDir(), name)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		os.Remove(path)
		return nil, false, fmt.Errorf("request %s: %w", name, err)
	}
	defer f.Close()
	os.Remove(path)
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, false, fmt.Errorf("request %s refused: not a plain file of at most %d bytes", name, max)
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	return b, true, err
}

func note(text string) {
	if err := writeOwned(helperNoteFile(), []byte(text+"\n")); err != nil {
		fmt.Fprintln(os.Stderr, "learnsvc: cannot leave a note:", err)
	}
}

func helperRun(log *slog.Logger) error {
	if os.Geteuid() != 0 {
		return errors.New("the helper runs as root")
	}
	if b, ok, err := takeRequest("restore", 4*learnsvc.MaxBackup); err != nil {
		log.Error("restore request", "err", err)
	} else if ok {
		if err := restore(b); err != nil {
			note("A restore failed: " + err.Error())
			run("systemctl", "restart", "learnsvc.service")
			return err
		}
		return nil
	}
	if _, ok, err := takeRequest("update", 0); err != nil {
		log.Error("update request", "err", err)
	} else if ok {
		return update(log)
	}
	return nil
}

func restore(raw []byte) error {
	if _, err := os.Lstat(filepath.Join(stateDir, "setup-done")); err == nil {
		return errors.New("setup is finished; restores happen only before it")
	}
	tmp, err := os.MkdirTemp("/run", "learnsvc-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := learnsvc.Unpack(raw, filepath.Join(tmp, "learn.db"), tmp); err != nil {
		return err
	}
	if _, err := learnsvc.LoadKeys(tmp); err != nil {
		return fmt.Errorf("the backup's keys are damaged: %w", err)
	}
	db, err := os.ReadFile(filepath.Join(tmp, "learn.db"))
	if err != nil {
		return err
	}
	if err := run("systemctl", "stop", "learnsvc.service"); err != nil {
		return err
	}
	for _, f := range learnsvc.KeyFiles {
		cred := filepath.Join(credsDir, f+".cred")
		if err := run("systemd-creds", "encrypt", "--name="+f, filepath.Join(tmp, f), cred+".new"); err != nil {
			return err
		}
	}
	for _, f := range learnsvc.KeyFiles {
		cred := filepath.Join(credsDir, f+".cred")
		os.Rename(cred, cred+".prev")
		if err := os.Rename(cred+".new", cred); err != nil {
			return err
		}
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		os.Remove(dbPath() + suffix)
	}
	if err := writeOwned(dbPath(), db); err != nil {
		return err
	}
	if err := writeOwned(restoredFile(), nil); err != nil {
		return err
	}
	note("The server was restored from a backup. Register both passkeys and make a new backup key on the setup page.")
	return run("systemctl", "start", "learnsvc.service")
}

// semver is vMAJOR.MINOR.PATCH with an optional pre-release (a Go
// pseudo-version for a build from a commit counts as one).
type semver struct {
	n   [3]int
	pre bool
}

func parseVersion(v string) (semver, bool) {
	var s semver
	v, ok := strings.CutPrefix(v, "v")
	if !ok {
		return s, false
	}
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		s.pre = v[i] == '-'
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return s, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return s, false
		}
		s.n[i] = n
	}
	return s, true
}

func (a semver) less(b semver) bool {
	for i := range a.n {
		if a.n[i] != b.n[i] {
			return a.n[i] < b.n[i]
		}
	}
	return a.pre && !b.pre
}

// latestRelease asks the Go module proxy for the module's tagged releases
// and returns the newest one that is not a pre-release.
func latestRelease(ctx context.Context) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://proxy.golang.org/"+modPath+"/@v/list", nil)
	c := &http.Client{Timeout: 30 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("module proxy answered %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	best, bestV := "", semver{}
	for _, line := range strings.Fields(string(b)) {
		v, ok := parseVersion(line)
		if !ok || v.pre {
			continue
		}
		if best == "" || bestV.less(v) {
			best, bestV = line, v
		}
	}
	if best == "" {
		return "", errors.New("no release found")
	}
	return best, nil
}

// newer returns the release to offer, or "" when the running one is the
// newest.
func newer(ctx context.Context) (string, error) {
	latest, err := latestRelease(ctx)
	if err != nil {
		return "", err
	}
	cur, ok := parseVersion(version())
	lv, _ := parseVersion(latest)
	if ok && !cur.less(lv) {
		return "", nil
	}
	return latest, nil
}

// helperCheck runs daily: it leaves the version on offer for the owner
// page, which shows it with an Update button.
func helperCheck(log *slog.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := os.Lstat(filepath.Join(stateDir, "setup-done")); err == nil {
		os.Remove(issueFile)
	}
	v, err := newer(ctx)
	if err != nil {
		return err
	}
	if v == "" {
		os.Remove(offeredFile())
		return nil
	}
	log.Info("update on offer", "version", v)
	return writeOwned(offeredFile(), []byte(v+"\n"))
}

// update builds the newest release from source through the Go module
// proxy, checked against the Go checksum database, installs it, and rolls
// back to the previous binary and a copy of the database if the new one
// does not answer its health check within a minute.
func update(log *slog.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	v, err := newer(ctx)
	if err != nil || v == "" {
		note(fmt.Sprintf("An update was asked for, but there is nothing newer to install (%v).", err))
		return run("systemctl", "restart", "learnsvc.service")
	}
	bin := filepath.Join(buildDir, "bin")
	os.RemoveAll(bin)
	cmd := exec.CommandContext(ctx, "/usr/bin/go", "install", modPath+"/cmd/learnsvc@"+v)
	cmd.Env = []string{
		"HOME=" + buildDir, "GOPATH=" + filepath.Join(buildDir, "go"), "GOCACHE=" + filepath.Join(buildDir, "cache"),
		"GOBIN=" + bin, "GOTOOLCHAIN=auto", "GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org",
		"GOFLAGS=-mod=readonly -trimpath", "CGO_ENABLED=0", "PATH=/usr/bin:/bin",
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		note("Building " + v + " failed; nothing changed.")
		return errors.Join(err, run("systemctl", "restart", "learnsvc.service"))
	}
	out, err := exec.Command(filepath.Join(bin, "learnsvc"), "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != v {
		note("The build of " + v + " did not report that version; nothing changed.")
		return errors.Join(err, run("systemctl", "restart", "learnsvc.service"))
	}

	if err := run("systemctl", "stop", "learnsvc.service"); err != nil {
		return err
	}
	// The rollback copy of the database stays in memory only, so no stale
	// copy keeps an address that is later deleted.
	db, err := os.ReadFile(dbPath())
	if err == nil {
		err = copyFile(binPath, binPath+".prev")
	}
	if err == nil {
		err = copyFile(filepath.Join(bin, "learnsvc"), binPath)
	}
	if err != nil {
		note("Installing " + v + " failed before it started; nothing changed.")
		return errors.Join(err, run("systemctl", "start", "learnsvc.service"))
	}
	note("Updated to " + v + ".")
	if err := run("systemctl", "start", "learnsvc.service"); err == nil && healthy(v) {
		log.Info("updated", "version", v)
		return nil
	}

	log.Error("update failed its health check; rolling back", "version", v)
	run("systemctl", "stop", "learnsvc.service")
	if err := copyFile(binPath+".prev", binPath); err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		os.Remove(dbPath() + suffix)
	}
	if err := writeOwned(dbPath(), db); err != nil {
		return err
	}
	note("Update to " + v + " failed its health check and was rolled back to " + version() + ".")
	return run("systemctl", "start", "learnsvc.service")
}

func healthy(v string) bool {
	c := &http.Client{Timeout: 5 * time.Second}
	for range 30 {
		time.Sleep(2 * time.Second)
		resp, err := c.Get("http://" + listen + "/v1/health")
		if err != nil {
			continue
		}
		var h struct {
			OK      bool   `json:"ok"`
			Version string `json:"version"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&h)
		resp.Body.Close()
		if err == nil && h.OK && h.Version == v {
			return true
		}
	}
	return false
}

// copyFile installs a root-owned executable by write-then-rename.
func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	tmp := to + ".tmp"
	os.Remove(tmp)
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, to)
}

// initKeys makes the data keys on first boot and stores them only as
// systemd encrypted credentials; the plain files live in /run for a moment
// and are removed.
func initKeys() error {
	if os.Geteuid() != 0 {
		return errors.New("run as root")
	}
	if m, _ := filepath.Glob(filepath.Join(credsDir, "*.cred")); len(m) > 0 {
		return errors.New("keys already exist; they are never replaced in place")
	}
	if err := os.MkdirAll(credsDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("/run", "learnsvc-keys-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := learnsvc.GenerateKeys(tmp); err != nil {
		return err
	}
	for _, f := range learnsvc.KeyFiles {
		if err := run("systemd-creds", "encrypt", "--name="+f, filepath.Join(tmp, f), filepath.Join(credsDir, f+".cred")); err != nil {
			return err
		}
	}
	return nil
}
