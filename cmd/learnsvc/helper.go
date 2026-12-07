// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

// The root helper does the two things the sandboxed service may not:
// install a new version and install a restored backup. The service asks
// by leaving an empty "update" file, or the opened "restore" bundle, in
// its request folder on tmpfs; a systemd path unit starts `learnsvc
// helper run`. The helper takes no parameters from the service: it finds
// the version to install itself (G-04), and it never parses the service's
// database.
//
// Everything the service owns is opened through os.Root on folders whose
// own names sit in root-owned directories (/var/lib, /run), so a symlink
// the service plants cannot lead root anywhere else, and every file is
// checked to be a plain file of the service user under a size cap (L4).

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

const (
	buildDir   = "/var/cache/learnsvc-build"
	runtimeDir = "/run/learnsvc"
	maxDB      = 4 * learnsvc.MaxBackup
)

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// serviceUser is the service's account (a variable only for tests).
var serviceUser = "learnsvc"

func serviceIDs() (int, int, error) {
	u, err := user.Lookup(serviceUser)
	if err != nil {
		return 0, 0, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

// openState opens the service's state folder as a root that nothing
// inside it can escape.
func openState() (*os.Root, error) { return os.OpenRoot(stateDir) }

// openRequests opens the request folder on tmpfs the same way, and checks
// that it is a folder the service user owns.
func openRequests() (*os.Root, error) {
	rt, err := os.OpenRoot(runtimeDir)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	fi, err := rt.Lstat("requests")
	if err != nil {
		return nil, err
	}
	uid, _, err := serviceIDs()
	if err != nil {
		return nil, err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !fi.IsDir() || !ok || int(st.Uid) != uid {
		return nil, errors.New("the request folder is not the service's own folder")
	}
	return rt.OpenRoot("requests")
}

// readOwned reads a plain file the service owns, refusing links, devices
// and anything over max bytes.
func readOwned(r *os.Root, name string, max int64) ([]byte, error) {
	li, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !li.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file", name)
	}
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(li, fi) {
		return nil, fmt.Errorf("%s changed while it was opened", name)
	}
	uid, _, err := serviceIDs()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || int(st.Uid) != uid || fi.Size() > max {
		return nil, fmt.Errorf("%s is not a plain file of the service of at most %d bytes", name, max)
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}

// writeOwned writes a file into the service's folder, hands it to the
// service user, syncs it and renames it into place.
func writeOwned(r *os.Root, name string, data []byte) error {
	tmp := name + ".helper-tmp"
	r.Remove(tmp)
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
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
		r.Remove(tmp)
		return err
	}
	return r.Rename(tmp, name)
}

// takeRequest reads and removes one request file; it is removed even when
// refused, so a bad request cannot loop the helper.
func takeRequest(req *os.Root, name string, max int64) ([]byte, bool, error) {
	if _, err := req.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	b, err := readOwned(req, name, max)
	req.Remove(name)
	if err != nil {
		return nil, false, fmt.Errorf("request %s refused: %w", name, err)
	}
	return b, true, nil
}

func note(text string) {
	state, err := openState()
	if err == nil {
		err = writeOwned(state, "helper-note", []byte(text+"\n"))
		state.Close()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "learnsvc: cannot leave a note:", err)
	}
}

// syncLatch records, as root, that setup finished once. The service's own
// marker only ever sets the latch; nothing but a fresh server is without
// it, so a compromised service cannot reopen restore (L8).
func syncLatch() {
	if _, err := os.Lstat(latchFile); err == nil {
		return
	}
	state, err := openState()
	if err != nil {
		return
	}
	defer state.Close()
	if fi, err := state.Lstat("setup-done"); err == nil && fi.Mode().IsRegular() {
		os.MkdirAll(filepath.Dir(latchFile), 0o755)
		os.WriteFile(latchFile, nil, 0o644)
		os.Remove(issueFile)
	}
}

func helperRun(log *slog.Logger) error {
	if os.Geteuid() != 0 {
		return errors.New("the helper runs as root")
	}
	syncLatch()
	req, err := openRequests()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer req.Close()
	if b, ok, err := takeRequest(req, "restore", 4*learnsvc.MaxBackup); err != nil {
		log.Error("restore request", "err", err)
	} else if ok {
		if err := restore(b); err != nil {
			note("A restore failed: " + err.Error())
			run("systemctl", "restart", "learnsvc.service")
			return err
		}
		return nil
	}
	if _, ok, err := takeRequest(req, "update", 0); err != nil {
		log.Error("update request", "err", err)
	} else if ok {
		return update(log)
	}
	return nil
}

// restore installs a restored bundle, only on a server that has never
// finished setup: an in-place restore would drop the deletions made since
// the backup (deviation 3).
func restore(raw []byte) error {
	if _, err := os.Lstat(latchFile); err == nil {
		return errors.New("this server finished setup once; restore only onto a freshly built server")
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
	state, err := openState()
	if err != nil {
		return err
	}
	defer state.Close()
	for _, suffix := range []string{"-wal", "-shm"} {
		state.Remove("learn.db" + suffix)
	}
	if err := writeOwned(state, "learn.db", db); err != nil {
		return err
	}
	if err := writeOwned(state, "restored", nil); err != nil {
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

// goEnv is the whole environment for the Go tool: nothing is inherited.
func goEnv() []string {
	return []string{
		"HOME=" + buildDir, "GOPATH=" + filepath.Join(buildDir, "go"), "GOCACHE=" + filepath.Join(buildDir, "cache"),
		"GOBIN=" + filepath.Join(buildDir, "bin"), "GOTOOLCHAIN=auto", "GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org",
		"GOFLAGS=-mod=readonly -trimpath", "CGO_ENABLED=0", "PATH=/usr/bin:/bin",
	}
}

// latestRelease asks the Go tool for the module's latest release, which
// skips pre-releases and versions the project has retracted.
func latestRelease(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/go", "list", "-m", "-json", modPath+"@latest")
	cmd.Env = goEnv()
	cmd.Dir = buildDir
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go list: %w", err)
	}
	var m struct{ Version string }
	if err := json.Unmarshal(out, &m); err != nil {
		return "", err
	}
	if v, ok := parseVersion(m.Version); !ok || v.pre {
		return "", fmt.Errorf("no release found (latest is %q)", m.Version)
	}
	return m.Version, nil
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
// page, which shows it with its release notes and an Update button.
func helperCheck(log *slog.Logger) error {
	syncLatch()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	os.MkdirAll(buildDir, 0o700)
	v, err := newer(ctx)
	if err != nil {
		return err
	}
	state, err := openState()
	if err != nil {
		return err
	}
	defer state.Close()
	if v == "" {
		state.Remove("offered")
		return nil
	}
	log.Info("update on offer", "version", v)
	return writeOwned(state, "offered", []byte(v+"\n"))
}

// update builds the newest release from source through the Go module
// proxy, checked against the Go checksum database (the Go toolchain the
// module asks for is fetched and checked the same way, by Ubuntu's go),
// installs it, and rolls back to the previous binary and the database as
// it was, held in memory, if the new one does not answer its health check
// within a minute.
func update(log *slog.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	os.MkdirAll(buildDir, 0o700)
	v, err := newer(ctx)
	if err != nil || v == "" {
		note(fmt.Sprintf("An update was asked for, but there is nothing newer to install (%v).", err))
		return run("systemctl", "restart", "learnsvc.service")
	}
	bin := filepath.Join(buildDir, "bin")
	os.RemoveAll(bin)
	cmd := exec.CommandContext(ctx, "/usr/bin/go", "install", modPath+"/cmd/learnsvc@"+v)
	cmd.Env = goEnv()
	cmd.Dir = buildDir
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
	state, err := openState()
	if err != nil {
		run("systemctl", "start", "learnsvc.service")
		return err
	}
	defer state.Close()
	// A clean stop checkpoints the write-ahead log away. If one is left,
	// the main file alone is not the database: do not update (L5).
	if fi, err := state.Lstat("learn.db-wal"); err == nil && fi.Size() > 0 {
		note("An update to " + v + " was skipped: the database did not close cleanly. Try again later.")
		return run("systemctl", "start", "learnsvc.service")
	}
	db, err := readOwned(state, "learn.db", maxDB)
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
		state.Remove("learn.db" + suffix)
	}
	if err := writeOwned(state, "learn.db", db); err != nil {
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

// copyFile installs a root-owned executable: write, sync, rename.
func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	tmp := to + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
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
