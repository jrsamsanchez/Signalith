// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeProxy makes the Go proxy's origin for every version be sha.
func fakeProxy(t *testing.T, sha string) {
	old := proxyOrigin
	proxyOrigin = func(context.Context, string) (string, error) { return sha, nil }
	t.Cleanup(func() { proxyOrigin = old })
}

// fakeGitHub answers the API paths the helper reads from a table.
func fakeGitHub(t *testing.T, answers map[string]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		body, ok := answers[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	old := githubAPI
	githubAPI = srv.URL
	t.Cleanup(func() { githubAPI = old })
}

const repoAPI = "/repos/jrsamsanchez/Signalith"

const relSHA = "0123456789abcdef0123456789abcdef01234567"

func goodRelease(files string) map[string]string {
	return map[string]string{
		repoAPI + "/commits/v0.4.7":           `{"sha":"` + relSHA + `"}`,
		repoAPI + "/releases/latest":          `{"tag_name":"v0.4.7","draft":false,"prerelease":false}`,
		repoAPI + "/compare/main..." + relSHA: `{"status":"behind"}`,
		repoAPI + "/commits/" + relSHA + "/check-runs?check_name=ci-passed&per_page=100":                                   `{"check_runs":[{"name":"ci-passed","status":"completed","conclusion":"success","app":{"slug":"github-actions"}}]}`,
		repoAPI + "/actions/workflows/learn-release.yml/runs?event=push&branch=v0.4.7&head_sha=" + relSHA + "&per_page=20": `{"workflow_runs":[{"id":7,"head_sha":"` + relSHA + `","head_branch":"v0.4.7","event":"push","path":".github/workflows/learn-release.yml"}]}`,
		repoAPI + "/actions/runs/7/approvals":                     `[{"state":"approved","environments":[{"name":"learn-release"}],"user":{"id":109085596}}]`,
		repoAPI + "/compare/v0.4.6..." + relSHA + "?per_page=300": `{"files":[` + files + `]}`,
	}
}

// A release is offered only when it is published, on main, green, newer,
// and changes learnsvc (S-06, S-15).
func TestOnlyACheckedReleaseIsOffered(t *testing.T) {
	newHelperFS(t)
	ctx := context.Background()
	learn := `{"filename":"docs/x.md"},{"filename":"internal/learnsvc/gate.go"}`
	fakeGitHub(t, goodRelease(learn))
	fakeProxy(t, relSHA)
	if v, err := newer(ctx, "v0.4.6"); err != nil || v != "v0.4.7" {
		t.Fatalf("good release: %q %v", v, err)
	}
	if v, err := newer(ctx, "v0.4.7"); err != nil || v != "" {
		t.Fatalf("same version offered: %q %v", v, err)
	}
	if v, err := newer(ctx, "v0.5.0"); err != nil || v != "" {
		t.Fatalf("older release offered: %q %v", v, err)
	}
	if v, err := newer(ctx, "(devel)"); err != nil || v != "v0.4.7" {
		t.Fatalf("from a build without a version: %q %v", v, err)
	}

	// The proxy holds another commit under the version: refused (R-01).
	fakeProxy(t, strings.Repeat("f", 40))
	if v, err := newer(ctx, "v0.4.6"); err == nil || !strings.Contains(err.Error(), "not installing") {
		t.Fatalf("a moved tag was offered: %q %v", v, err)
	}
	fakeProxy(t, relSHA)

	fakeGitHub(t, goodRelease(`{"filename":"docs/x.md"},{"filename":"go.modx"}`))
	if v, err := newer(ctx, "v0.4.6"); err != nil || v != "" {
		t.Fatalf("a release that does not touch learnsvc was offered: %q %v", v, err)
	}

	// Waiting for the owner's approval: not offered, and not a failure.
	waiting := goodRelease(learn)
	waiting[repoAPI+"/actions/runs/7/approvals"] = `[]`
	fakeGitHub(t, waiting)
	if v, err := newer(ctx, "v0.4.6"); err != nil || v != "" {
		t.Fatalf("an unapproved release: %q %v", v, err)
	}
	if b, err := os.ReadFile(awaitingRoot); err != nil || string(b) != "v0.4.7\n" {
		t.Fatalf("the waiting release is not shown: %q %v", b, err)
	}
	if _, _, err := vetRelease(ctx, "v0.4.6", "v0.4.7"); !errors.Is(err, errNotApproved) {
		t.Fatalf("install of an unapproved release: %v", err)
	}

	for name, change := range map[string][2]string{
		"draft":             {repoAPI + "/releases/latest", `{"tag_name":"v0.4.7","draft":true}`},
		"pre":               {repoAPI + "/releases/latest", `{"tag_name":"v0.4.7-rc.1"}`},
		"off main":          {repoAPI + "/compare/main..." + relSHA, `{"status":"diverged"}`},
		"red":               {repoAPI + "/commits/" + relSHA + "/check-runs?check_name=ci-passed&per_page=100", `{"check_runs":[{"name":"ci-passed","status":"completed","conclusion":"failure"}]}`},
		"other app":         {repoAPI + "/commits/" + relSHA + "/check-runs?check_name=ci-passed&per_page=100", `{"check_runs":[{"name":"ci-passed","status":"completed","conclusion":"success","app":{"slug":"someone-else"}}]}`},
		"no ci":             {repoAPI + "/commits/" + relSHA + "/check-runs?check_name=ci-passed&per_page=100", `{"check_runs":[{"name":"ci-passed","status":"in_progress"}]}`},
		"approved by other": {repoAPI + "/actions/runs/7/approvals", `[{"state":"approved","environments":[{"name":"learn-release"}],"user":{"id":1}}]`},
		"other env":         {repoAPI + "/actions/runs/7/approvals", `[{"state":"approved","environments":[{"name":"release"}],"user":{"id":109085596}}]`},
		"rejected":          {repoAPI + "/actions/runs/7/approvals", `[{"state":"rejected","environments":[{"name":"learn-release"}],"user":{"id":109085596}}]`},
		"other run":         {repoAPI + "/actions/workflows/learn-release.yml/runs?event=push&branch=v0.4.7&head_sha=" + relSHA + "&per_page=20", `{"workflow_runs":[{"id":7,"head_sha":"` + relSHA + `","head_branch":"main","event":"push","path":".github/workflows/learn-release.yml"}]}`},
		"no commit":         {repoAPI + "/commits/v0.4.7", `{"sha":"main"}`},
		"no answer":         {repoAPI + "/compare/v0.4.6..." + relSHA + "?per_page=300", ""},
		"bad answer":        {repoAPI + "/releases/latest", `{`},
	} {
		a := goodRelease(learn)
		if change[1] == "" {
			delete(a, change[0])
		} else {
			a[change[0]] = change[1]
		}
		fakeGitHub(t, a)
		approval := strings.HasPrefix(name, "approved") || name == "other env" || name == "rejected" || name == "other run"
		if v, err := newer(ctx, "v0.4.6"); v != "" || (err == nil) != approval {
			t.Errorf("%s: offered %q (%v)", name, v, err)
		}
		if _, _, err := vetRelease(ctx, "v0.4.6", "v0.4.7"); approval && !errors.Is(err, errNotApproved) {
			t.Errorf("%s: install vetting gave %v", name, err)
		}
	}
}

func TestTouchesLearnsvc(t *testing.T) {
	list := func(fs ...string) func(func(string) bool) {
		return func(yield func(string) bool) {
			for _, f := range fs {
				if !yield(f) {
					return
				}
			}
		}
	}
	for _, c := range []struct {
		files []string
		cut   bool
		want  bool
	}{
		{[]string{"go.sum"}, false, true},
		{[]string{"cmd/learnsvc/main.go"}, false, true},
		{[]string{"cmd/learnsvcx/main.go", "internal/learn/x.go", "go.mod.bak"}, false, false},
		{nil, true, true},
		{nil, false, false},
	} {
		if got := touchesLearnsvc(c.cut, list(c.files...)); got != c.want {
			t.Errorf("touchesLearnsvc(%v, %v) = %v", c.cut, c.files, got)
		}
	}
}

// helperFS points every helper path into a temporary folder and records
// the system commands instead of running them.
type helperFS struct {
	dir      string
	cmds     []string
	updating bool // what updateRunning answers
	// earlierBoot is what markFromEarlierBoot answers.
	earlierBoot bool
}

func newHelperFS(t *testing.T) *helperFS {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	h := &helperFS{dir: t.TempDir()}
	saved := []*string{&stateDir, &binPath, &latchFile, &rollbackDir, &offeredRoot, &awaitingRoot, &serviceUser}
	old := make([]string, len(saved))
	for i, p := range saved {
		old[i] = *p
	}
	oldRun, oldEuid, oldUpdating, oldEarlier := run, geteuid, updateRunning, markFromEarlierBoot
	t.Cleanup(func() {
		for i, p := range saved {
			*p = old[i]
		}
		run, geteuid, updateRunning, markFromEarlierBoot = oldRun, oldEuid, oldUpdating, oldEarlier
	})
	stateDir = filepath.Join(h.dir, "state")
	binPath = filepath.Join(h.dir, "bin", "learnsvc")
	latchFile = filepath.Join(h.dir, "etc", "setup-done")
	rollbackDir = filepath.Join(h.dir, "rollback")
	offeredRoot = filepath.Join(h.dir, "etc", "offered")
	awaitingRoot = filepath.Join(h.dir, "etc", "awaiting")
	serviceUser = u.Username
	geteuid = func() int { return 0 }
	for _, d := range []string{stateDir, filepath.Dir(binPath), rollbackDir, filepath.Dir(latchFile)} {
		os.MkdirAll(d, 0o700)
	}
	run = func(name string, args ...string) error {
		h.cmds = append(h.cmds, name+" "+strings.Join(args, " "))
		return nil
	}
	updateRunning = func() bool { return h.updating }
	markFromEarlierBoot = func() bool { return h.earlierBoot }
	return h
}

func (h *helperFS) read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// An update cut short by a reboot is undone at the next boot: the old
// binary and the database as they were come back, and the owner is told
// (S-07).
func TestInterruptedUpdateIsRolledBackAtBoot(t *testing.T) {
	h := newHelperFS(t)
	os.WriteFile(binPath, []byte("old binary"), 0o755)
	os.WriteFile(filepath.Join(stateDir, "learn.db"), []byte("old db"), 0o600)
	state, err := openState()
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if err := saveForRollback(state, "v0.4.6", "v0.4.7"); err != nil {
		t.Fatal(err)
	}
	writeOwned(state, holdName, nil)
	if fi, err := os.Stat(filepath.Join(rollbackDir, "learn.db")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("rollback copy: %v %v", fi, err)
	}
	// The new version ran and changed both; then the server rebooted.
	os.WriteFile(binPath, []byte("new binary"), 0o755)
	os.WriteFile(filepath.Join(stateDir, "learn.db"), []byte("migrated db"), 0o600)
	os.WriteFile(filepath.Join(stateDir, "learn.db-wal"), []byte("wal"), 0o600)
	if err := helperRecover(); err != nil {
		t.Fatal(err)
	}
	if h.read(t, binPath) != "old binary" || h.read(t, filepath.Join(stateDir, "learn.db")) != "old db" {
		t.Fatal("the old version was not put back")
	}
	for _, gone := range []string{filepath.Join(stateDir, "learn.db-wal"), filepath.Join(stateDir, holdName), filepath.Join(rollbackDir, "pending")} {
		if _, err := os.Lstat(gone); err == nil {
			t.Errorf("%s left behind", gone)
		}
	}
	if n := h.read(t, filepath.Join(stateDir, "helper-note")); !strings.Contains(n, "v0.4.7 was interrupted and was rolled back to v0.4.6") {
		t.Fatalf("note = %q", n)
	}
	// The service waits for the recover step, so the step itself never
	// asks systemd to start or stop it: that would wait forever.
	if len(h.cmds) != 0 {
		t.Fatalf("recover ran commands: %v", h.cmds)
	}
	// With nothing pending, recover only clears a stale hold.
	writeOwned(state, holdName, nil)
	if err := helperRecover(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(stateDir, holdName)); err == nil {
		t.Fatal("a stale hold was kept")
	}
}

// During an update the helper starts the new version itself, and the
// service pulls the recover step in at that start. The step must then
// leave everything to the helper: no rollback under it, no systemd calls.
func TestRecoverLeavesARunningUpdateAlone(t *testing.T) {
	h := newHelperFS(t)
	os.WriteFile(binPath, []byte("old binary"), 0o755)
	os.WriteFile(filepath.Join(stateDir, "learn.db"), []byte("old db"), 0o600)
	state, err := openState()
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if err := saveForRollback(state, "v0.4.6", "v0.4.7"); err != nil {
		t.Fatal(err)
	}
	writeOwned(state, holdName, nil)
	os.WriteFile(binPath, []byte("new binary"), 0o755)
	h.updating = true
	if err := helperRecover(); err != nil {
		t.Fatal(err)
	}
	if h.read(t, binPath) != "new binary" {
		t.Fatal("recover rolled back an update the helper is still checking")
	}
	for _, kept := range []string{filepath.Join(rollbackDir, "pending"), filepath.Join(rollbackDir, "learnsvc"), filepath.Join(stateDir, holdName)} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("%s removed during an update: %v", kept, err)
		}
	}
	if len(h.cmds) != 0 {
		t.Fatalf("recover ran commands during an update: %v", h.cmds)
	}
	// A mark from before a reboot is an interrupted update even while the
	// helper runs for something else.
	h.earlierBoot = true
	if err := helperRecover(); err != nil {
		t.Fatal(err)
	}
	if h.read(t, binPath) != "old binary" {
		t.Fatal("an update cut short by a reboot was not rolled back")
	}
	// Once the helper is gone (it crashed), the next start rolls back.
	if err := saveForRollback(state, "v0.4.6", "v0.4.7"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(binPath, []byte("new binary"), 0o755)
	h.earlierBoot = false
	h.updating = false
	if err := helperRecover(); err != nil {
		t.Fatal(err)
	}
	if h.read(t, binPath) != "old binary" {
		t.Fatal("an update the helper abandoned was not rolled back")
	}
}

// Notes add up rather than replace each other, and a failed job is named.
func TestNotesAndFailedJobs(t *testing.T) {
	h := newHelperFS(t)
	note("one")
	if err := helperFailed("learnsvc-check.service"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "a b", "x;rm", strings.Repeat("a", 101), "ünit"} {
		if helperFailed(bad) == nil {
			t.Errorf("unit name %q taken", bad)
		}
	}
	n := h.read(t, filepath.Join(stateDir, "helper-note"))
	if !strings.HasPrefix(n, "one\n") || !strings.Contains(n, "learnsvc-check.service failed") {
		t.Fatalf("note = %q", n)
	}
}

// After setup the daily check warns the owner when root's password is no
// longer locked, or when it cannot tell; before setup and while root is
// locked it says nothing.
func TestRootLockWarning(t *testing.T) {
	newHelperFS(t)
	old := rootLocked
	t.Cleanup(func() { rootLocked = old })
	rootLocked = func() (bool, error) { return false, nil }
	if w := rootLockWarning(); w != "" {
		t.Fatalf("warned before setup finished: %q", w)
	}
	if err := os.WriteFile(latchFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if w := rootLockWarning(); !strings.Contains(w, "NO LONGER LOCKED") {
		t.Fatalf("unlocked root: %q", w)
	}
	rootLocked = func() (bool, error) { return false, errors.New("no passwd") }
	if w := rootLockWarning(); !strings.Contains(w, "could not tell") {
		t.Fatalf("failed check: %q", w)
	}
	rootLocked = func() (bool, error) { return true, nil }
	if w := rootLockWarning(); w != "" {
		t.Fatalf("locked root warned: %q", w)
	}
}

// The offered version lives in a root-owned file, and the daily check
// writes or clears it.
func TestOfferedVersionFile(t *testing.T) {
	newHelperFS(t)
	if os.Geteuid() != 0 {
		t.Skip("needs root to own the file")
	}
	fakeGitHub(t, goodRelease(`{"filename":"go.sum"}`))
	fakeProxy(t, relSHA)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := helperCheck(log); err != nil {
		t.Fatal(err)
	}
	// The test binary reports no release version, so any release is newer.
	if v, err := readOffered(); err != nil || v != "v0.4.7" {
		t.Fatalf("offered = %q %v", v, err)
	}
	os.WriteFile(offeredRoot, []byte("v0.4.7-rc.1\n"), 0o644)
	if _, err := readOffered(); err == nil {
		t.Fatal("a pre-release was offered")
	}
	os.Remove(offeredRoot)
	os.Symlink("/etc/hostname", offeredRoot)
	if _, err := readOffered(); err == nil {
		t.Fatal("the offered file was read through a link")
	}
}

// An update with nothing valid on offer changes nothing and says why.
func TestUpdateWithoutAnOfferChangesNothing(t *testing.T) {
	h := newHelperFS(t)
	os.WriteFile(binPath, []byte("old binary"), 0o755)
	if err := update(slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	if h.read(t, binPath) != "old binary" || !strings.Contains(h.read(t, filepath.Join(stateDir, "helper-note")), "nothing was installed") {
		t.Fatal("an update without an offer did something")
	}
	if len(h.cmds) != 1 || h.cmds[0] != "systemctl restart learnsvc.service" {
		t.Fatalf("commands = %q", h.cmds)
	}
}

func TestRequestsAreTakenOnce(t *testing.T) {
	newHelperFS(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "update"), nil, 0o600)
	os.MkdirAll(filepath.Join(dir, "restore", "x"), 0o700)
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, ok, err := takeRequest(r, "update", 0); !ok || err != nil {
		t.Fatalf("update request: %v %v", ok, err)
	}
	if _, ok, _ := takeRequest(r, "update", 0); ok {
		t.Fatal("a request was taken twice")
	}
	// A folder where a request file belongs is refused and removed (S-10).
	if _, _, err := takeRequest(r, "restore", 1<<20); err == nil {
		t.Fatal("a folder was taken as a request")
	}
	if _, err := os.Lstat(filepath.Join(dir, "restore")); err == nil {
		t.Fatal("the bad request was left to loop the helper")
	}
}

func TestHealthCheckNeedsTheVersionAndTheSelfTest(t *testing.T) {
	for body, want := range map[string]bool{
		`{"ok":true,"version":"v0.4.7"}`:  true,
		`{"ok":false,"version":"v0.4.7"}`: false,
		`{"ok":true,"version":"v0.4.6"}`:  false,
		`not json`:                        false,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
		if got := healthOnce(srv.Client(), srv.URL, "v0.4.7"); got != want {
			t.Errorf("health %s = %v", body, got)
		}
		srv.Close()
	}
	if healthOnce(http.DefaultClient, "http://127.0.0.1:1/", "v0.4.7") {
		t.Error("no answer counted as healthy")
	}
}

func TestRelockAction(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		passwd, who string
		since       time.Time
		want        string
	}{
		{"root L 12/08/2026 0 99999 7 -1", "", now.Add(-2 * time.Hour), "clear"},
		{"root P 12/08/2026 0 99999 7 -1", "root tty1 2026-12-08 11:00", now.Add(-2 * time.Hour), "clear"},
		{"root P 12/08/2026 0 99999 7 -1", "", time.Time{}, "watch"},
		{"root P 12/08/2026 0 99999 7 -1", "", now.Add(-30 * time.Minute), "watch"},
		{"root P 12/08/2026 0 99999 7 -1", "", now.Add(-61 * time.Minute), "lock"},
		{"root NP 12/08/2026 0 99999 7 -1", "\n", now.Add(-2 * time.Hour), "lock"},
	} {
		if got := relockAction(c.passwd, c.who, c.since, now); got != c.want {
			t.Errorf("relockAction(%q, %q, %v) = %q, want %q", c.passwd, c.who, c.since, got, c.want)
		}
	}
}

func TestRootFilesAreWrittenWhole(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "f")
	if err := writeRoot(p, []byte("a"), 0o640); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := copyFile(p, filepath.Join(dir, "g")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "g")); fi.Mode().Perm() != 0o755 {
		t.Fatalf("copy mode %v", fi.Mode())
	}
	if copyFile(filepath.Join(dir, "none"), filepath.Join(dir, "h")) == nil {
		t.Fatal("copied a missing file")
	}
	env := strings.Join(goEnv(), " ")
	for _, want := range []string{"GOSUMDB=sum.golang.org", "GOPROXY=https://proxy.golang.org", "CGO_ENABLED=0"} {
		if !strings.Contains(env, want) {
			t.Errorf("go env lacks %s", want)
		}
	}
}

// On the very first boot the recover step runs before systemd has made the
// service's state folder. That is not a failure: a failed unit there would
// show in the owner's alerts for a server that is fine.
func TestRecoverOnFirstBootHasNothingToDo(t *testing.T) {
	h := newHelperFS(t)
	if err := os.RemoveAll(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := helperRecover(); err != nil {
		t.Fatalf("recover on a server that never started the service: %v", err)
	}
	if len(h.cmds) != 0 {
		t.Fatalf("recover ran commands on first boot: %v", h.cmds)
	}
	// With an update pending, a missing state folder is a real fault.
	if err := os.WriteFile(filepath.Join(rollbackDir, "pending"), []byte("v0.4.6 v0.4.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := helperRecover(); err == nil {
		t.Fatal("recover with a pending update and no state folder reported success")
	}
}

// An update request is empty (install the offered release) or "check"
// (look for one now, install nothing); anything else is refused.
func TestUpdateRequestKind(t *testing.T) {
	for body, want := range map[string]string{"": "install", "\n": "install", "check": "check", "check\n": "check", "install": "", "check now": "", "CHECK": ""} {
		got, err := updateRequestKind([]byte(body))
		if got != want || (want == "") != (err != nil) {
			t.Errorf("updateRequestKind(%q) = %q, %v; want %q", body, got, err, want)
		}
	}
}

// A mark written now is from this boot; one dated before the boot time is
// from an earlier boot.
func TestMarkFromEarlierBoot(t *testing.T) {
	newHelperFS(t)
	markFromEarlierBoot = defaultMarkFromEarlierBoot
	if _, err := os.Stat("/proc/stat"); err != nil {
		t.Skip("no /proc/stat")
	}
	p := filepath.Join(rollbackDir, "pending")
	if markFromEarlierBoot() {
		t.Fatal("no mark counted as an earlier boot's")
	}
	os.WriteFile(p, []byte("v0.4.6 v0.4.7\n"), 0o600)
	if markFromEarlierBoot() {
		t.Fatal("a mark written now counted as an earlier boot's")
	}
	old := time.Unix(86400, 0)
	os.Chtimes(p, old, old)
	if !markFromEarlierBoot() {
		t.Fatal("a mark from 1970 counted as this boot's")
	}
}
