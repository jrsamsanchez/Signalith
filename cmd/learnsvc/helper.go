// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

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
	"net/url"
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
	// holdName, in the state folder, tells the service to refuse changes
	// while a new version is checked.
	holdName = "update-hold"
)

var (
	// rollbackDir holds, root-only, what an update in progress needs to
	// be undone; it is empty except during an update. The first-boot
	// script makes it (the helper's sandbox cannot create it).
	rollbackDir = "/var/lib/learnsvc-rollback"
	// offeredRoot is the version on offer, written only by root.
	offeredRoot = "/etc/learnsvc/offered"
	// awaitingRoot names a release that waits for the owner's approval.
	awaitingRoot = "/etc/learnsvc/awaiting"
)

// run runs a system command (a variable so tests can record instead).
var run = func(name string, args ...string) error {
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
	req.RemoveAll(name)
	if err != nil {
		return nil, false, fmt.Errorf("request %s refused: %w", name, err)
	}
	return b, true, nil
}

// note leaves a line for the service, which mails it to the owner when
// it next starts; lines left before it starts are kept.
func note(text string) {
	state, err := openState()
	if err == nil {
		old, _ := readOwned(state, "helper-note", 4096)
		err = writeOwned(state, "helper-note", append(old, []byte(text+"\n")...))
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
	if b, ok, err := takeRequest(req, "update", 16); err != nil {
		log.Error("update request", "err", err)
	} else if ok {
		kind, err := updateRequestKind(b)
		if err != nil {
			log.Error("update request", "err", err)
			return nil
		}
		if kind == "check" {
			// "Check for updates now" on the owner page: the same check
			// as the daily timer, nothing installed.
			return helperCheck(log)
		}
		return update(log)
	}
	return nil
}

// updateRequestKind reads an update request: empty asks to install the
// offered release, "check" only to look for one now. Anything else is
// refused, so the request file carries no other meaning.
func updateRequestKind(b []byte) (string, error) {
	switch strings.TrimSpace(string(b)) {
	case "":
		return "install", nil
	case "check":
		return "check", nil
	}
	return "", errors.New("unknown update request")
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

// geteuid is a variable so that the rollback test runs in CI, where tests
// are not root; everything it touches is under the test's own directory.
var geteuid = os.Geteuid

// The release to offer comes from the repository's published GitHub
// release, not from the Go proxy's version list, which lags and lists any
// pushed tag (S-06, S-15). A release is offered only if its commit is on
// main, passed the required CI check, and changed learnsvc since the
// running version. The version offered is kept in a root-owned file, and
// an update installs exactly that version.
var (
	githubAPI  = "https://api.github.com"
	githubRepo = "jrsamsanchez/Signalith"
	// Redirects are refused: a renamed account or repository must stop
	// updates loudly, not follow the old name to someone else (W-09).
	apiClient = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
)

// learnsvcFiles are the paths whose change makes a release worth
// installing on the learn server.
var learnsvcFiles = []string{"cmd/learnsvc/", "internal/learnsvc/", "go.mod", "go.sum"}

func getJSON(ctx context.Context, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubAPI+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := apiClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("GitHub's rate limit for unsigned requests (60 an hour per server) was reached (%s); the next daily check tries again", resp.Status)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub answered %s for %s", resp.Status, path)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(into)
}

// latestRelease is the repository's latest published release: not a
// draft, not a pre-release, and named vX.Y.Z.
func latestRelease(ctx context.Context) (string, error) {
	var r struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := getJSON(ctx, "/repos/"+githubRepo+"/releases/latest", &r); err != nil {
		return "", err
	}
	if v, ok := parseVersion(r.Tag); !ok || v.pre || r.Draft || r.Prerelease {
		return "", fmt.Errorf("the latest release %q is not a plain release", r.Tag)
	}
	return r.Tag, nil
}

// vetRelease checks a release before it is offered or installed: its
// commit is on main and passed CI. It reports whether learnsvc changed
// since the running version.
//
// Everything is checked against the tag's commit, resolved once, and
// sha is that commit: the caller must build only a module version whose
// Go proxy origin is that same commit (R-01).
func vetRelease(ctx context.Context, cur, tag string) (sha string, changed bool, err error) {
	var commit struct {
		SHA string `json:"sha"`
	}
	if err := getJSON(ctx, "/repos/"+githubRepo+"/commits/"+tag, &commit); err != nil {
		return "", false, err
	}
	if !validSHA(commit.SHA) {
		return "", false, fmt.Errorf("GitHub gave no commit for %s", tag)
	}
	sha = commit.SHA
	changed, err = vetCommit(ctx, cur, tag, sha)
	if err == nil && changed {
		err = ownerApproved(ctx, tag, sha)
	}
	return sha, changed, err
}

// The owner's GitHub account, and the environment whose required reviewer
// that account is: the Learn server release run's learn-approval job
// (.github/workflows/learn-release.yml) waits there.
const (
	ownerGitHubID   = 109085596
	learnReleaseEnv = "learn-release"
)

// ownerApproved checks that the owner's account approved the Learn server
// release run of this tag at this commit (S-06). Write access to the
// repository or a workflow cannot give that approval; the owner's account
// can, including any token or app that acts as it (W-03, see
// docs/learn-service.md).
func ownerApproved(ctx context.Context, tag, sha string) error {
	var runs struct {
		Runs []struct {
			ID     int64  `json:"id"`
			SHA    string `json:"head_sha"`
			Branch string `json:"head_branch"`
			Event  string `json:"event"`
			Path   string `json:"path"`
		} `json:"workflow_runs"`
	}
	if err := getJSON(ctx, "/repos/"+githubRepo+"/actions/workflows/learn-release.yml/runs?event=push&branch="+url.QueryEscape(tag)+"&head_sha="+sha+"&per_page=20", &runs); err != nil {
		return err
	}
	for _, r := range runs.Runs {
		if r.SHA != sha || r.Branch != tag || r.Event != "push" || !strings.HasPrefix(r.Path, ".github/workflows/learn-release.yml") {
			continue
		}
		var approvals []struct {
			State        string `json:"state"`
			Environments []struct {
				Name string `json:"name"`
			} `json:"environments"`
			User struct {
				ID int64 `json:"id"`
			} `json:"user"`
		}
		if err := getJSON(ctx, fmt.Sprintf("/repos/%s/actions/runs/%d/approvals", githubRepo, r.ID), &approvals); err != nil {
			return err
		}
		for _, a := range approvals {
			if a.State != "approved" || a.User.ID != ownerGitHubID {
				continue
			}
			for _, e := range a.Environments {
				if e.Name == learnReleaseEnv {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("%s: %w", tag, errNotApproved)
}

// errNotApproved: the release waits for the owner's approval; it is not
// offered yet, and that is not a failure of the daily check.
var errNotApproved = errors.New("not approved for the learn server yet: approve the learn-approval job of its Learn server release run on GitHub")

func validSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func vetCommit(ctx context.Context, cur, tag, sha string) (changed bool, err error) {
	var onMain struct {
		Status string `json:"status"`
	}
	if err := getJSON(ctx, "/repos/"+githubRepo+"/compare/main..."+sha, &onMain); err != nil {
		return false, err
	}
	if onMain.Status != "behind" && onMain.Status != "identical" {
		return false, fmt.Errorf("%s is not on main (%q)", tag, onMain.Status)
	}
	var checks struct {
		Runs []struct {
			Name       string `json:"name"`
			Status     string `json:"status"`
			Conclusion string `json:"conclusion"`
			App        struct {
				Slug string `json:"slug"`
			} `json:"app"`
		} `json:"check_runs"`
	}
	if err := getJSON(ctx, "/repos/"+githubRepo+"/commits/"+sha+"/check-runs?check_name=ci-passed&per_page=100", &checks); err != nil {
		return false, err
	}
	passed := false
	for _, r := range checks.Runs {
		// Only GitHub Actions' own run counts: another app with checks
		// access could post a run with the same name.
		if r.Name == "ci-passed" && r.App.Slug == "github-actions" && r.Status == "completed" {
			if r.Conclusion != "success" {
				return false, fmt.Errorf("%s has a failed CI run", tag)
			}
			passed = true
		}
	}
	if !passed {
		return false, fmt.Errorf("%s has no passed CI run", tag)
	}
	if _, ok := parseVersion(cur); !ok {
		return true, nil
	}
	var diff struct {
		Files []struct {
			Name string `json:"filename"`
		} `json:"files"`
	}
	if err := getJSON(ctx, "/repos/"+githubRepo+"/compare/"+cur+"..."+sha+"?per_page=300", &diff); err != nil {
		return false, err
	}
	return touchesLearnsvc(len(diff.Files) >= 300, func(yield func(string) bool) {
		for _, f := range diff.Files {
			if !yield(f.Name) {
				return
			}
		}
	}), nil
}

// touchesLearnsvc is true when any changed file is learnsvc's, or when
// the list was cut short and so cannot rule it out.
func touchesLearnsvc(truncated bool, files func(func(string) bool)) bool {
	if truncated {
		return true
	}
	for f := range files {
		for _, p := range learnsvcFiles {
			if f == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(f, p)) {
				return true
			}
		}
	}
	return false
}

// proxyOrigin asks the Go tool which commit the module proxy holds for a
// version (a variable so tests can answer).
var proxyOrigin = func(ctx context.Context, version string) (string, error) {
	os.MkdirAll(buildDir, 0o700)
	cmd := exec.CommandContext(ctx, "/usr/bin/go", "list", "-m", "-json", modPath+"@"+version)
	cmd.Env = goEnv()
	cmd.Dir = buildDir
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go list: %w", err)
	}
	var m struct {
		Origin struct{ Hash string }
	}
	if err := json.Unmarshal(out, &m); err != nil {
		return "", err
	}
	return m.Origin.Hash, nil
}

// sameOrigin refuses a version whose copy on the Go module proxy is not
// the commit GitHub vetted: someone who can push tags could otherwise get
// their own commit cached under a version and then move the tag (R-01).
func sameOrigin(ctx context.Context, version, sha string) error {
	got, err := proxyOrigin(ctx, version)
	if err != nil {
		return err
	}
	if got == "" {
		return fmt.Errorf("the Go module proxy gave no commit for %s; not installing", version)
	}
	if got != sha {
		return fmt.Errorf("the Go module proxy holds commit %.12s for %s, but the release is commit %.12s; not installing", got, version, sha)
	}
	return nil
}

// newer returns the release to offer, or "" when there is none.
func newer(ctx context.Context, cur string) (string, error) {
	latest, err := latestRelease(ctx)
	if err != nil {
		return "", err
	}
	os.Remove(awaitingRoot)
	lv, _ := parseVersion(latest)
	if c, ok := parseVersion(cur); ok && !c.less(lv) {
		return "", nil
	}
	sha, changed, err := vetRelease(ctx, cur, latest)
	if errors.Is(err, errNotApproved) {
		// Shown on the owner page and in the digest, so an approval that
		// is missing or cannot be found is not silent (W-05).
		writeRoot(awaitingRoot, []byte(latest+"\n"), 0o644)
		return "", nil
	}
	if err != nil || !changed {
		return "", err
	}
	if err := sameOrigin(ctx, latest, sha); err != nil {
		return "", err
	}
	return latest, nil
}

// rootLocked reports whether root's password is locked; tests replace it.
var rootLocked = func() (bool, error) {
	out, err := exec.Command("passwd", "-S", "root").Output()
	f := strings.Fields(string(out))
	if err != nil || len(f) < 2 {
		return false, fmt.Errorf("passwd -S root: %v", err)
	}
	return f[1] == "L", nil
}

// rootLockWarning is the owner's daily alarm for the one change the setup
// checks cannot see: root's password being set again after setup (a
// provider's "reset root password" or rescue system does that). It is
// empty before setup has finished and while root is locked.
func rootLockWarning() string {
	if _, err := os.Lstat(latchFile); err != nil {
		return ""
	}
	locked, err := rootLocked()
	switch {
	case err != nil:
		return "WARNING: the daily check could not tell whether root's password is still locked (" + err.Error() + ")."
	case !locked:
		return "WARNING: root's password is NO LONGER LOCKED on the server. If you did not reset it yourself just now, treat the server as broken into: pause sign-ups and follow the runbook (rebuild without restore)."
	}
	return ""
}

// helperCheck runs daily: it records the version on offer in a root-owned
// file that the owner page shows with its release notes and an Update
// button.
func helperCheck(log *slog.Logger) error {
	syncLatch()
	if msg := rootLockWarning(); msg != "" {
		log.Warn(msg)
		note(msg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	v, err := newer(ctx, version())
	if err != nil {
		// The reason goes to the owner: a proxy mismatch is the sign of
		// a moved tag. The unit then fails too.
		note("The daily update check failed: " + err.Error())
		return err
	}
	if v == "" {
		os.Remove(offeredRoot)
		return nil
	}
	log.Info("update on offer", "version", v)
	return writeRoot(offeredRoot, []byte(v+"\n"), 0o644)
}

// readOffered reads the root-owned offered version.
func readOffered() (string, error) {
	fi, err := os.Lstat(offeredRoot)
	if err != nil {
		return "", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || st.Uid != 0 || fi.Size() > 64 {
		return "", errors.New("the offered-version file is not root's own")
	}
	b, err := os.ReadFile(offeredRoot)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if p, ok := parseVersion(v); !ok || p.pre {
		return "", fmt.Errorf("the offered version %q is not a release", v)
	}
	return v, nil
}

// writeRoot writes a root-owned file: temporary file, sync, rename.
func writeRoot(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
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

// update builds the offered release from source through the Go module
// proxy, checked against the Go checksum database, and installs it.
//
// Before the new binary runs, the database and the old binary are copied
// to root-only files and a "pending" mark is written, so a reboot or a
// crash at any later point is rolled back at the next boot (helper
// recover). While the new version is checked, the service refuses every
// change, so a rollback loses nothing (S-07).
func update(log *slog.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	cur := version()
	v, err := readOffered()
	if err == nil {
		if lv, _ := parseVersion(v); func() bool { c, ok := parseVersion(cur); return ok && !c.less(lv) }() {
			err = fmt.Errorf("%s is not newer than %s", v, cur)
		}
	}
	var sha string
	if err == nil {
		sha, _, err = vetRelease(ctx, cur, v)
	}
	if err == nil {
		// Always, whatever the changed-files comparison said (W-08).
		err = ownerApproved(ctx, v, sha)
	}
	if err == nil {
		err = sameOrigin(ctx, v, sha)
	}
	if err != nil {
		note("An update was asked for, but nothing was installed: " + err.Error())
		return run("systemctl", "restart", "learnsvc.service")
	}
	os.MkdirAll(buildDir, 0o700)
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
		return errors.Join(err, run("systemctl", "start", "learnsvc.service"))
	}
	defer state.Close()
	// A clean stop checkpoints the write-ahead log away. If one is left,
	// the main file alone is not the database: do not update (L5).
	if fi, err := state.Lstat("learn.db-wal"); err == nil && fi.Size() > 0 {
		note("An update to " + v + " was skipped: the database did not close cleanly. Try again later.")
		return run("systemctl", "start", "learnsvc.service")
	}
	err = saveForRollback(state, cur, v)
	if err == nil {
		err = writeOwned(state, holdName, nil)
	}
	if err == nil {
		err = copyFile(filepath.Join(bin, "learnsvc"), binPath)
	}
	if err != nil {
		note("Installing " + v + " failed before it started; staying on " + cur + ".")
		return errors.Join(err, rollBack(state))
	}
	if err := run("systemctl", "start", "learnsvc.service"); err == nil && healthy(v) {
		state.Remove(holdName)
		clearRollback()
		note("Updated to " + v + ".")
		log.Info("updated", "version", v)
		// Restart once more so the service mails the note now.
		return run("systemctl", "restart", "learnsvc.service")
	}
	log.Error("update failed its health check; rolling back", "version", v)
	err = rollBack(state)
	if err == nil {
		note("Update to " + v + " failed its health check and was rolled back to " + cur + ".")
		return run("systemctl", "restart", "learnsvc.service")
	}
	return err
}

// saveForRollback keeps what a rollback needs in a root-only folder: the
// database, the old binary, and last the mark that an update is under way.
func saveForRollback(state *os.Root, from, to string) error {
	clearRollback()
	db, err := readOwned(state, "learn.db", maxDB)
	if err != nil {
		return err
	}
	if err := writeRoot(filepath.Join(rollbackDir, "learn.db"), db, 0o600); err != nil {
		return err
	}
	if err := copyFile(binPath, filepath.Join(rollbackDir, "learnsvc")); err != nil {
		return err
	}
	return writeRoot(filepath.Join(rollbackDir, "pending"), []byte(from+" "+to+"\n"), 0o600)
}

// clearRollback empties the rollback folder, the mark first.
func clearRollback() {
	for _, f := range []string{"pending", "learn.db", "learnsvc", "learn.db.tmp", "learnsvc.tmp", "pending.tmp"} {
		os.Remove(filepath.Join(rollbackDir, f))
	}
}

// helperFailed leaves a note that a server job failed; systemd starts it
// through OnFailure= (S-08).
func helperFailed(unit string) error {
	if !validUnit(unit) {
		return errors.New("not a unit name")
	}
	note("The server job " + unit + " failed at " + time.Now().UTC().Format("2006-01-02 15:04 UTC") + ".")
	return nil
}

func validUnit(u string) bool {
	if u == "" || len(u) > 100 {
		return false
	}
	for _, c := range u {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.@:", c)) {
			return false
		}
	}
	return true
}

// rollBack puts the saved binary and database back and always tries to
// start the service again. With nothing saved it only restarts it.
func rollBack(state *os.Root) error {
	run("systemctl", "stop", "learnsvc.service")
	err := restoreSaved(state)
	return errors.Join(err, run("systemctl", "start", "learnsvc.service"))
}

// restoreSaved puts the saved binary and database back, if an update left
// them, and drops the hold. It starts and stops nothing: the recover step
// calls it while systemd holds the service's start until it is done.
func restoreSaved(state *os.Root) error {
	var err error
	if _, perr := os.Lstat(filepath.Join(rollbackDir, "pending")); perr == nil {
		err = copyFile(filepath.Join(rollbackDir, "learnsvc"), binPath)
		if err == nil {
			var db []byte
			db, err = os.ReadFile(filepath.Join(rollbackDir, "learn.db"))
			if err == nil {
				for _, suffix := range []string{"-wal", "-shm"} {
					state.Remove("learn.db" + suffix)
				}
				err = writeOwned(state, "learn.db", db)
			}
		}
		if err == nil {
			clearRollback()
		}
	}
	state.Remove(holdName)
	if err != nil {
		note("A rollback failed: " + err.Error() + ". The saved copy is kept in " + rollbackDir + ".")
	}
	return err
}

// markFromEarlierBoot says whether the pending mark was written before
// this boot: then the update was cut short by a reboot, whatever the helper
// is doing now. Marks from older versions carry no boot ID, so the file's
// time is compared with the boot time. A variable so tests can answer.
var markFromEarlierBoot = defaultMarkFromEarlierBoot

func defaultMarkFromEarlierBoot() bool {
	fi, err := os.Lstat(filepath.Join(rollbackDir, "pending"))
	if err != nil {
		return false
	}
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			sec, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return err == nil && fi.ModTime().Before(time.Unix(sec, 0))
		}
	}
	return false
}

// updateRunning says whether the helper is installing an update right
// now. The service pulls the recover step in at every start, so the
// helper's own "systemctl start" during an update runs it too; that is
// not an interrupted update and must be left to the helper. It asks
// systemd only for a unit's state, which never waits on a job. A variable
// so tests can answer.
var updateRunning = func() bool {
	out, err := exec.Command("systemctl", "show", "-p", "ActiveState", "--value", "learnsvc-helper.service").Output()
	if err != nil {
		// Unknown: leave the saved copy alone rather than undo an update
		// that may be under way. The next boot decides.
		return true
	}
	switch strings.TrimSpace(string(out)) {
	case "inactive", "failed":
		return false
	}
	return true
}

// helperRecover runs before every start of the service (at boot, and
// whenever the service is started): an update that a reboot or a crash
// interrupted is rolled back. It never asks systemd to start or stop the
// service, which waits for it.
func helperRecover() error {
	if geteuid() != 0 {
		return errors.New("the helper runs as root")
	}
	state, err := openState()
	if errors.Is(err, os.ErrNotExist) {
		// The very first start: systemd makes the state folder only when
		// the service itself starts, after this. Nothing can be pending.
		if _, perr := os.Lstat(filepath.Join(rollbackDir, "pending")); errors.Is(perr, os.ErrNotExist) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	defer state.Close()
	b, err := os.ReadFile(filepath.Join(rollbackDir, "pending"))
	if errors.Is(err, os.ErrNotExist) {
		state.Remove(holdName)
		clearRollback()
		return nil
	}
	if err != nil {
		return err
	}
	if !markFromEarlierBoot() && updateRunning() {
		// The helper started the new version itself and checks it: a
		// rollback here would pull the binary away under it, and asking
		// systemd to start the service from inside this step, which the
		// service waits for, would never finish.
		return nil
	}
	from, to, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	// The service is not running: systemd starts it once this step ends.
	err = restoreSaved(state)
	if err == nil {
		note("An update to " + to + " was interrupted and was rolled back to " + from + ".")
	}
	return err
}

func healthy(v string) bool {
	c := &http.Client{Timeout: 5 * time.Second}
	for range 30 {
		time.Sleep(2 * time.Second)
		if healthOnce(c, "http://"+listen+"/v1/health", v) {
			return true
		}
	}
	return false
}

// healthOnce asks the service once: it must answer as version v and pass
// its self-test.
func healthOnce(c *http.Client, url, v string) bool {
	resp, err := c.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var h struct {
		OK      bool   `json:"ok"`
		Version string `json:"version"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&h)
	return err == nil && resp.StatusCode == http.StatusOK && h.OK && h.Version == v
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
