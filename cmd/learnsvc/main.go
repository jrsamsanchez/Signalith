// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Command learnsvc runs the email gate for the Signalith Fundamentals
// course on learn.signalith.io: sign-up with a verified address, the owner
// page, backups and alerts, and the course's final exam and completion
// badge. See docs/learn-service.md.
//
//	learnsvc serve                 the service (systemd, user learnsvc)
//	learnsvc init-keys             first boot, root: make the data keys
//	learnsvc setup new-code        root, console only: a setup code on tty1
//	learnsvc setup reset           root, console only: drop lost passkeys
//	learnsvc helper run|check|recover  root: updates and restores on request
//	learnsvc relock                root, timer: lock root again after a repair
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/jrsamsanchez/signalith/internal/learnsvc"
)

// Fixed places on the server; cloud-init and the systemd units use the
// same paths.
var (
	stateDir = "/var/lib/learnsvc"
	binPath  = "/usr/local/bin/learnsvc"
	// latchFile is root's own record that setup finished once. The
	// service cannot remove it; only a fresh server is without it.
	latchFile = "/etc/learnsvc/setup-done"
)

const (
	credsDir  = "/etc/learnsvc/creds"
	listen    = "127.0.0.1:8475"
	origin    = "https://learn.signalith.io"
	rpID      = "learn.signalith.io"
	smtpAddr  = "smtp.gmail.com:587"
	mailUser  = "learn@signalith.io"
	modPath   = "github.com/jrsamsanchez/signalith"
	cloudInit = "/etc/learnsvc/cloud-init.sha256"
)

// The setup code is kept in /run (tmpfs), so it is never written to
// disk. The login screen finds it through a link in /etc/issue.d that
// the first-boot script makes: agetty reads /run/issue.d itself only
// when there is no /etc/issue.
var issueFile = "/run/issue.d/learnsvc-setup.issue"

// safetyCheck is a variable so that tests can stand in for the real
// machine checks.
var safetyCheck = rootLockedAndNoSSH

func dbPath() string { return filepath.Join(stateDir, "learn.db") }

// The request folder is on tmpfs (systemd RuntimeDirectory), so an opened
// restore bundle never reaches the disk.
func requestsDir() string    { return "/run/learnsvc/requests" }
func codeFile() string       { return filepath.Join(stateDir, "setup-code") }
func restoredFile() string   { return filepath.Join(stateDir, "restored") }
func helperNoteFile() string { return filepath.Join(stateDir, "helper-note") }
func badgeKeyPath() string   { return filepath.Join(stateDir, "badge.key") }

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(log)
	case "init-keys":
		err = initKeys()
	case "setup":
		if len(os.Args) < 3 {
			usage()
		}
		switch os.Args[2] {
		case "new-code":
			err = newCode()
		case "reset":
			err = resetOwner()
		case "reset-as-service": // run by "setup reset" as the service user
			err = resetAsService()
		default:
			usage()
		}
	case "helper":
		if len(os.Args) < 3 {
			usage()
		}
		switch os.Args[2] {
		case "run":
			err = helperRun(log)
		case "check":
			err = helperCheck(log)
		case "recover":
			err = helperRecover()
		case "failed":
			if len(os.Args) < 4 {
				usage()
			}
			err = helperFailed(os.Args[3])
		default:
			usage()
		}
	case "relock":
		err = relock(time.Now())
	case "version":
		fmt.Println(version())
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "learnsvc:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: learnsvc serve | init-keys | setup new-code | setup reset | helper run | helper check | helper recover | relock | version")
	os.Exit(2)
}

// loadKeys reads the data keys systemd decrypted for this run.
func loadKeys() (*learnsvc.Keys, string, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return nil, "", errors.New("CREDENTIALS_DIRECTORY is not set; run under systemd with LoadCredentialEncrypted")
	}
	k, err := learnsvc.LoadKeys(dir)
	return k, dir, err
}

func serve(log *slog.Logger) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("listen", listen, "address to listen on (loopback; Caddy is in front)")
	fs.Parse(os.Args[2:])

	keys, keysDir, err := loadKeys()
	if err != nil {
		return err
	}
	st, err := learnsvc.OpenStore(dbPath())
	if err != nil {
		return err
	}
	defer st.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if _, err := os.Stat(restoredFile()); err == nil {
		if err := learnsvc.AfterRestore(ctx, st, keys, time.Now()); err != nil {
			return err
		}
		os.Remove(restoredFile())
	}
	hash, _ := os.ReadFile(cloudInit)
	owner := &learnsvc.Owner{Store: st, Keys: keys, RPID: rpID, Origin: origin}
	setup := &learnsvc.Setup{Store: st, Keys: keys, Owner: owner, CodeFile: codeFile(), Requests: requestsDir(), CloudInitHash: strings.TrimSpace(string(hash))}
	jobs := &learnsvc.Jobs{Store: st, Keys: keys, KeysDir: keysDir, BackupDir: filepath.Join(stateDir, "backups"), TmpDir: "/run/learnsvc/tmp", Version: version(), UpdateFile: offeredRoot, AwaitingFile: awaitingRoot, UpgradeStamp: "/var/lib/apt/periodic/upgrade-stamp", UpdateStamp: "/var/lib/apt/periodic/update-stamp", NoteFile: helperNoteFile(), Log: log}
	mailer := &learnsvc.Mailer{
		Store: st, Keys: keys, BaseURL: origin, Log: log,
		Owner: st.OwnerAddress,
		Sender: &learnsvc.SMTPSender{
			Addr: smtpAddr, User: mailUser,
			Password: func(ctx context.Context) (string, error) { return st.MailPassword(ctx, keys) },
		},
	}
	gate := &learnsvc.Gate{Store: st, Keys: keys}
	// The badge key is its own file in the state folder, never a
	// credential and never in a backup (D4).
	final := &learnsvc.Final{Store: st, Keys: keys, Gate: gate, Badge: &learnsvc.BadgeKey{Path: badgeKeyPath()}}
	srv := &learnsvc.Server{Gate: gate, Final: final, Owner: owner, Setup: setup, Jobs: jobs, Origin: origin, Requests: requestsDir(), Version: version(), Log: log, Hold: filepath.Join(stateDir, holdName)}
	if err := os.MkdirAll(jobs.TmpDir, 0o700); err != nil {
		return err
	}

	hs := &http.Server{
		Addr:              *addr,
		Handler:           http.MaxBytesHandler(srv.Handler(), learnsvc.MaxBackup+1<<20),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go mailer.Run(ctx)
	go jobs.Run(ctx)
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	log.Info("learnsvc listening", "addr", *addr, "version", version())
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return hs.Shutdown(sctx)
}

// newCode makes a one-day setup code and shows it only on the server's
// own console, on the login screen, never on a network path (design S1).
// A timer runs it hourly until setup is finished, with -if-needed, so a
// working code is always on the console for the owner to read in the
// Hetzner Console; nobody needs a shell for setup.
func newCode() error {
	return showCode(false, len(os.Args) > 3 && os.Args[3] == "-if-needed")
}

// showCode makes and shows a code; afterReset is true only when `setup
// reset` asks, which is the one way past root's setup-done latch. With
// ifNeeded it keeps a code that has more than an hour left and is still
// on the login screen.
func showCode(afterReset, ifNeeded bool) error {
	if geteuid() != 0 {
		return errors.New("run as root from the server console")
	}
	syncLatch()
	if _, err := os.Lstat(latchFile); err == nil && !afterReset {
		os.Remove(issueFile)
		return errors.New("setup is finished; use `learnsvc setup reset` only if every owner passkey is lost")
	}
	state, err := openState()
	if err != nil {
		return err
	}
	defer state.Close()
	if err := safetyCheck(); err != nil {
		// An earlier code must stop working too, and the reason goes on
		// the login screen: the owner has no other view of it.
		if rerr := state.Remove("setup-code"); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("no setup code (%v), and the old one could not be removed: %w", err, rerr)
		}
		writeIssue(fmt.Sprintf("\nSignalith learn server: no setup code, because %v.\n\n", err))
		return fmt.Errorf("no setup code: %w", err)
	}
	if ifNeeded {
		// The screen text lives on tmpfs and is gone after a reboot, while
		// the stored code survives one: keep the code only if both are here.
		line, err := readOwned(state, "setup-code", 200)
		shown, _ := os.ReadFile(issueFile)
		if err == nil && time.Until(learnsvc.CodeExpiry(line)) > time.Hour && strings.Contains(string(shown), learnsvc.SetupIssueMark) {
			return nil
		}
	}
	code := randomCode()
	if err := writeOwned(state, "setup-code", []byte(learnsvc.CodeLine(code, time.Now()))); err != nil {
		return err
	}
	until := time.Now().Add(learnsvc.CodeLifetime).UTC().Format("2006-01-02 15:04 UTC")
	issue := fmt.Sprintf("\nSignalith learn "+learnsvc.SetupIssueMark+" %s):\n\n    %s\n\nType it on https://learn.signalith.io/setup/\n\n", until, code)
	if err := writeIssue(issue); err != nil {
		return err
	}
	fmt.Println("A new setup code is on the server's console login screen.")
	return nil
}

// writeIssue puts text on the console login screen.
func writeIssue(text string) error {
	if err := os.MkdirAll(filepath.Dir(issueFile), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(issueFile+".tmp", []byte(text), 0o600); err != nil {
		return err
	}
	if err := os.Rename(issueFile+".tmp", issueFile); err != nil {
		return err
	}
	exec.Command("agetty", "--reload").Run()
	return nil
}

// rootLockedAndNoSSH checks what cloud-init promised before any setup
// code is shown: root's password is locked (after Hetzner's own step that
// may have set one) nothing listens for SSH and no SSH server process is left.
func rootLockedAndNoSSH() error {
	out, err := exec.Command("passwd", "-S", "root").Output()
	if f := strings.Fields(string(out)); err != nil || len(f) < 2 || f[1] != "L" {
		return errors.New("root's password is not locked; run `passwd -l root` first")
	}
	out, err = exec.Command("ss", "-Hltn", "sport = :22").Output()
	if err != nil {
		return fmt.Errorf("the check for an SSH server could not run (ss: %v)", err)
	}
	if strings.TrimSpace(string(out)) != "" {
		return errors.New("something is listening on port 22; stop and remove the SSH server first")
	}
	// pgrep exits 1 when no process matches; anything else is not proof.
	err = exec.Command("pgrep", "-x", "sshd|sshd-session").Run()
	var exit *exec.ExitError
	if err == nil {
		return errors.New("an SSH server process is running; stop and remove the SSH server first")
	}
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		return fmt.Errorf("the check for an SSH server process could not run (pgrep: %v)", err)
	}
	return nil
}

// randomCode is 28 characters from a 32-letter alphabet without look-alike
// letters (140 bits), shown in groups of four.
func randomCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 28)
	rand.Read(b)
	var out strings.Builder
	for i, c := range b {
		if i > 0 && i%4 == 0 {
			out.WriteByte('-')
		}
		out.WriteByte(alphabet[int(c)%32])
	}
	return out.String()
}

// resetOwner runs the passkey reset as the service user, so no file in the
// state folder is ever owned by root, then makes a new setup code.
func resetOwner() error {
	if os.Geteuid() != 0 {
		return errors.New("run as root from the server console")
	}
	fmt.Print("This removes every owner passkey and reopens setup. The owner is mailed. Type RESET to go on: ")
	var answer string
	fmt.Scanln(&answer)
	if answer != "RESET" {
		return errors.New("nothing changed")
	}
	if err := run("systemctl", "stop", "learnsvc.service"); err != nil {
		return err
	}
	err := run("systemd-run", "--wait", "--collect", "--pipe", "--quiet",
		"--unit=learnsvc-reset", "--property=User=learnsvc",
		"--property=LoadCredentialEncrypted=lookup.key:"+credsDir+"/lookup.key.cred",
		"--property=LoadCredentialEncrypted=email.key:"+credsDir+"/email.key.cred",
		"--property=LoadCredentialEncrypted=token.key:"+credsDir+"/token.key.cred",
		"--property=LoadCredentialEncrypted=pass.key:"+credsDir+"/pass.key.cred",
		binPath, "setup", "reset-as-service")
	if err == nil {
		if state, serr := openState(); serr == nil {
			state.Remove("setup-done")
			state.Close()
		}
		// The console login used for this rescue had to unlock root:
		// lock it again before a new code is shown (G-23).
		err = run("passwd", "-l", "root")
	}
	if err == nil {
		err = showCode(true, false)
	}
	if serr := run("systemctl", "start", "learnsvc.service"); err == nil {
		err = serr
	}
	return err
}

func resetAsService() error {
	keys, _, err := loadKeys()
	if err != nil {
		return err
	}
	st, err := learnsvc.OpenStore(dbPath())
	if err != nil {
		return err
	}
	defer st.Close()
	return learnsvc.ResetOwner(context.Background(), st, keys, time.Now())
}

// relockState is root's record of when root's password was first seen
// unlocked with nobody logged in (tmpfs: a reboot starts it again).
const relockState = "/run/learnsvc-relock"

// relock runs from a timer. "Reset root password" in the Hetzner Console
// leaves root with a password until someone locks it again (G-23, S-13).
// Once root has been unlocked for an hour with nobody logged in on the
// console, lock it.
func relock(now time.Time) error {
	if os.Geteuid() != 0 {
		return errors.New("run as root")
	}
	out, err := exec.Command("passwd", "-S", "root").Output()
	if err != nil {
		return err
	}
	who, err := exec.Command("who").Output()
	if err != nil {
		return err
	}
	var since time.Time
	if b, err := os.ReadFile(relockState); err == nil {
		since, _ = time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	}
	switch relockAction(string(out), string(who), since, now) {
	case "lock":
		os.Remove(relockState)
		fmt.Println("root was unlocked for an hour with nobody logged in: locking it")
		return run("passwd", "-l", "root")
	case "watch":
		if since.IsZero() {
			return os.WriteFile(relockState, []byte(now.UTC().Format(time.RFC3339)+"\n"), 0o600)
		}
	case "clear":
		os.Remove(relockState)
	}
	return nil
}

// relockAction decides from `passwd -S root` and `who`: "clear" when root
// is locked or someone is logged in, "lock" after an hour unlocked and
// alone, else "watch".
func relockAction(passwdS, who string, since, now time.Time) string {
	if f := strings.Fields(passwdS); len(f) >= 2 && f[1] == "L" {
		return "clear"
	}
	if strings.TrimSpace(who) != "" {
		return "clear"
	}
	if !since.IsZero() && now.Sub(since) >= time.Hour {
		return "lock"
	}
	return "watch"
}
