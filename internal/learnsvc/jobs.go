// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Schedule (UTC) and reminders of the jobs (design sections 6.3, 7, 11).
const (
	backupHour      = 3
	digestHour      = 13
	selfPauseAfter  = 21 * 24 * time.Hour
	keyRotateEvery  = 90 * 24 * time.Hour
	codeCheckEvery  = 182 * 24 * time.Hour
	localBackupKeep = 7
)

// Jobs runs the periodic work: sweeping, nightly backups, digests, the
// "I'm here" check and reminders.
type Jobs struct {
	Store      *Store
	Keys       *Keys
	KeysDir    string
	BackupDir  string
	TmpDir     string
	Version    string
	UpdateFile string // written by the root helper: the version on offer
	// AwaitingFile, written by the root helper, names a release that
	// waits for the owner's approval on GitHub.
	AwaitingFile string
	// UpgradeStamp and UpdateStamp are the files apt's daily run touches
	// after an upgrade and after a package list update.
	UpgradeStamp string
	UpdateStamp  string
	// NoteFile is where the root helper leaves lines for the owner; each
	// tick mails and removes them (R-07).
	NoteFile string
	Log      *slog.Logger
	Now      func() time.Time
}

func (j *Jobs) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

// Run ticks every minute until ctx ends.
func (j *Jobs) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if err := j.Tick(ctx); err != nil && ctx.Err() == nil {
			j.Log.Warn("jobs", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (j *Jobs) stateInt(ctx context.Context, key string) int64 {
	v, _, _ := j.Store.GetState(ctx, key)
	n, _ := strconv.ParseInt(string(v), 10, 64)
	return n
}

// due reports whether a daily job at hour has not run yet today.
func (j *Jobs) due(ctx context.Context, key string, hour int) bool {
	now := j.now().UTC()
	if now.Hour() < hour {
		return false
	}
	last := time.Unix(j.stateInt(ctx, key), 0).UTC()
	return last.Format("2006-01-02") != now.Format("2006-01-02")
}

// Tick does whatever is due.
func (j *Jobs) Tick(ctx context.Context) error {
	now := j.now()
	// Retention deletes run even while setup is reopened (O-10).
	if err := j.Store.Sweep(ctx, now); err != nil {
		return err
	}
	if err := j.mailNote(ctx, now); err != nil {
		return err
	}
	if !j.setupDone(ctx) {
		return nil
	}
	if j.due(ctx, "backup_at", backupHour) {
		if err := j.Backup(ctx, false); err != nil {
			j.Log.Error("nightly backup failed", "err", err)
			j.Store.Tx(ctx, func(tx *sql.Tx) error {
				return alert(tx, j.Keys, now, "backup.failed", "Last night's backup failed: "+err.Error())
			})
		}
		j.Store.SetState(ctx, "backup_at", []byte(fmt.Sprint(now.Unix())))
	}
	if j.due(ctx, "digest_at", digestHour) {
		if err := j.Digest(ctx); err != nil {
			return err
		}
		j.Store.SetState(ctx, "digest_at", []byte(fmt.Sprint(now.Unix())))
	}
	if here := j.stateInt(ctx, "here_at"); here > 0 && now.Sub(time.Unix(here, 0)) > selfPauseAfter {
		if paused, _ := (&Gate{Store: j.Store}).Paused(ctx); !paused {
			return j.Store.Tx(ctx, func(tx *sql.Tx) error {
				if err := setState(tx, "paused", []byte("no \"I'm here\" for 21 days")); err != nil {
					return err
				}
				return alert(tx, j.Keys, now, "selfpause", "New sign-ups paused themselves: nobody pressed \"I'm here\" for 21 days. Resume on the owner page with a passkey.")
			})
		}
	}
	return nil
}

// mailNote turns the helper's note into an owner alert, so updates,
// rollbacks and failed jobs are never silent.
func (j *Jobs) mailNote(ctx context.Context, now time.Time) error {
	if j.NoteFile == "" {
		return nil
	}
	// Take the file first: a line the helper adds meanwhile lands in a
	// new file for the next tick instead of being removed unread (R3-02).
	// A taken file left by a failed tick is mailed first.
	taken := j.NoteFile + ".sending"
	if _, err := os.Lstat(taken); err != nil {
		if err := os.Rename(j.NoteFile, taken); err != nil {
			return nil
		}
	}
	b, err := os.ReadFile(taken)
	if err != nil {
		return nil
	}
	note := strings.TrimSpace(string(b))
	if len(note) > 1000 {
		note = note[:1000]
	}
	if note != "" {
		if err := Note(ctx, j.Store, j.Keys, now, "helper", note); err != nil {
			return err
		}
	}
	return os.Remove(taken)
}

func (j *Jobs) setupDone(ctx context.Context) bool {
	_, ok, _ := j.Store.GetState(ctx, "setup_done")
	return ok
}

// Backup makes a backup, keeps the newest seven, and mails it on Sundays,
// after a deletion since the last mailed one, or when asked (mail).
func (j *Jobs) Backup(ctx context.Context, mail bool) error {
	now := j.now()
	b, err := MakeBackup(ctx, j.Store, j.KeysDir, j.TmpDir, now)
	if err != nil {
		return err
	}
	path, err := KeepBackups(j.BackupDir, b, now, localBackupKeep)
	if err != nil {
		return err
	}
	if len(b) > MaxBackup*8/10 {
		j.Store.Tx(ctx, func(tx *sql.Tx) error {
			return alert(tx, j.Keys, now, "backup.size", fmt.Sprintf("The backup is %d MB, over 80%% of what a mail can carry (%d MB). Ask for help before it grows further.", len(b)>>20, MaxBackup>>20))
		})
	}
	var newestDel int64
	j.Store.db.QueryRowContext(ctx, `SELECT coalesce(max(at), 0) FROM deletions`).Scan(&newestDel)
	mailed := j.stateInt(ctx, "backup_mailed_at")
	if !mail && now.UTC().Weekday() != time.Sunday && newestDel <= mailed {
		return nil
	}
	return j.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := setState(tx, "backup_mailed_at", []byte(fmt.Sprint(now.Unix()))); err != nil {
			return err
		}
		body := fmt.Sprintf("The attached file is an encrypted backup of the Signalith learn service, made %s. Only your recovery code opens it. Keep this mail; to restore, see the runbook.\n", now.UTC().Format(time.RFC1123))
		return queuePayloadOwner(tx, j.Keys, now, "Signalith learn: backup "+now.UTC().Format("2006-01-02"), body, path)
	})
}

func queuePayloadOwner(tx *sql.Tx, k *Keys, now time.Time, subject, body, file string) error {
	pause := NewToken()
	if _, err := tx.Exec(`INSERT INTO tokens(hash, kind, address_id, expires) VALUES(?, 'pause', 0, ?)`, k.TokenHash("pause", pause), now.Add(30*24*time.Hour).Unix()); err != nil {
		return err
	}
	return queuePayload(tx, k, "owner", 0, mailPayload{Subject: subject, Body: body, Pause: pause, File: file}, now.Unix())
}

// Digest mails the daily counts. On Mondays it also carries the weekly
// "I'm here" link and any reminder that is due.
func (j *Jobs) Digest(ctx context.Context) error {
	now := j.now()
	c, err := j.Store.Counts(ctx)
	if err != nil {
		return err
	}
	head, entries, err := j.Store.EventHead(ctx)
	if err != nil {
		return err
	}
	var lastSent, oldestQueued int64
	j.Store.db.QueryRowContext(ctx, `SELECT coalesce(min(created), 0) FROM mail_queue`).Scan(&oldestQueued)
	lastSent = j.stateInt(ctx, "mail_ok_at")
	var b strings.Builder
	fmt.Fprintf(&b, "Signalith learn, %s\n\n", now.UTC().Format("Monday 2 January 2006"))
	fmt.Fprintf(&b, "Verified addresses: %d (of which %d want course updates)\nWaiting for confirmation: %d\nMails queued: %d\nDeleted on request (all time): %d\nNever-mail list: %d\n",
		c.Verified, c.Updates, c.Unverified, c.Queued, c.Deleted, c.Suppressed)
	var sent24, new24 int
	j.Store.db.QueryRowContext(ctx, `SELECT count(*), count(CASE WHEN verified = 0 THEN 1 END) FROM mail_log WHERE at > ?`, now.Add(-24*time.Hour).Unix()).Scan(&sent24, &new24)
	fmt.Fprintf(&b, "Sign-up mails in the last day: %d (budget %d new, %d verified)\n", sent24, budgetNew, budgetVerified)
	fc, err := j.Store.FinalCounts(ctx, now, now.Add(-24*time.Hour))
	if err != nil {
		return err
	}
	onOff := map[bool]string{true: "on", false: "off"}
	fmt.Fprintf(&b, "Final exam: %s; badges: %s\nFinal in the last day: %d started, %d passed, %d failed, %d ran out of time; %d badges issued\nAll time: %d passes, %d badges issued (%d revoked)\n",
		onOff[fc.FinalOn], onOff[fc.BadgeOn], fc.Started, fc.Passed, fc.Failed, fc.Expired, fc.Badges, fc.PassedTotal, fc.BadgesTotal, fc.RevokedTotal)
	if fc.BadgesTotal-fc.RevokedTotal > fc.PassedTotal {
		fmt.Fprintf(&b, "\nWARNING: more badges stand (%d issued, not revoked) than attempts ever passed (%d). Pause the service and follow the compromise runbook.\n", fc.BadgesTotal-fc.RevokedTotal, fc.PassedTotal)
	}
	if paused, _ := (&Gate{Store: j.Store}).Paused(ctx); paused {
		v, _, _ := j.Store.GetState(ctx, "paused")
		fmt.Fprintf(&b, "\nNEW SIGN-UPS ARE PAUSED: %s\n", v)
	}
	if v := j.Awaiting(); v != "" {
		fmt.Fprintf(&b, "\nRelease %s is published and waits for your approval on GitHub (the learn-approval job of its \"Learn server release\" run). Approve it only if you made that release.\n", v)
	}
	if v := j.offered(); v != "" && v != j.Version {
		fmt.Fprintf(&b, "\nVersion %s is available (running %s). Install it on the owner page with your hardware key.\n", v, j.Version)
	}
	if at := j.stateInt(ctx, "backup_key_at"); at > 0 && now.Sub(time.Unix(at, 0)) > keyRotateEvery-7*24*time.Hour {
		b.WriteString("\nREMINDER: the backup key is due for its 90-day change. Do it at home on the owner page with your hardware key.\n")
	}
	if at := j.stateInt(ctx, "code_checked_at"); now.Sub(time.Unix(max(at, j.stateInt(ctx, "backup_key_at")), 0)) > codeCheckEvery {
		b.WriteString("\nREMINDER: check your recovery code on the owner page (it is checked in your browser; nothing is sent).\n")
	}
	if oldestQueued > 0 && now.Unix()-oldestQueued > 3600 {
		b.WriteString("\nWARNING: a mail has waited over an hour to be sent.\n")
	}
	if n := OwnerMailWaiting(ctx, j.Store); n > 0 {
		fmt.Fprintf(&b, "\nWARNING: %d alert or backup mails to you could not be sent yet and are retried daily.\n", n)
	}
	if lastSent > 0 && now.Unix()-lastSent > 3*86400 {
		b.WriteString("\nWARNING: no mail has been sent for three days.\n")
	}
	if w := j.packageWarning(ctx, now); w != "" {
		b.WriteString("\nWARNING: " + w + "\n")
	}
	fmt.Fprintf(&b, "\nCourse pass key id: %s (the course pages must list exactly this id)\n", j.Keys.PassKeyID())
	fmt.Fprintf(&b, "\nEvent log: %d entries, head %s\nCompare the head with yesterday's digest if anything looks wrong.\n", entries, head)
	return j.Store.Tx(ctx, func(tx *sql.Tx) error {
		if now.UTC().Weekday() == time.Monday {
			here := NewToken()
			if _, err := tx.Exec(`INSERT INTO tokens(hash, kind, address_id, expires) VALUES(?, 'here', 0, ?)`, j.Keys.TokenHash("here", here), now.Add(22*24*time.Hour).Unix()); err != nil {
				return err
			}
			b.WriteString("\nWeekly check: open this link and press \"I'm here\", or new sign-ups pause themselves after 21 days:\nhttps://learn.signalith.io/owner/here/#t=" + here + "\n")
		}
		if err := excessAlert(tx, j.Keys, now); err != nil {
			return err
		}
		return queueOwner(tx, j.Keys, now, "Signalith learn: daily digest", b.String())
	})
}

func (j *Jobs) offered() string { return readVersionFile(j.UpdateFile) }

// Awaiting is the release that waits for the owner's approval, if any.
func (j *Jobs) Awaiting() string { return readVersionFile(j.AwaitingFile) }

func readVersionFile(path string) string {
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(b))
	if len(v) > 40 {
		return ""
	}
	return v
}

// RequestUpdate leaves a parameterless request for the root helper, which
// installs the version it found itself (G-04).
func RequestUpdate(requests string) error {
	if err := os.MkdirAll(requests, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(requests, "update"), nil, 0o600)
}

// RequestUpdateCheck asks the root helper to look for a newer release now,
// as its daily timer does; it installs nothing.
func RequestUpdateCheck(requests string) error {
	if err := os.MkdirAll(requests, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(requests, "update"), []byte("check\n"), 0o600)
}

// OwnerMailWaiting counts owner mails that failed at least once.
func OwnerMailWaiting(ctx context.Context, st *Store) int {
	var n int
	st.db.QueryRowContext(ctx, `SELECT count(*) FROM mail_queue WHERE kind = 'owner' AND attempts > 0`).Scan(&n)
	return n
}

// packageWarning says when the server's own updates look stuck (S-04,
// R-06). apt refreshes its package lists with errors counted (cloud-init
// sets APT::Update::Error-Mode "any"), so a blocked mirror leaves the
// update stamp old. A stamp that never appeared counts once setup is three
// days old.
func (j *Jobs) packageWarning(ctx context.Context, now time.Time) string {
	if j.UpgradeStamp == "" && j.UpdateStamp == "" {
		return ""
	}
	setupAt := time.Unix(j.stateInt(ctx, "setup_done"), 0)
	for _, f := range []struct{ path, what string }{{j.UpdateStamp, "package list update"}, {j.UpgradeStamp, "package upgrade run"}} {
		if f.path == "" {
			continue
		}
		fi, err := os.Stat(f.path)
		switch {
		case err != nil && now.Sub(setupAt) > 3*24*time.Hour:
			return "the server has no record of a successful " + f.what + "."
		case err == nil && now.Sub(fi.ModTime()) > 3*24*time.Hour:
			return fmt.Sprintf("the server's last successful %s was %s.", f.what, fi.ModTime().UTC().Format("2 January"))
		}
	}
	return ""
}

// RotateBackupKey makes a backup under the new key first and only then
// stores the key, mailing that backup with the change; the owner is told
// to keep the old code until the new one passes the check (O-03).
func (j *Jobs) RotateBackupKey(ctx context.Context, recipient string) error {
	now := j.now()
	b, err := MakeBackupTo(ctx, j.Store, j.KeysDir, j.TmpDir, now, recipient)
	if err != nil {
		return fmt.Errorf("the backup under the new key failed, so the key was not changed: %w", err)
	}
	path, err := KeepBackups(j.BackupDir, b, now, localBackupKeep)
	if err != nil {
		return err
	}
	return j.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := setState(tx, "backup_recipient", []byte(strings.TrimSpace(recipient))); err != nil {
			return err
		}
		if err := setState(tx, "backup_key_at", []byte(fmt.Sprint(now.Unix()))); err != nil {
			return err
		}
		if err := setState(tx, "backup_mailed_at", []byte(fmt.Sprint(now.Unix()))); err != nil {
			return err
		}
		if err := event(tx, now, "backup.key", "The backup key was changed on the owner page."); err != nil {
			return err
		}
		body := "The backup key was changed. The attached backup is the first one under the new key.\n\nKEEP YOUR OLD RECOVERY CODE until this mail has arrived and the new code passes \"Check my recovery code\" on the owner page. Only then destroy the old code, in your password manager and on paper.\n"
		return queuePayloadOwner(tx, j.Keys, now, "Signalith learn: backup key changed", body, path)
	})
}
