// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
)

// Setup is the first-run page's side (design section 6.1). The setup code
// itself is made by `learnsvc setup new-code` as root, which writes it to
// the VGA console only and leaves its hash in CodeFile for the service.
type Setup struct {
	Store    *Store
	Keys     *Keys
	Owner    *Owner
	CodeFile string // "<sha256 hex> <expiry unix>"
	Requests string // folder the root helper watches
	// CloudInitHash is the SHA-256 of the cloud-init file the server was
	// built from, shown on the setup page to compare with the release notes.
	CloudInitHash string
	Now           func() time.Time
}

func (s *Setup) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

var ErrSetupCode = errors.New("that setup code is wrong or has expired")

// Done reports whether setup has finished; after it, no setup or restore
// route does anything.
func (s *Setup) Done(ctx context.Context) bool {
	_, ok, _ := s.Store.GetState(ctx, "setup_done")
	return ok
}

// WriteCode stores the hash of a new setup code, valid for 24 hours.
func WriteCode(path, code string, now time.Time) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(CodeLine(code, now)), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// CodeLine is what the code file holds: the code's hash and its expiry.
func CodeLine(code string, now time.Time) string {
	sum := sha256.Sum256([]byte(normCode(code)))
	return hex.EncodeToString(sum[:]) + " " + strconv.FormatInt(now.Add(CodeLifetime).Unix(), 10) + "\n"
}

// SetupIssueMark is the part of the login-screen text that says a setup
// code is shown. The first-boot script looks for it to prove the code is
// on the screen, so a test keeps the two in step.
const SetupIssueMark = "setup code (works until"

// CodeLifetime is how long a setup code works.
const CodeLifetime = 24 * time.Hour

// CodeExpiry reads when the code in a code file stops working.
func CodeExpiry(line []byte) time.Time {
	f := strings.Fields(string(line))
	if len(f) != 2 {
		return time.Time{}
	}
	exp, _ := strconv.ParseInt(f[1], 10, 64)
	return time.Unix(exp, 0)
}

func normCode(c string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(c)))
}

// CodeReady reports whether a setup code that still works is waiting on
// the console. It says nothing about the code itself.
func (s *Setup) CodeReady(ctx context.Context) bool {
	if s.Done(ctx) {
		return false
	}
	b, err := os.ReadFile(s.CodeFile)
	return err == nil && s.now().Before(CodeExpiry(b))
}

// Begin checks the setup code and opens a one-hour setup session.
func (s *Setup) Begin(ctx context.Context, code string) (string, error) {
	if s.Done(ctx) {
		return "", ErrSetupCode
	}
	b, err := os.ReadFile(s.CodeFile)
	if err != nil {
		return "", ErrSetupCode
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return "", ErrSetupCode
	}
	exp, _ := strconv.ParseInt(f[1], 10, 64)
	sum := sha256.Sum256([]byte(normCode(code)))
	if s.now().Unix() > exp || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(f[0])) != 1 {
		return "", ErrSetupCode
	}
	sess := NewToken()
	now := s.now()
	err = s.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := setState(tx, "setup_session", append(s.Keys.TokenHash("setup", sess), []byte(strconv.FormatInt(now.Add(time.Hour).Unix(), 10))...)); err != nil {
			return err
		}
		return alert(tx, s.Keys, now, "setup.opened", "The setup page was opened with the setup code.")
	})
	return sess, err
}

// Check reports whether sess is the live setup session.
func (s *Setup) Check(ctx context.Context, sess string) bool {
	if s.Done(ctx) || sess == "" {
		return false
	}
	v, ok, _ := s.Store.GetState(ctx, "setup_session")
	if !ok || len(v) < 32 {
		return false
	}
	exp, _ := strconv.ParseInt(string(v[32:]), 10, 64)
	return s.now().Unix() < exp && subtle.ConstantTimeCompare(v[:32], s.Keys.TokenHash("setup", sess)) == 1
}

// Status is what the setup page shows.
type SetupStatus struct {
	Passkeys     int  `json:"passkeys"`
	Hardware     int  `json:"hardware_keys"`
	OwnerAddress bool `json:"owner_address"`
	MailPassword bool `json:"mail_password"`
	BackupKey    bool `json:"backup_key"`
	Done         bool `json:"done"`
}

// Status reports how far setup has got.
func (s *Setup) Status(ctx context.Context) SetupStatus {
	var st SetupStatus
	if creds, _, err := s.Owner.Passkeys(ctx); err == nil {
		st.Passkeys = len(creds)
		for _, c := range creds {
			if s.Owner.isHardware(ctx, c.ID) {
				st.Hardware++
			}
		}
	}
	st.OwnerAddress = s.Store.OwnerAddress(ctx) != ""
	_, st.MailPassword, _ = s.Store.GetState(ctx, "mail_password")
	_, st.BackupKey, _ = s.Store.GetState(ctx, "backup_recipient")
	st.Done = s.Done(ctx)
	return st
}

// SetMailPassword stores the Workspace app password, sealed. It can be
// set during setup, and replaced later from the owner page.
func (s *Setup) SetMailPassword(ctx context.Context, pw string) error {
	pw = strings.ReplaceAll(strings.TrimSpace(pw), " ", "")
	if len(pw) < 12 || len(pw) > 128 {
		return errors.New("that does not look like an app password (16 letters)")
	}
	enc, err := s.Keys.SealSecret("mail_password", []byte(pw))
	if err != nil {
		return err
	}
	now := s.now()
	return s.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := setState(tx, "mail_password", enc); err != nil {
			return err
		}
		return alert(tx, s.Keys, now, "mail.password", "The mail password was set. This mail is also the test that sending works.")
	})
}

// MailPassword returns the stored app password.
func (s *Store) MailPassword(ctx context.Context, k *Keys) (string, error) {
	enc, ok, err := s.GetState(ctx, "mail_password")
	if err != nil || !ok {
		return "", errors.Join(err, errors.New("learnsvc: no mail password yet"))
	}
	b, err := k.OpenSecret("mail_password", enc)
	return string(b), err
}

// SetBackupKey stores the public half of a backup key made in the
// browser. The private half, the recovery code, never reaches the server.
func SetBackupKey(ctx context.Context, st *Store, k *Keys, now time.Time, recipient string) error {
	recipient = strings.TrimSpace(recipient)
	if _, err := age.ParseX25519Recipient(recipient); err != nil {
		return errors.New("that is not an age public key")
	}
	return st.Tx(ctx, func(tx *sql.Tx) error {
		if err := setState(tx, "backup_recipient", []byte(recipient)); err != nil {
			return err
		}
		if err := setState(tx, "backup_key_at", []byte(strconv.FormatInt(now.Unix(), 10))); err != nil {
			return err
		}
		return alert(tx, k, now, "backup.key", "A backup key was set. Keep its recovery code on paper, away from your phone.")
	})
}

// Finish ends setup once there are two passkeys, a mail password and a
// backup key. From then on the setup and restore routes are gone, until
// `learnsvc setup reset` at the console.
func (s *Setup) Finish(ctx context.Context) error {
	st := s.Status(ctx)
	switch {
	case st.Passkeys < MinPasskeys || st.Hardware < 1:
		return fmt.Errorf("register %d passkeys first, one of them your hardware key", MinPasskeys)
	case !st.OwnerAddress:
		return errors.New("type your own email address first")
	case !st.MailPassword:
		return errors.New("set the mail password first")
	case !st.BackupKey:
		return errors.New("make the backup key first")
	}
	now := s.now()
	err := s.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := setState(tx, "setup_done", []byte(strconv.FormatInt(now.Unix(), 10))); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM state WHERE key = 'setup_session'`); err != nil {
			return err
		}
		if err := setState(tx, "here_at", []byte(strconv.FormatInt(now.Unix(), 10))); err != nil {
			return err
		}
		return alert(tx, s.Keys, now, "setup.done", "Setup finished. The setup page is now closed.")
	})
	if err == nil {
		os.Remove(s.CodeFile)
		// A marker beside the code file tells `setup new-code`, which runs
		// as root and never opens the database, that setup is finished.
		os.WriteFile(filepath.Join(filepath.Dir(s.CodeFile), "setup-done"), nil, 0o640)
	}
	return err
}

// Restore takes a mailed backup and its recovery code, before any passkey
// exists, and hands the opened bundle to the root helper, which installs
// it and restarts the service (S2). The recovery code is used in memory
// only.
func (s *Setup) Restore(ctx context.Context, backup []byte, recoveryCode string, allowOlder bool) error {
	if s.Done(ctx) || s.Status(ctx).Passkeys > 0 {
		return errors.New("restore is only possible before the first passkey is registered")
	}
	id, err := age.ParseX25519Identity(strings.TrimSpace(recoveryCode))
	if err != nil {
		return errors.New("that is not a recovery code")
	}
	b, err := openBackup(backup, id)
	if err != nil {
		return err
	}
	if err := b.check(ctx, s.Store, allowOlder); err != nil {
		return err
	}
	if err := os.MkdirAll(s.Requests, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(s.Requests, ".restore.tmp")
	if err := os.WriteFile(tmp, b.raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.Requests, "restore"))
}

// SetOwnerAddress stores the owner's address, typed on the setup page, so
// it is never in the public cloud-init file (G-05). Alerts go only here.
func (s *Setup) SetOwnerAddress(ctx context.Context, raw string) error {
	addr, err := CleanAddress(raw)
	if err != nil {
		return ErrBadAddress
	}
	return s.Store.SetState(ctx, "owner_email", []byte(addr))
}

// OwnerAddress returns the owner's address, or "" before setup sets it.
func (s *Store) OwnerAddress(ctx context.Context) string {
	v, _, _ := s.GetState(ctx, "owner_email")
	return string(v)
}
