// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func (r *rig) jobs(t *testing.T) *Jobs {
	t.Helper()
	tmp := filepath.Join(r.dir, "tmp")
	os.MkdirAll(tmp, 0o700)
	return &Jobs{Store: r.st, Keys: r.keys, KeysDir: filepath.Join(r.dir, "keys"), BackupDir: filepath.Join(r.dir, "backups"), TmpDir: tmp,
		Version: "v0.4.6", UpdateFile: filepath.Join(r.dir, "offered"), UpgradeStamp: filepath.Join(r.dir, "upgrade-stamp"),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return r.now }}
}

func setOwner(t *testing.T, r *rig) {
	t.Helper()
	if err := r.st.SetState(context.Background(), "owner_email", []byte("owner@example.org")); err != nil {
		t.Fatal(err)
	}
}

func mailsWith(ms []Message, text string) int {
	n := 0
	for _, m := range ms {
		if strings.Contains(m.Subject+"\n"+m.Body, text) {
			n++
		}
	}
	return n
}

// The daily jobs: nothing before setup but the sweep; then the nightly
// backup (mailed on Sundays), the digest with its warnings, the Monday
// "I'm here" link, and the self-pause after 21 days without it.
func TestJobsDoWhatIsDue(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	j := r.jobs(t)
	setOwner(t, r)
	// Sunday 6 December 2026, after the backup hour.
	r.now = time.Date(2026, 12, 6, backupHour, 30, 0, 0, time.UTC)
	r.st.db.Exec(`DELETE FROM state WHERE key = 'setup_done'`)
	if err := j.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(filepath.Join(j.BackupDir, "*.age")); len(m) != 0 {
		t.Fatal("a backup was made before setup was done")
	}
	r.st.SetState(ctx, "setup_done", []byte("1"))
	id, _ := age.GenerateX25519Identity()
	if err := SetBackupKey(ctx, r.st, r.keys, r.now.Add(-200*24*time.Hour), id.Recipient().String()); err != nil {
		t.Fatal(err)
	}
	if err := j.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(filepath.Join(j.BackupDir, "*.age")); len(m) != 1 {
		t.Fatalf("backups = %v", m)
	}
	if !j.due(ctx, "digest_at", digestHour) == (r.now.Hour() >= digestHour) {
		t.Fatal("digest due before its hour")
	}
	// The digest, a Monday, with every warning on.
	r.now = time.Date(2026, 12, 7, digestHour, 5, 0, 0, time.UTC)
	os.WriteFile(j.UpdateFile, []byte("v0.4.7\n"), 0o644)
	os.WriteFile(j.UpgradeStamp, nil, 0o644)
	old := r.now.Add(-5 * 24 * time.Hour)
	os.Chtimes(j.UpgradeStamp, old, old)
	r.st.SetState(ctx, "mail_ok_at", []byte("1"))
	r.st.SetState(ctx, "paused", []byte("test"))
	r.st.db.Exec(`INSERT INTO mail_queue(kind, address_id, payload, created, attempts) VALUES('owner', 0, x'00', ?, 2)`, r.now.Add(-2*time.Hour).Unix())
	if err := j.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var body string
	r.st.db.Exec(`DELETE FROM mail_queue WHERE payload = x'00'`)
	r.drain(t)
	for _, m := range r.sender.sent {
		if strings.Contains(m.Subject, "daily digest") {
			body = m.Body
		}
	}
	for _, want := range []string{"PAUSED", "v0.4.7 is available", "90-day change", "check your recovery code", "waited over an hour", "could not be sent yet", "no mail has been sent for three days", "last successful package", "I'm here", "Course pass key id: " + j.Keys.PassKeyID()} {
		if !strings.Contains(body, want) {
			t.Errorf("digest lacks %q:\n%s", want, body)
		}
	}
	// A second tick the same day mails nothing new.
	n := len(r.sender.sent)
	j.Tick(ctx)
	r.drain(t)
	if len(r.sender.sent) != n {
		t.Fatal("the digest went out twice in a day")
	}
	// No "I'm here" for 21 days: sign-ups pause themselves.
	r.st.db.Exec(`DELETE FROM state WHERE key = 'paused'`)
	r.st.SetState(ctx, "here_at", []byte(strconv.FormatInt(r.now.Add(-22*24*time.Hour).Unix(), 10)))
	if err := j.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if p, _ := r.gate.Paused(ctx); !p {
		t.Fatal("sign-ups did not pause themselves")
	}
}

func TestBackupKeyRotationMailsTheNewBackup(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	setOwner(t, r)
	j := r.jobs(t)
	if err := j.RotateBackupKey(ctx, "not a key"); err == nil {
		t.Fatal("a bad key was taken")
	}
	if _, ok, _ := r.st.GetState(ctx, "backup_recipient"); ok {
		t.Fatal("the key changed although its backup failed")
	}
	id, _ := age.GenerateX25519Identity()
	if err := j.RotateBackupKey(ctx, id.Recipient().String()); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := r.st.GetState(ctx, "backup_recipient"); string(v) != id.Recipient().String() {
		t.Fatal("the new key was not stored")
	}
	r.drain(t)
	if mailsWith(r.sender.sent, "KEEP YOUR OLD RECOVERY CODE") != 1 {
		t.Fatal("the change was not mailed with its backup")
	}
	if err := j.Backup(ctx, true); err != nil {
		t.Fatal(err)
	}
	if OwnerMailWaiting(ctx, r.st) != 0 {
		t.Fatal("owner mail counted as waiting before it failed")
	}
}

func TestConsoleNotesResetAndRestore(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	setOwner(t, r)
	r.st.SetState(ctx, "setup_done", []byte("1"))
	if err := Note(ctx, r.st, r.keys, r.now, "helper", "Updated to v0.4.6."); err != nil {
		t.Fatal(err)
	}
	if err := ResetOwner(ctx, r.st, r.keys, r.now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := r.st.GetState(ctx, "setup_done"); ok {
		t.Fatal("reset left setup closed")
	}
	r.st.SetState(ctx, "backup_recipient", []byte("x"))
	if err := AfterRestore(ctx, r.st, r.keys, r.now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := r.st.GetState(ctx, "backup_recipient"); ok {
		t.Fatal("a restore kept the old backup key")
	}
	r.drain(t)
	if mailsWith(r.sender.sent, "Updated to v0.4.6.") != 1 || mailsWith(r.sender.sent, "passkeys were removed") != 1 {
		t.Fatal("console notes were not mailed")
	}
}

func TestSelfTestRollsBackAndChecksTheMailPassword(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if err := r.st.SelfTest(ctx, r.keys, r.now); err != nil {
		t.Fatal(err)
	}
	if c, _ := r.st.Counts(ctx); c.Unverified != 0 || c.Verified != 0 {
		t.Fatal("the self-test left a row")
	}
	r.st.SetState(ctx, "mail_password", []byte("not sealed"))
	if err := r.st.SelfTest(ctx, r.keys, r.now); err == nil {
		t.Fatal("a mail password that does not open passed")
	}
}

func TestHoldRefusesChangesDuringAnUpdate(t *testing.T) {
	p := newPocRig(t)
	hold := filepath.Join(t.TempDir(), "update-hold")
	p.srv.Hold = hold
	os.WriteFile(hold, nil, 0o600)
	if code, _, w := p.postFrom("192.0.2.1", "/v1/enrol", map[string]any{"email": "a@example.org"}, false); code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "updating") {
		t.Fatalf("enrol during an update = %d %s", code, w.Body)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/up", nil)
	w := httptest.NewRecorder()
	p.h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"mail_ok":true`) {
		t.Fatalf("/v1/up = %d %s", w.Code, w.Body)
	}
	os.Remove(hold)
	if _, _, w := p.postFrom("192.0.2.1", "/v1/enrol", map[string]any{"email": "a@example.org"}, false); strings.Contains(w.Body.String(), "updating") {
		t.Fatal("still refused after the update")
	}
}

func TestSMTPCodeKeepsOnlyTheCode(t *testing.T) {
	for err, want := range map[error]string{
		nil: "",
		&textproto.Error{Code: 550, Msg: "5.1.1 someone@example.org does not exist"}: "550",
		errors.Join(errGone, errors.New("x")):                                        "gone",
		errors.New("dial tcp: timeout"):                                              "no reply",
	} {
		if got := smtpCode(err); got != want {
			t.Errorf("smtpCode(%v) = %q, want %q", err, got, want)
		}
	}
}
