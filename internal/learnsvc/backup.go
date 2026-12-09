// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"archive/tar"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
)

// MaxBackup is the largest backup a restore takes: below what a mail can
// carry, so every backup that was mailed can be restored.
const MaxBackup = 17 << 20 // about 23 MB once base64-encoded in a mail, under Gmail's 25 MB

type backupMeta struct {
	Created       int64  `json:"created"`
	Schema        int    `json:"schema"`
	PassKeyID     string `json:"pass_key_id"`
	NewestDeleted int64  `json:"newest_deleted"`
}

type bundle struct {
	raw   []byte // the tar, opened
	meta  backupMeta
	db    []byte
	files map[string][]byte
}

// MakeBackup writes the database and the data keys into one tar and
// encrypts it to the backup key's public half. The server cannot open
// what it writes; only the owner's recovery code can (design section 7).
func MakeBackup(ctx context.Context, st *Store, keysDir, tmpDir string, now time.Time) ([]byte, error) {
	rcp, ok, err := st.GetState(ctx, "backup_recipient")
	if err != nil || !ok {
		return nil, errors.Join(err, errors.New("learnsvc: no backup key yet"))
	}
	return MakeBackupTo(ctx, st, keysDir, tmpDir, now, string(rcp))
}

// MakeBackupTo makes a backup to the given age recipient.
func MakeBackupTo(ctx context.Context, st *Store, keysDir, tmpDir string, now time.Time, rcp string) ([]byte, error) {
	recipient, err := age.ParseX25519Recipient(strings.TrimSpace(rcp))
	if err != nil {
		return nil, err
	}
	snap := filepath.Join(tmpDir, fmt.Sprintf("snapshot-%d.db", now.UnixNano()))
	defer os.Remove(snap)
	if _, err := st.db.ExecContext(ctx, `VACUUM INTO ?`, snap); err != nil {
		return nil, fmt.Errorf("learnsvc: snapshot: %w", err)
	}
	db, err := os.ReadFile(snap)
	if err != nil {
		return nil, err
	}
	meta := backupMeta{Created: now.Unix(), Schema: 1}
	st.db.QueryRowContext(ctx, `SELECT coalesce(max(at), 0) FROM deletions`).Scan(&meta.NewestDeleted)
	files := map[string][]byte{"learn.db": db}
	for _, f := range KeyFiles {
		b, err := os.ReadFile(filepath.Join(keysDir, f))
		if err != nil {
			return nil, err
		}
		files["keys/"+f] = b
	}
	if k, err := LoadKeys(keysDir); err == nil {
		meta.PassKeyID = k.PassKeyID()
	}
	mb, _ := json.Marshal(meta)
	files["meta.json"] = mb
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(files[n])), ModTime: now}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(files[n]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, recipient)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(tb.Bytes()); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if out.Len() > MaxBackup {
		return nil, fmt.Errorf("learnsvc: backup is %d bytes, over the %d a mail can carry", out.Len(), MaxBackup)
	}
	return out.Bytes(), nil
}

// openBackup decrypts and unpacks a backup in memory.
func openBackup(enc []byte, id *age.X25519Identity) (*bundle, error) {
	if len(enc) > MaxBackup {
		return nil, errors.New("that file is too large to be a backup")
	}
	r, err := age.Decrypt(bytes.NewReader(enc), id)
	if err != nil {
		return nil, errors.New("this recovery code does not open this backup")
	}
	raw, err := io.ReadAll(io.LimitReader(r, 4*MaxBackup))
	if err != nil {
		return nil, errors.New("the backup is damaged")
	}
	b := &bundle{raw: raw, files: map[string][]byte{}}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || h.Typeflag != tar.TypeReg || strings.Contains(h.Name, "..") || strings.HasPrefix(h.Name, "/") {
			return nil, errors.New("the backup is damaged")
		}
		v, err := io.ReadAll(io.LimitReader(tr, 4*MaxBackup))
		if err != nil {
			return nil, errors.New("the backup is damaged")
		}
		b.files[h.Name] = v
	}
	if err := json.Unmarshal(b.files["meta.json"], &b.meta); err != nil || b.meta.Schema != 1 {
		return nil, errors.New("the backup is damaged or from a newer version")
	}
	b.db = b.files["learn.db"]
	for _, f := range KeyFiles {
		if len(b.files["keys/"+f]) == 0 {
			return nil, errors.New("the backup has no keys")
		}
	}
	if len(b.db) == 0 {
		return nil, errors.New("the backup has no database")
	}
	return b, nil
}

// check refuses a backup older than a deletion the current database
// already knows, unless the owner said to go ahead.
func (b *bundle) check(ctx context.Context, st *Store, allowOlder bool) error {
	var newest int64
	st.db.QueryRowContext(ctx, `SELECT coalesce(max(at), 0) FROM deletions`).Scan(&newest)
	if newest > b.meta.Created && !allowOlder {
		return errors.New("this backup is older than a deletion this server already made; confirm to restore it anyway")
	}
	return nil
}

// Unpack writes a restore bundle's database and keys into place; the root
// helper calls it with the service stopped.
func Unpack(raw []byte, dbPath, keysDir string) error {
	b := &bundle{files: map[string][]byte{}}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || h.Typeflag != tar.TypeReg {
			return errors.New("learnsvc: restore bundle damaged")
		}
		v, err := io.ReadAll(io.LimitReader(tr, 4*MaxBackup))
		if err != nil {
			return err
		}
		b.files[h.Name] = v
	}
	for _, f := range KeyFiles {
		v := b.files["keys/"+f]
		if len(v) == 0 {
			return errors.New("learnsvc: restore bundle has no keys")
		}
		if err := writeFile(filepath.Join(keysDir, f), v, 0o600); err != nil {
			return err
		}
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		os.Remove(dbPath + suffix)
	}
	return writeFile(dbPath, b.files["learn.db"], 0o600)
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// AfterRestore runs once on the first start after a restore: the restored
// passkeys and backup key are dropped, so the owner registers both
// passkeys again and makes a new backup key before anything else (G-24).
func AfterRestore(ctx context.Context, st *Store, k *Keys, now time.Time) error {
	return st.Tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM passkeys`, `DELETE FROM sessions`, `DELETE FROM state WHERE key IN ('setup_done', 'setup_session', 'backup_recipient', 'backup_key_at', 'hardware_cred')`} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		// Badges issued after the backup was made are not in it, so the
		// issued list is never again known to be complete (FB-07).
		if err := setState(tx, badgeListKey, []byte(badgeListIncomplete)); err != nil {
			return err
		}
		return event(tx, now, "restored", "restored from a backup; passkeys and backup key must be set again")
	})
}

// KeepBackups writes a backup into dir and keeps the newest n.
func KeepBackups(dir string, b []byte, now time.Time, n int) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := filepath.Join(dir, "learn-"+now.UTC().Format("20060102-150405")+".age")
	if err := writeFile(name, b, 0o600); err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(dir, "learn-*.age"))
	sort.Strings(old)
	for len(old) > n {
		os.Remove(old[0])
		old = old[1:]
	}
	return name, nil
}
