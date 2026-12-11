// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Package learnsvc is the Signalith Fundamentals email gate: a small
// service that verifies a learner's email address before the course,
// stores the address encrypted, and lets its owner run it from a phone.
// The design is docs/learn-service.md.
package learnsvc

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	_ "modernc.org/sqlite" // the database/sql driver "sqlite"
)

// Store is the service's SQLite database. Every write goes through one
// connection, so a limit is checked and spent in one serialised step.
type Store struct {
	db *sql.DB
	mu sync.Mutex // serialises write transactions
}

const schema = `
CREATE TABLE IF NOT EXISTS addresses (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	lookup BLOB NOT NULL UNIQUE,
	enc BLOB NOT NULL,
	verified_at INTEGER NOT NULL DEFAULT 0,
	updates INTEGER NOT NULL DEFAULT 0,
	consent_version TEXT NOT NULL DEFAULT '',
	consent_at INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	last_used INTEGER NOT NULL,
	unconfirmed INTEGER NOT NULL DEFAULT 0,
	silent_until INTEGER NOT NULL DEFAULT 0,
	refusals INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tokens (
	hash BLOB PRIMARY KEY,
	kind TEXT NOT NULL,
	address_id INTEGER NOT NULL DEFAULT 0,
	expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mail_queue (
	id INTEGER PRIMARY KEY,
	kind TEXT NOT NULL,
	address_id INTEGER NOT NULL DEFAULT 0,
	payload BLOB NOT NULL,
	created INTEGER NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	next_try INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mail_log (
	address_id INTEGER NOT NULL,
	at INTEGER NOT NULL,
	verified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS mail_log_at ON mail_log(at);
CREATE TABLE IF NOT EXISTS net_log (
	net BLOB NOT NULL,
	at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS net_log_net ON net_log(net, at);
CREATE TABLE IF NOT EXISTS limit_log (
	kind TEXT NOT NULL,
	key BLOB NOT NULL,
	at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS limit_log_key ON limit_log(kind, key, at);
CREATE TABLE IF NOT EXISTS suppressed (lookup BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS deletions (lookup BLOB PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS spent (hash BLOB PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS passkeys (
	id BLOB PRIMARY KEY,
	name TEXT NOT NULL,
	cred BLOB NOT NULL,
	created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (hash BLOB PRIMARY KEY, expires INTEGER NOT NULL, fresh_until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS owner_fails (at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS events (
	seq INTEGER PRIMARY KEY,
	at INTEGER NOT NULL,
	kind TEXT NOT NULL,
	detail TEXT NOT NULL,
	hash BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
	id BLOB PRIMARY KEY,
	address_id INTEGER NOT NULL,
	ref BLOB NOT NULL,
	plan BLOB NOT NULL,
	issued_at INTEGER NOT NULL,
	loaded_at INTEGER NOT NULL DEFAULT 0,
	deadline INTEGER NOT NULL,
	downloads INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL,
	restart_used INTEGER NOT NULL DEFAULT 0,
	badge_issued INTEGER NOT NULL DEFAULT 0,
	finished_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS attempts_address ON attempts(address_id);
CREATE TABLE IF NOT EXISTS cooldowns (lookup BLOB PRIMARY KEY, until INTEGER NOT NULL, fails INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS badges (
	hash BLOB PRIMARY KEY,
	issued_at INTEGER NOT NULL,
	revoked_at INTEGER NOT NULL DEFAULT 0
);
`

// OpenStore opens (and if needed creates) the database at path.
func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("learnsvc: create schema: %w", err)
	}
	if err := addColumns(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("learnsvc: update schema: %w", err)
	}
	return &Store{db: db}, nil
}

// addedColumns are columns added after a table was first released, with
// their definitions; a database made before gets them at open. An older
// binary (after a rollback) reads such a database too, as it names the
// columns it reads.
var addedColumns = []struct{ table, column, def string }{
	{"attempts", "badge_ref", "BLOB NOT NULL DEFAULT x''"},
}

func addColumns(db *sql.DB) error {
	for _, c := range addedColumns {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.column + ` ` + c.def); err != nil {
				return err
			}
		}
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Tx runs fn in one serialised write transaction.
func (s *Store) Tx(ctx context.Context, fn func(*sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// GetState reads one state value; ok is false when it is not set.
func (s *Store) GetState(ctx context.Context, key string) (v []byte, ok bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT value FROM state WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return v, err == nil, err
}

func setState(tx *sql.Tx, key string, v []byte) error {
	_, err := tx.Exec(`INSERT INTO state(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, v)
	return err
}

// SetState writes one state value.
func (s *Store) SetState(ctx context.Context, key string, v []byte) error {
	return s.Tx(ctx, func(tx *sql.Tx) error { return setState(tx, key, v) })
}

// Counts is what the digest reports: numbers only, never an address.
type Counts struct {
	Verified, Unverified, Updates, Queued, Suppressed, Deleted int
}

// Counts returns the digest numbers.
func (s *Store) Counts(ctx context.Context) (Counts, error) {
	var c Counts
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM addresses WHERE verified_at > 0),
		(SELECT count(*) FROM addresses WHERE verified_at = 0),
		(SELECT count(*) FROM addresses WHERE verified_at > 0 AND updates = 1),
		(SELECT count(*) FROM mail_queue),
		(SELECT count(*) FROM suppressed),
		(SELECT count(*) FROM deletions)`).Scan(&c.Verified, &c.Unverified, &c.Updates, &c.Queued, &c.Suppressed, &c.Deleted)
	return c, err
}

// Sweep deletes what has expired: unverified addresses after a day,
// verified ones unused for a year, spent tokens and challenges, old rate
// records and sessions.
func (s *Store) Sweep(ctx context.Context, now time.Time) error {
	n := now.Unix()
	return s.Tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM tokens WHERE address_id IN (SELECT id FROM addresses WHERE (verified_at = 0 AND created_at < ?) OR (verified_at > 0 AND last_used < ?))`, []any{n - 86400, n - 365*86400}},
			{`DELETE FROM attempts WHERE address_id IN (SELECT id FROM addresses WHERE (verified_at = 0 AND created_at < ?) OR (verified_at > 0 AND last_used < ?))`, []any{n - 86400, n - 365*86400}},
			{`DELETE FROM mail_queue WHERE address_id IN (SELECT id FROM addresses WHERE (verified_at = 0 AND created_at < ?) OR (verified_at > 0 AND last_used < ?))`, []any{n - 86400, n - 365*86400}},
			{`DELETE FROM addresses WHERE (verified_at = 0 AND created_at < ?) OR (verified_at > 0 AND last_used < ?)`, []any{n - 86400, n - 365*86400}},
			{`DELETE FROM tokens WHERE expires < ?`, []any{n}},
			{`DELETE FROM spent WHERE expires < ?`, []any{n}},
			{`DELETE FROM sessions WHERE expires < ?`, []any{n}},
			{`DELETE FROM mail_log WHERE at < ?`, []any{n - 8*86400}},
			{`DELETE FROM net_log WHERE at < ?`, []any{n - 86400}},
			{`DELETE FROM limit_log WHERE at < ?`, []any{n - 7*86400}},
			{`DELETE FROM owner_fails WHERE at < ?`, []any{n - 86400}},
			// Finished attempts that are not passes are kept 90 days, for
			// the cool-downs; a pass is kept with its address.
			{`UPDATE attempts SET status = 'expired', finished_at = deadline, plan = x'', ref = x'' WHERE status IN ('issued', 'loaded') AND deadline < ?`, []any{n}},
			{`DELETE FROM attempts WHERE status IN ('failed', 'expired', 'restarted') AND finished_at < ?`, []any{n - 90*86400}},
			// A cool-down kept past a deletion goes when it ends (FB-11).
			{`DELETE FROM cooldowns WHERE until <= ?`, []any{n}},
		} {
			if _, err := tx.Exec(q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	})
}

var errSelfTestDone = errors.New("learnsvc: self-test rolled back")

// SelfTest does a sign-up's database and key work in a transaction that
// is always rolled back, and opens the stored mail password if there is
// one. The root helper's health check after an update asks for it, so a
// release that can open its port but not its data is rolled back (S-07).
func (s *Store) SelfTest(ctx context.Context, k *Keys, now time.Time) error {
	// A fresh random address each time: a fixed one could be signed up
	// by anyone and fail every health check (R-03).
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	addr := "self-test-" + hex.EncodeToString(rnd[:]) + "@learn.invalid"
	lookup := k.LookupOf(addr)
	enc, err := k.SealEmail(addr, lookup)
	if err != nil {
		return err
	}
	err = s.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO addresses (lookup, enc, created_at, last_used) VALUES (?, ?, ?, ?)`, lookup, enc, now.Unix(), now.Unix())
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		var back []byte
		if err := tx.QueryRowContext(ctx, `SELECT enc FROM addresses WHERE id = ?`, id).Scan(&back); err != nil {
			return err
		}
		if got, err := k.OpenEmail(back, lookup); err != nil || got != addr {
			return errors.Join(err, errors.New("learnsvc: self-test address did not read back"))
		}
		return errSelfTestDone
	})
	if !errors.Is(err, errSelfTestDone) {
		return err
	}
	if enc, ok, err := s.GetState(ctx, "mail_password"); err != nil {
		return err
	} else if ok {
		if _, err := k.OpenSecret("mail_password", enc); err != nil {
			return fmt.Errorf("learnsvc: the mail password does not open: %w", err)
		}
	}
	return nil
}
