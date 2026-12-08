// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// event appends to the hash-chained event log: each entry's hash covers
// the one before it, and the head goes in every digest, so a history
// rewritten later no longer matches mail the owner already holds.
func event(tx *sql.Tx, now time.Time, kind, detail string) error {
	var prev []byte
	err := tx.QueryRow(`SELECT hash FROM events ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	h := sha256.New()
	fmt.Fprintf(h, "%x|%d|%s|%s", prev, now.Unix(), kind, detail)
	_, err = tx.Exec(`INSERT INTO events(at, kind, detail, hash) VALUES(?, ?, ?, ?)`, now.Unix(), kind, detail, h.Sum(nil))
	return err
}

// EventHead is the newest entry's hash, in hex, and the number of entries.
func (s *Store) EventHead(ctx context.Context) (string, int, error) {
	var h []byte
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT coalesce((SELECT hash FROM events ORDER BY seq DESC LIMIT 1), x''), (SELECT count(*) FROM events)`).Scan(&h, &n)
	return hex.EncodeToString(h), n, err
}

// VerifyEvents recomputes the chain and reports the first entry that does
// not match, or 0 when all do.
func (s *Store) VerifyEvents(ctx context.Context) (int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq, at, kind, detail, hash FROM events ORDER BY seq`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var prev []byte
	for rows.Next() {
		var seq, at int64
		var kind, detail string
		var hash []byte
		if err := rows.Scan(&seq, &at, &kind, &detail, &hash); err != nil {
			return 0, err
		}
		h := sha256.New()
		fmt.Fprintf(h, "%x|%d|%s|%s", prev, at, kind, detail)
		if sum := h.Sum(nil); string(sum) != string(hash) {
			return seq, nil
		}
		prev = hash
	}
	return 0, rows.Err()
}

// alert logs an owner-visible event and mails the owner at once. The mail
// carries a pause link, which can only pause (design section 6.3).
func alert(tx *sql.Tx, k *Keys, now time.Time, kind, text string) error {
	if err := event(tx, now, kind, text); err != nil {
		return err
	}
	return queueOwner(tx, k, now, "Signalith learn: "+text, text+"\n\nTime: "+now.UTC().Format(time.RFC1123)+"\nIf this was not you, pause the service with the link below, then follow the runbook.")
}

func queueOwner(tx *sql.Tx, k *Keys, now time.Time, subject, body string) error {
	pause := NewToken()
	if _, err := tx.Exec(`INSERT INTO tokens(hash, kind, address_id, expires) VALUES(?, 'pause', 0, ?)`, k.TokenHash("pause", pause), now.Add(30*24*time.Hour).Unix()); err != nil {
		return err
	}
	return queuePayload(tx, k, "owner", 0, mailPayload{Subject: subject, Body: body, Pause: pause}, now.Unix())
}
