// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"database/sql"
	"time"
)

// Note records something the root helper or a console command did, and
// mails the owner about it, so nothing changes on the server unseen.
func Note(ctx context.Context, st *Store, k *Keys, now time.Time, kind, text string) error {
	return st.Tx(ctx, func(tx *sql.Tx) error { return alert(tx, k, now, kind, text) })
}

// ResetOwner is the rescue for an owner who lost both passkeys: run from
// the server console only, it drops the passkeys and sessions and reopens
// setup, keeping the list, the mail password and the backup key. The owner
// is mailed at once (design section 6.4).
func ResetOwner(ctx context.Context, st *Store, k *Keys, now time.Time) error {
	return st.Tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM passkeys`, `DELETE FROM sessions`, `DELETE FROM state WHERE key IN ('setup_done', 'setup_session', 'hardware_cred')`} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return alert(tx, k, now, "owner.reset", "The owner passkeys were removed from the server console and setup was reopened. The course sign-up is closed until two passkeys are registered again on the setup page.")
	})
}
