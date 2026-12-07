// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Owner limits (design section 6.2).
const (
	ceremonyTTL    = 5 * time.Minute
	sessionTTL     = 15 * time.Minute
	MinPasskeys    = 2
	MaxPasskeys    = 4
	ownerFailLimit = 10 // failed assertions an hour before sign-in rests
	passkeyMax     = 16 << 10
)

// Owner is the owner's side: passkeys, sessions and the actions on the
// owner page. RPID is learn.signalith.io; Origin its https origin.
type Owner struct {
	Store  *Store
	Keys   *Keys
	RPID   string
	Origin string
	Now    func() time.Time
}

func (o *Owner) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

var (
	ErrPasskey = errors.New("the passkey could not be checked; try again")
	ErrResting = errors.New("too many failed sign-ins; try again in an hour, or pause with a mailed link")
)

type ownerUser struct{ creds []webauthn.Credential }

func (ownerUser) WebAuthnID() []byte                           { return []byte("signalith-learn-owner") }
func (ownerUser) WebAuthnName() string                         { return "owner" }
func (ownerUser) WebAuthnDisplayName() string                  { return "Signalith learn owner" }
func (u ownerUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (o *Owner) rp() (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID: o.RPID, RPDisplayName: "Signalith learn", RPOrigins: []string{o.Origin},
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
		},
	})
}

// Passkeys lists the registered passkeys.
func (o *Owner) Passkeys(ctx context.Context) ([]webauthn.Credential, []string, error) {
	rows, err := o.Store.db.QueryContext(ctx, `SELECT name, cred FROM passkeys ORDER BY created`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var creds []webauthn.Credential
	var names []string
	for rows.Next() {
		var name string
		var b []byte
		if err := rows.Scan(&name, &b); err != nil {
			return nil, nil, err
		}
		var c webauthn.Credential
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, nil, err
		}
		creds = append(creds, c)
		names = append(names, name)
	}
	return creds, names, rows.Err()
}

// sealCeremony keeps a ceremony's session data in a sealed token the
// browser holds, bound to its purpose, so the server keeps no state.
func (o *Owner) sealCeremony(purpose string, sd *webauthn.SessionData) (string, error) {
	b, err := json.Marshal(sd)
	if err != nil {
		return "", err
	}
	enc, err := ceremonySeal("ceremony:"+purpose, b)
	if err != nil {
		return "", err
	}
	return b64(enc), nil
}

func (o *Owner) openCeremony(purpose, token string) (webauthn.SessionData, error) {
	var sd webauthn.SessionData
	enc, err := unb64(token)
	if err != nil {
		return sd, ErrPasskey
	}
	b, err := ceremonyOpen("ceremony:"+purpose, enc)
	if err != nil {
		return sd, ErrPasskey
	}
	if err := json.Unmarshal(b, &sd); err != nil || o.now().After(sd.Expires) {
		return sd, ErrPasskey
	}
	return sd, nil
}

// BeginRegister starts adding a passkey.
func (o *Owner) BeginRegister(ctx context.Context, purpose string) (any, string, error) {
	creds, _, err := o.Passkeys(ctx)
	if err != nil {
		return nil, "", err
	}
	if len(creds) >= MaxPasskeys {
		return nil, "", fmt.Errorf("at most %d passkeys", MaxPasskeys)
	}
	wa, err := o.rp()
	if err != nil {
		return nil, "", err
	}
	u := ownerUser{creds}
	var excl []protocol.CredentialDescriptor
	for _, c := range creds {
		excl = append(excl, c.Descriptor())
	}
	opts, sd, err := wa.BeginRegistration(u, webauthn.WithExclusions(excl),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		}))
	if err != nil {
		return nil, "", err
	}
	tok, err := o.sealCeremony("register:"+purpose, sd)
	return opts.Response, tok, err
}

// FinishRegister checks the browser's answer and stores the passkey.
func (o *Owner) FinishRegister(ctx context.Context, purpose, token, name string, answer []byte) error {
	if len(answer) > passkeyMax || name == "" || len(name) > 40 {
		return ErrPasskey
	}
	sd, err := o.openCeremony("register:"+purpose, token)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(answer)
	if err != nil {
		return ErrPasskey
	}
	wa, err := o.rp()
	if err != nil {
		return err
	}
	creds, _, err := o.Passkeys(ctx)
	if err != nil {
		return err
	}
	cred, err := wa.CreateCredential(ownerUser{creds}, sd, parsed)
	if err != nil || !cred.Flags.UserVerified {
		return ErrPasskey
	}
	b, _ := json.Marshal(cred)
	now := o.now()
	return o.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := spendChallenge(tx, o.Keys, sd.Challenge, now); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM passkeys`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxPasskeys {
			return fmt.Errorf("at most %d passkeys", MaxPasskeys)
		}
		if _, err := tx.Exec(`INSERT INTO passkeys(id, name, cred, created) VALUES(?, ?, ?, ?)`, cred.ID, name, b, now.Unix()); err != nil {
			return err
		}
		// The first passkey that says it cannot be synced becomes THE
		// hardware key: high-impact actions are pinned to this credential
		// ID, not to any credential claiming the flag (the flags are the
		// authenticator's own word). It is replaced only through
		// `learnsvc setup reset` at the console.
		var pinned int
		if err := tx.QueryRow(`SELECT count(*) FROM state WHERE key = 'hardware_cred'`).Scan(&pinned); err != nil {
			return err
		}
		if pinned == 0 && !cred.Flags.BackupEligible && !cred.Flags.BackupState {
			if err := setState(tx, "hardware_cred", cred.ID); err != nil {
				return err
			}
			if err := event(tx, now, "passkey.hardware", "\""+name+"\" is the hardware key (AAGUID "+hex.EncodeToString(cred.Authenticator.AAGUID)+")."); err != nil {
				return err
			}
		}
		return alert(tx, o.Keys, now, "passkey.added", "A passkey named \""+name+"\" was added to the owner page.")
	})
}

func spendChallenge(tx *sql.Tx, k *Keys, challenge string, now time.Time) error {
	res, err := tx.Exec(`INSERT OR IGNORE INTO spent(hash, expires) VALUES(?, ?)`, mac(k.Token[:], "ceremony", challenge), now.Add(ceremonyTTL).Unix())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrPasskey
	}
	return nil
}

// BeginAssert starts a passkey check for purpose (sign-in or one action).
func (o *Owner) BeginAssert(ctx context.Context, purpose string) (any, string, error) {
	if err := o.resting(ctx); err != nil {
		return nil, "", err
	}
	creds, _, err := o.Passkeys(ctx)
	if err != nil {
		return nil, "", err
	}
	if len(creds) == 0 {
		return nil, "", ErrPasskey
	}
	wa, err := o.rp()
	if err != nil {
		return nil, "", err
	}
	opts, sd, err := wa.BeginLogin(ownerUser{creds}, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	tok, err := o.sealCeremony("assert:"+purpose, sd)
	return opts.Response, tok, err
}

// FinishAssert checks a passkey answer for purpose. Only an answer that
// names a registered passkey and then fails counts toward the rest, so a
// stranger cannot lock the owner out by starting ceremonies (S4).
func (o *Owner) FinishAssert(ctx context.Context, purpose, token string, answer []byte) (hardware bool, err error) {
	if err := o.resting(ctx); err != nil {
		return false, err
	}
	if len(answer) > passkeyMax {
		return false, ErrPasskey
	}
	sd, err := o.openCeremony("assert:"+purpose, token)
	if err != nil {
		return false, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return false, ErrPasskey
	}
	creds, _, err := o.Passkeys(ctx)
	if err != nil {
		return false, err
	}
	known := false
	for _, c := range creds {
		if bytes.Equal(c.ID, parsed.RawID) {
			known = true
		}
	}
	if !known {
		return false, ErrPasskey
	}
	wa, err := o.rp()
	if err != nil {
		return false, err
	}
	now := o.now()
	// The library checks the signature; user verification is checked here,
	// so a validly signed assertion without it can be told apart from a
	// forged one. Only validly signed failures count towards the owner
	// lockout: credential IDs are public in allowCredentials, so counting
	// forged assertions would let a stranger lock the owner out (S4).
	sd.UserVerification = protocol.VerificationPreferred
	cred, verr := wa.ValidateLogin(ownerUser{creds}, sd, parsed)
	if verr != nil {
		return false, ErrPasskey
	}
	uv := parsed.Response.AuthenticatorData.Flags.HasUserVerified()
	if !uv || cred.Authenticator.CloneWarning {
		// Its own transaction, so the count is kept although the sign-in
		// fails; a clone warning also alerts and saves nothing (L1, L2).
		o.Store.Tx(ctx, func(tx *sql.Tx) error {
			// Spend the challenge too: a captured assertion replayed
			// cannot run up the lockout.
			if err := spendChallenge(tx, o.Keys, sd.Challenge, now); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO owner_fails(at) VALUES(?)`, now.Unix()); err != nil {
				return err
			}
			if cred.Authenticator.CloneWarning {
				return alert(tx, o.Keys, now, "passkey.clone", "A passkey's signature counter went backwards, which can mean it was copied. The sign-in was refused. If you did not just restore a device, remove that passkey.")
			}
			return nil
		})
		return false, ErrPasskey
	}
	// Only the pinned hardware key counts as the hardware key (G-09).
	hardware = o.isHardware(ctx, cred.ID)
	return hardware, o.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := spendChallenge(tx, o.Keys, sd.Challenge, now); err != nil {
			return err
		}
		b, _ := json.Marshal(cred)
		_, err := tx.Exec(`UPDATE passkeys SET cred = ? WHERE id = ?`, b, cred.ID)
		return err
	})
}

// isHardware reports whether id is the pinned hardware key.
func (o *Owner) isHardware(ctx context.Context, id []byte) bool {
	pinned, ok, _ := o.Store.GetState(ctx, "hardware_cred")
	return ok && len(pinned) > 0 && bytes.Equal(pinned, id)
}

func (o *Owner) resting(ctx context.Context) error {
	var n int
	if err := o.Store.db.QueryRowContext(ctx, `SELECT count(*) FROM owner_fails WHERE at > ?`, o.now().Add(-time.Hour).Unix()).Scan(&n); err != nil {
		return err
	}
	if n >= ownerFailLimit {
		return ErrResting
	}
	return nil
}

// SignIn turns a checked passkey into a 15-minute session token for the
// owner page's cookie. Each change on the page asks for the passkey again.
func (o *Owner) SignIn(ctx context.Context, token string, answer []byte) (string, error) {
	if _, err := o.FinishAssert(ctx, "signin", token, answer); err != nil {
		return "", err
	}
	sess := NewToken()
	now := o.now()
	err := o.Store.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO sessions(hash, expires, fresh_until) VALUES(?, ?, 0)`, o.Keys.TokenHash("session", sess), now.Add(sessionTTL).Unix()); err != nil {
			return err
		}
		return alert(tx, o.Keys, now, "owner.signin", "Someone signed in to the owner page with a passkey.")
	})
	return sess, err
}

// Session reports whether a session token is live.
func (o *Owner) Session(ctx context.Context, sess string) bool {
	if sess == "" || len(sess) > 64 {
		return false
	}
	var n int
	o.Store.db.QueryRowContext(ctx, `SELECT count(*) FROM sessions WHERE hash = ? AND expires > ?`, o.Keys.TokenHash("session", sess), o.now().Unix()).Scan(&n)
	return n == 1
}

// SignOut ends a session.
func (o *Owner) SignOut(ctx context.Context, sess string) {
	o.Store.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM sessions WHERE hash = ?`, o.Keys.TokenHash("session", sess))
		return err
	})
}

// RemovePasskey removes one, never going below two.
func (o *Owner) RemovePasskey(ctx context.Context, id []byte) error {
	now := o.now()
	return o.Store.Tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM passkeys`).Scan(&n); err != nil {
			return err
		}
		if n <= MinPasskeys {
			return fmt.Errorf("keep at least %d passkeys: add the new one first", MinPasskeys)
		}
		var pinned []byte
		tx.QueryRow(`SELECT value FROM state WHERE key = 'hardware_cred'`).Scan(&pinned)
		if len(pinned) > 0 && bytes.Equal(id, pinned) {
			return errors.New("the hardware key cannot be removed here; if it is lost, use `learnsvc setup reset` at the server console")
		}
		var name string
		if err := tx.QueryRow(`SELECT name FROM passkeys WHERE id = ?`, id).Scan(&name); err != nil {
			return errors.New("no such passkey")
		}
		res, err := tx.Exec(`DELETE FROM passkeys WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return errors.New("no such passkey")
		}
		if err := tx.QueryRow(`SELECT count(*) FROM passkeys`).Scan(&n); err != nil || n < MinPasskeys {
			return errors.Join(err, fmt.Errorf("keep at least %d passkeys", MinPasskeys))
		}
		return alert(tx, o.Keys, now, "passkey.removed", "The passkey \""+name+"\" was removed from the owner page.")
	})
}

// Pause stops new enrolments. Anyone holding a mailed owner link may
// pause; only a passkey may resume (S3).
func (o *Owner) Pause(ctx context.Context, reason string) error {
	now := o.now()
	return o.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := setState(tx, "paused", []byte(reason)); err != nil {
			return err
		}
		return alert(tx, o.Keys, now, "paused", "New sign-ups were paused ("+reason+").")
	})
}

// PauseByLink spends a mailed pause link.
func (o *Owner) PauseByLink(ctx context.Context, tok string) error {
	if paused, _ := (&Gate{Store: o.Store}).Paused(ctx); paused {
		return nil // already paused: nothing more happens, nothing is mailed (O-06)
	}
	h := o.Keys.TokenHash("pause", tok)
	var n int
	o.Store.db.QueryRowContext(ctx, `SELECT count(*) FROM tokens WHERE hash = ? AND kind = 'pause' AND expires > ?`, h, o.now().Unix()).Scan(&n)
	if n != 1 {
		return ErrLink
	}
	return o.Pause(ctx, "mailed link")
}

// HereByLink records the owner's "I'm here" from the weekly digest.
func (o *Owner) HereByLink(ctx context.Context, tok string) error {
	h := o.Keys.TokenHash("here", tok)
	now := o.now()
	return o.Store.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM tokens WHERE hash = ? AND kind = 'here' AND expires > ?`, h, now.Unix())
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return ErrLink
		}
		if err := setState(tx, "here_at", []byte(fmt.Sprint(now.Unix()))); err != nil {
			return err
		}
		return event(tx, now, "here", "owner confirmed")
	})
}

// Resume lets enrolments start again; it needs a passkey check first.
func (o *Owner) Resume(ctx context.Context) error {
	now := o.now()
	return o.Store.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM state WHERE key = 'paused'`); err != nil {
			return err
		}
		if err := setState(tx, "here_at", []byte(fmt.Sprint(now.Unix()))); err != nil {
			return err
		}
		return alert(tx, o.Keys, now, "resumed", "New sign-ups were resumed from the owner page.")
	})
}

// Ceremony tokens are sealed with a key made at start and never stored,
// so nothing in a backup can forge one (O-07). A restart only ends
// ceremonies in progress, which last five minutes anyway.
var ceremonyAEAD = func() cipher.AEAD {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		panic(err)
	}
	b, _ := aes.NewCipher(k[:])
	g, _ := cipher.NewGCM(b)
	return g
}()

func ceremonySeal(label string, v []byte) ([]byte, error) {
	nonce := make([]byte, ceremonyAEAD.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return ceremonyAEAD.Seal(nonce, nonce, v, []byte(label)), nil
}

func ceremonyOpen(label string, enc []byte) ([]byte, error) {
	ns := ceremonyAEAD.NonceSize()
	if len(enc) < ns {
		return nil, ErrPasskey
	}
	return ceremonyAEAD.Open(nil, enc[:ns], enc[ns:], []byte(label))
}
