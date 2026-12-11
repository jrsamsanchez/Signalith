// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A queued mail's sealed payload. Learner mails carry their links' tokens
// (the address is read from its row at send time); owner mails carry their
// text, which never holds a learner's address.
type mailPayload struct {
	Verify  string `json:"verify,omitempty"`
	Delete  string `json:"delete,omitempty"`
	Never   string `json:"never,omitempty"`
	Pause   string `json:"pause,omitempty"`
	Subject string `json:"subject,omitempty"`
	Body    string `json:"body,omitempty"`
	File    string `json:"file,omitempty"`  // a backup to attach, by path
	Badge   string `json:"badge,omitempty"` // a signed badge (JWS) to attach
}

func queueLearnerMail(tx *sql.Tx, k *Keys, kind string, id int64, verifyTok string, n int64) error {
	return queueLearnerPayload(tx, k, kind, id, mailPayload{Verify: verifyTok}, n)
}

// queueLearnerPayload queues a learner mail with fresh delete and
// never-mail links in its footer.
func queueLearnerPayload(tx *sql.Tx, k *Keys, kind string, id int64, p mailPayload, n int64) error {
	p.Delete, p.Never = NewToken(), NewToken()
	exp := n + int64(leaveTTL/time.Second)
	for kind, tok := range map[string]string{"delete": p.Delete, "never": p.Never} {
		if _, err := tx.Exec(`INSERT INTO tokens(hash, kind, address_id, expires) VALUES(?, ?, ?, ?)`, k.TokenHash(kind, tok), kind, id, exp); err != nil {
			return err
		}
	}
	return queuePayload(tx, k, kind, id, p, n)
}

func queuePayload(tx *sql.Tx, k *Keys, kind string, id int64, p mailPayload, n int64) error {
	b, _ := json.Marshal(p)
	sealed, err := k.SealSecret("mail", b)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO mail_queue(kind, address_id, payload, created, next_try) VALUES(?, ?, ?, ?, ?)`, kind, id, sealed, n, n)
	return err
}

// Message is one plain-text mail, with at most one attachment. The
// attachment's name and type are always fixed by the code, never taken
// from a learner.
type Message struct {
	To, Subject, Body string
	AttachName        string
	AttachType        string // default application/octet-stream
	Attach            []byte
}

// Sender sends one mail.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// PermanentError marks a refusal that retrying will not fix, such as an
// address the receiving server says does not exist.
type PermanentError struct{ Err error }

func (e PermanentError) Error() string { return e.Err.Error() }
func (e PermanentError) Unwrap() error { return e.Err }

// SMTPSender sends through one authenticated account over STARTTLS, such
// as a Google Workspace user with an app password (design section 3).
type SMTPSender struct {
	Addr     string // host:port, e.g. smtp.gmail.com:587
	User     string // also the From address
	Password func(context.Context) (string, error)
	ReplyTo  string
}

// Send implements Sender.
func (s *SMTPSender) Send(ctx context.Context, m Message) error {
	host, _, err := net.SplitHostPort(s.Addr)
	if err != nil {
		return err
	}
	pw, err := s.Password(ctx)
	if err != nil {
		return err
	}
	d := net.Dialer{Timeout: 20 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
		return fmt.Errorf("learnsvc: STARTTLS refused: %w", err)
	}
	if err := c.Auth(smtp.PlainAuth("", s.User, pw, host)); err != nil {
		return err
	}
	if err := c.Mail(s.User); err != nil {
		return err
	}
	if err := c.Rcpt(m.To); err != nil {
		var te *textproto.Error
		if errors.As(err, &te) && te.Code >= 550 && te.Code < 560 {
			return PermanentError{err}
		}
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(buildMessage(s.User, s.ReplyTo, m, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// buildMessage makes the mail. Every header value is fixed or comes from
// configuration; only `to`, already a clean addr-spec, comes from a learner.
func buildMessage(from, replyTo string, m Message, now time.Time) []byte {
	var b strings.Builder
	h := func(k, v string) {
		v = strings.NewReplacer("\r", "", "\n", "").Replace(v)
		b.WriteString(k + ": " + v + "\r\n")
	}
	h("From", "Signalith Fundamentals <"+from+">")
	h("To", "<"+m.To+">")
	if replyTo != "" {
		h("Reply-To", "<"+replyTo+">")
	}
	h("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	h("Date", now.UTC().Format(time.RFC1123Z))
	h("Message-ID", "<"+NewToken()[:24]+"@"+from[strings.LastIndexByte(from, '@')+1:]+">")
	h("MIME-Version", "1.0")
	h("Auto-Submitted", "auto-generated")
	text, cte := bodyText(m.Body)
	if m.Attach == nil {
		h("Content-Type", "text/plain; charset=utf-8")
		h("Content-Transfer-Encoding", cte)
		b.WriteString("\r\n" + text)
		return []byte(b.String())
	}
	ctype := "application/octet-stream"
	if m.AttachType != "" {
		ctype = m.AttachType
	}
	boundary := "learn-" + NewToken()[:24]
	h("Content-Type", `multipart/mixed; boundary="`+boundary+`"`)
	b.WriteString("\r\n--" + boundary + "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: " + cte + "\r\n\r\n" + text + "\r\n")
	b.WriteString("--" + boundary + "\r\nContent-Type: " + ctype + "\r\nContent-Transfer-Encoding: base64\r\n")
	b.WriteString(`Content-Disposition: attachment; filename="` + m.AttachName + `"` + "\r\n\r\n")
	enc := base64.StdEncoding.EncodeToString(m.Attach)
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n--" + boundary + "--\r\n")
	return []byte(b.String())
}

// bodyText is the body with CRLF line ends and its transfer encoding:
// 8bit, or quoted-printable when a line is too long for SMTP (a badge
// link can be over 998 bytes).
func bodyText(body string) (string, string) {
	text := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	long := false
	for _, l := range strings.Split(text, "\r\n") {
		if len(l) > 900 {
			long = true
		}
	}
	if !long {
		return text, "8bit"
	}
	var qb strings.Builder
	qw := quotedprintable.NewWriter(&qb)
	qw.Write([]byte(text))
	qw.Close()
	return qb.String(), "quoted-printable"
}

// Mailer works the queue.
type Mailer struct {
	Store   *Store
	Keys    *Keys
	Sender  Sender
	BaseURL string                       // https://learn.signalith.io
	Owner   func(context.Context) string // the owner's address, set on the setup page
	Log     *slog.Logger
	Now     func() time.Time
}

func (m *Mailer) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Run sends queued mail until ctx ends.
func (m *Mailer) Run(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		if _, err := m.Drain(ctx, 20); err != nil && ctx.Err() == nil {
			m.Log.Warn("mail queue", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Drain sends up to max due mails and returns how many went.
func (m *Mailer) Drain(ctx context.Context, max int) (int, error) {
	n := m.now().Unix()
	rows, err := m.Store.db.QueryContext(ctx, `SELECT id, kind, address_id, payload, attempts, created FROM mail_queue WHERE next_try <= ? ORDER BY id LIMIT ?`, n, max)
	if err != nil {
		return 0, err
	}
	type item struct {
		id, addr, created int64
		kind              string
		payload           []byte
		attempts          int
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.kind, &it.addr, &it.payload, &it.attempts, &it.created); err != nil {
			rows.Close()
			return 0, err
		}
		items = append(items, it)
	}
	rows.Close()
	sent := 0
	for _, it := range items {
		msg, err := m.compose(ctx, it.kind, it.addr, it.payload)
		if err == nil {
			err = m.Sender.Send(ctx, msg)
		}
		var perm PermanentError
		owner := it.addr == 0 && it.kind == "owner"
		switch {
		case err == nil:
			sent++
			_, err = m.Store.db.ExecContext(ctx, `DELETE FROM mail_queue WHERE id = ?`, it.id)
			if err == nil {
				err = m.Store.SetState(ctx, "mail_ok_at", []byte(fmt.Sprint(m.now().Unix())))
			}
		case owner:
			// Owner mail (alerts, backups) is never dropped: after a day of
			// quick retries it is tried daily, and the owner page and the
			// digest show how many are waiting (O-04).
			wait := int64(30) << min(it.attempts, 8)
			if it.attempts >= 8 {
				wait = 86400
			}
			m.Log.Warn("owner mail failed; will retry", "in_s", wait, "smtp", smtpCode(err))
			_, err = m.Store.db.ExecContext(ctx, `UPDATE mail_queue SET attempts = attempts + 1, next_try = ? WHERE id = ?`, n+wait, it.id)
		case errors.As(err, &perm) || (it.attempts >= 8 && it.kind != "badge") || it.attempts+1 >= badgeMailTries || errors.Is(err, errGone) || ((it.kind == "verify" || it.kind == "final") && n-it.created > int64(verifyTTL/time.Second)):
			// A learner mail whose link has died is not worth sending.
			m.Log.Warn("mail dropped", "kind", it.kind, "smtp", smtpCode(err))
			sendErr := err
			err = m.Store.Tx(ctx, func(tx *sql.Tx) error {
				if it.addr != 0 && errors.As(sendErr, &perm) {
					tx.Exec(`UPDATE addresses SET refusals = refusals + 1 WHERE id = ?`, it.addr)
				}
				if _, err := tx.Exec(`DELETE FROM mail_queue WHERE id = ?`, it.id); err != nil {
					return err
				}
				// A dropped badge is undone, so the pass can ask again.
				if it.kind == "badge" {
					return badgeMailDropped(tx, m.Keys, m.now(), it.addr, it.payload)
				}
				return nil
			})
		default:
			// A badge is issued once and not kept, so its mail is tried
			// for longer: daily after the first day, badgeMailTries in
			// all, about two weeks.
			wait := int64(30) << min(it.attempts, 8)
			if it.kind == "badge" && it.attempts >= 8 {
				wait = 86400
			}
			m.Log.Warn("mail failed; will retry", "kind", it.kind, "in_s", wait, "smtp", smtpCode(err))
			_, err = m.Store.db.ExecContext(ctx, `UPDATE mail_queue SET attempts = attempts + 1, next_try = ? WHERE id = ?`, n+wait, it.id)
		}
		if err != nil {
			return sent, err
		}
	}
	return sent, nil
}

var errGone = errors.New("learnsvc: the address was deleted")

func (m *Mailer) compose(ctx context.Context, kind string, addrID int64, sealed []byte) (Message, error) {
	raw, err := m.Keys.OpenSecret("mail", sealed)
	if err != nil {
		return Message{}, err
	}
	var p mailPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return Message{}, err
	}
	if kind == "owner" {
		owner := m.Owner(ctx)
		msg := Message{To: owner, Subject: p.Subject, Body: p.Body + ownerFooter(m.BaseURL, p.Pause)}
		if p.File != "" {
			// A backup pruned while the mail waited is sent without it,
			// so the mail is not retried for ever (R-10).
			if b, err := os.ReadFile(p.File); err == nil {
				msg.Attach, msg.AttachName = b, filepath.Base(p.File)
			} else {
				msg.Body = "(The backup file of this mail was replaced by newer backups while the mail waited to be sent, so it is not attached. Use \"Backup now\" on the owner page for a fresh one.)\n\n" + msg.Body
			}
		}
		if owner == "" {
			return Message{}, errors.New("learnsvc: no owner address yet")
		}
		return msg, nil
	}
	var enc, lookup []byte
	var refusals int
	if err := m.Store.db.QueryRowContext(ctx, `SELECT enc, lookup, refusals FROM addresses WHERE id = ?`, addrID).Scan(&enc, &lookup, &refusals); err != nil {
		return Message{}, errGone
	}
	if refusals >= 3 {
		return Message{}, PermanentError{errors.New("address refused three times")}
	}
	to, err := m.Keys.OpenEmail(enc, lookup)
	if err != nil {
		return Message{}, err
	}
	typedAt := "/start/"
	if kind == "final" || kind == "badge" || kind == "badge-again" {
		typedAt = "/final/"
	}
	leave := "\n\n--\nYou get this because this address was typed at " + m.BaseURL + typedAt + ".\n" +
		"Delete my data: " + m.BaseURL + "/leave/#delete=" + p.Delete + "\n" +
		"Never email me again: " + m.BaseURL + "/leave/#never=" + p.Never + "\n" +
		"These two links work for 30 days. After that, ask for a new one at " + m.BaseURL + "/leave/\n" +
		"Privacy: https://signalith.io/docs/privacy/#signalith-fundamentals\n"
	switch kind {
	case "verify":
		return Message{To: to, Subject: "Confirm your email to start Signalith Fundamentals",
			Body: "Open this link and press Confirm to start the free Signalith Fundamentals course:\n\n" +
				m.BaseURL + "/verify/#t=" + p.Verify + "\n\n" +
				"The link works once and for 30 minutes. If you did not ask for it, ignore this mail: nothing happens, and the address is deleted after a day." + leave}, nil
	case "final":
		return Message{To: to, Subject: "Your link to the Signalith Fundamentals final",
			Body: "Open this link to start or continue the Signalith Fundamentals final exam:\n\n" +
				m.BaseURL + "/final/#t=" + p.Verify + "\n\n" +
				"The link works once and for 30 minutes. It opens the final in that browser tab for up to 8 hours; if the tab is closed or reloaded, ask for a new link on the final page, and your attempt carries on. If you did not ask for it, ignore this mail: nothing happens." + leave}, nil
	case "badge":
		if p.Badge == "" {
			return Message{}, PermanentError{errors.New("badge mail without a badge")}
		}
		return Message{To: to, Subject: "Your Signalith Fundamentals completion badge",
			Body: "You passed the Signalith Fundamentals final. Here is your completion badge:\n\n" +
				BadgeLinkBase + p.Badge + "\n\n" +
				"The same badge is attached as badge.jws. Anyone can check it on the page the link opens; nothing is sent to us but its fingerprint.\n\n" +
				"We do not keep the name you typed, so keep this mail: it is your copy of the badge. If you lose it, the final page can mail the same badge again when you type the name exactly as it is on the badge. " +
				"The badge says that an attempt tied to this address passed. It is a completion badge, not a certification of identity." + leave,
			Attach: []byte(p.Badge), AttachName: "badge.jws", AttachType: "application/jose"}, nil
	case "badge-again":
		if p.Badge == "" {
			return Message{}, PermanentError{errors.New("badge mail without a badge")}
		}
		return Message{To: to, Subject: "Your Signalith Fundamentals completion badge, again",
			Body: "You asked on the final page for your completion badge again. Here it is, the same badge as before:\n\n" +
				BadgeLinkBase + p.Badge + "\n\n" +
				"The same badge is attached as badge.jws. Anyone can check it on the page the link opens; nothing is sent to us but its fingerprint.\n\n" +
				"If you did not ask for this, someone opened a link we mailed to this address; nothing else was changed." + leave,
			Attach: []byte(p.Badge), AttachName: "badge.jws", AttachType: "application/jose"}, nil
	case "leave":
		return Message{To: to, Subject: "Your Signalith Fundamentals data",
			Body: "Someone asked for a link to delete the data Signalith Fundamentals keeps about this address. Use the links below and press Confirm. If it was not you, ignore this mail." + leave}, nil
	}
	return Message{}, PermanentError{fmt.Errorf("unknown mail kind %q", kind)}
}

func ownerFooter(base, pause string) string {
	if pause == "" {
		return ""
	}
	return "\n\n--\nPause new sign-ups (this link can only pause): " + base + "/owner/pause/#t=" + pause + "\n"
}

// smtpCode is all that is logged about a send failure: a mail server's
// reply text can quote the recipient's address (P-08).
func smtpCode(err error) string {
	if err == nil {
		return ""
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		return strconv.Itoa(te.Code)
	}
	if errors.Is(err, errGone) {
		return "gone"
	}
	return "no reply"
}
