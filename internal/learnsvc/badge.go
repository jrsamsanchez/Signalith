// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// The badge (design section 6; build spec "Badge").
const (
	BadgeCourse        = "signalith-fundamentals"
	BadgeCourseVersion = "1"
	BadgeLinkBase      = "https://signalith.io/learn/badge/#"
	badgePayloadMax    = 2048
	badgeKeyFileMax    = 256
)

// BadgeKey is the Ed25519 key that signs badges (D4). It lives in its own
// file in the service's state folder, mode 0600, made by the service with
// O_EXCL the first time it is needed. It is not one of the credentials, is
// not in the database, and is never put in a backup: a lost server makes
// a new key, and the issued list keeps the old badges checkable.
type BadgeKey struct {
	Path string

	mu      sync.Mutex
	priv    ed25519.PrivateKey
	created int64
}

// BadgeKeyInfo is the public half, as the owner copies it into the
// site's keys file.
type BadgeKeyInfo struct {
	Kid         string `json:"kid"`
	X           string `json:"x"`
	NotBefore   int64  `json:"not_before"`
	Fingerprint string `json:"sha256"`
}

// errNoBadgeKey means the key has not been made yet.
var errNoBadgeKey = errors.New("learnsvc: no badge key yet")

// load reads the key file if it exists. It refuses a file that is not a
// plain file, is readable by anyone but the service, or is malformed. The
// file is opened without following a link and checked on the open file
// itself, so it cannot be swapped between the check and the read (FB-13).
func (b *BadgeKey) load() error {
	if b.priv != nil {
		return nil
	}
	if b.Path == "" {
		return errors.New("learnsvc: no badge key path")
	}
	f, err := os.OpenFile(b.Path, os.O_RDONLY|keyOpenFlags, 0)
	if errors.Is(err, os.ErrNotExist) {
		return errNoBadgeKey
	}
	if err != nil {
		return fmt.Errorf("learnsvc: %s must be a plain file of mode 0600: %w", b.Path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&keyModeMask != 0 || fi.Size() > badgeKeyFileMax {
		return fmt.Errorf("learnsvc: %s must be a plain file of mode 0600", b.Path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, badgeKeyFileMax+1))
	if err != nil {
		return err
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return fmt.Errorf("learnsvc: %s is malformed", b.Path)
	}
	seed, err := hex.DecodeString(fields[0])
	created, cerr := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || len(seed) != ed25519.SeedSize || cerr != nil || created <= 0 {
		return fmt.Errorf("learnsvc: %s is malformed", b.Path)
	}
	b.priv, b.created = ed25519.NewKeyFromSeed(seed), created
	return nil
}

// Info returns the public key, or errNoBadgeKey before it is made.
func (b *BadgeKey) Info() (BadgeKeyInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.load(); err != nil {
		return BadgeKeyInfo{}, err
	}
	return b.info(), nil
}

func (b *BadgeKey) info() BadgeKeyInfo {
	pub := b.priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	return BadgeKeyInfo{Kid: hex.EncodeToString(sum[:8]), X: b64(pub), NotBefore: b.created, Fingerprint: hex.EncodeToString(sum[:])}
}

// Ensure loads the key, making it first if there is none. made is true
// only for the call that made it.
func (b *BadgeKey) Ensure(now time.Time) (info BadgeKeyInfo, made bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	err = b.load()
	if errors.Is(err, errNoBadgeKey) {
		seed := make([]byte, ed25519.SeedSize)
		if _, rerr := rand.Read(seed); rerr != nil {
			return info, false, rerr
		}
		fh, oerr := os.OpenFile(b.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if oerr != nil {
			return info, false, oerr
		}
		_, werr := fmt.Fprintf(fh, "%s %d\n", hex.EncodeToString(seed), now.Unix())
		if serr := fh.Sync(); werr == nil {
			werr = serr
		}
		if cerr := fh.Close(); werr == nil {
			werr = cerr
		}
		// The new name is made durable too: the directory is synced, so a
		// crash cannot leave a key that signed badges but is gone (FB-13).
		if werr == nil {
			werr = syncDir(filepath.Dir(b.Path))
		}
		if werr != nil {
			os.Remove(b.Path)
			return info, false, werr
		}
		made = true
		err = b.load()
	}
	if err != nil {
		return info, false, err
	}
	return b.info(), made, nil
}

// sign makes the compact JWS of a payload.
func (b *BadgeKey) sign(payload []byte) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.load(); err != nil {
		return "", err
	}
	head := `{"alg":"EdDSA","kid":"` + b.info().Kid + `","typ":"JWT"}`
	in := base64.RawURLEncoding.EncodeToString([]byte(head)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(b.priv, []byte(in))), nil
}

// badgePayload is the signed payload: these keys, in this order, no others.
type badgePayload struct {
	BadgeID       string `json:"badge_id"`
	Course        string `json:"course"`
	CourseVersion string `json:"course_version"`
	Iat           int64  `json:"iat"`
	Name          string `json:"name"`
	Statement     string `json:"statement"`
}

// makeBadgePayload builds the payload for a clean name, with a new random
// badge id. It returns the id too, which the attempt keeps sealed so the
// same badge can be rebuilt for a reissue.
func makeBadgePayload(name string, now time.Time) ([]byte, []byte, error) {
	id := make([]byte, badgeIDSize)
	if _, err := rand.Read(id); err != nil {
		return nil, nil, err
	}
	p, err := buildBadgePayload(id, name, now.Unix())
	return p, id, err
}

// badgeIDSize is the random badge id's length in bytes (128 bits).
const badgeIDSize = 16

// buildBadgePayload is the payload for a badge id, a clean name and an
// issue time. The same three always give the same bytes, so a reissue
// with the name typed exactly as before gives the same badge (design
// section 6).
func buildBadgePayload(id []byte, name string, iat int64) ([]byte, error) {
	if len(id) != badgeIDSize {
		return nil, errors.New("learnsvc: a badge id is 16 bytes")
	}
	at := time.Unix(iat, 0).UTC()
	p := badgePayload{
		BadgeID: b64(id), Course: BadgeCourse, CourseVersion: BadgeCourseVersion, Iat: iat, Name: name,
		Statement: "The holder states their name is " + name + ". An attempt of the Signalith Fundamentals final, tied to a verified email address, passed on " +
			at.Format("2006-01-02") + ". This is a completion badge, not a certification of identity.",
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(out) > badgePayloadMax {
		return nil, errors.New("learnsvc: badge payload too large")
	}
	return out, nil
}

// BadgeHash is the issued list's entry for a payload: lowercase hex
// SHA-256 of the decoded payload bytes.
func BadgeHash(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// validHashHex reports whether s is 64 lowercase hex characters.
func validHashHex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// nameError is a refused name; its text is shown to the learner.
type nameError string

func (e nameError) Error() string { return string(e) }
func (nameError) Showable()       {}

// maxMarksPerLetter is how many combining marks one letter may carry.
const maxMarksPerLetter = 3

// The words a name may not have, as a whole word or a confusable of one,
// because they claim to speak for the project or a vendor.
//
// The words after "www" are refused when a badge is issued only (WEB-03):
// they read as a claim about the holder ("Certified", "Lead Instructor").
// The badge page's own check (site/assets/learn-badge.js) keeps the
// shorter list, so badges issued before stay valid.
var denyWords = []string{"signalith", "anthropic", "admin", "administrator", "official", "support", "staff", "moderator", "verified", "http", "https", "www"}

// claimWords are refused when a new badge is issued (CleanBadgeName),
// not when one is mailed again (WEB-03).
var claimWords = []string{"certified", "certification", "certificate", "accredited", "endorsed", "instructor", "examiner",
	"maintainer", "ceo", "cto"}

// nameTitles are the short words a name may end with a dot (as "Jr."), as
// may a single letter (an initial); any other dot could end one sentence
// and start a claim after it (WEB-03).
var nameTitles = map[string]bool{"jr": true, "sr": true, "st": true, "dr": true, "mr": true, "mrs": true, "ms": true, "mx": true,
	"ma": true, "prof": true, "wm": true, "esq": true, "ph": true, "mme": true, "mlle": true, "sra": true, "srta": true}

// maxNameWords caps the words of a name: long enough for the longest
// usual full names, too short to carry a sentence after one.
const maxNameWords = 8

var denySkeletons, claimSkeletons = skeletons(denyWords), skeletons(claimWords)

func skeletons(words []string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words {
		m[skeleton(w)] = true
	}
	return m
}

// scriptGroups are the scripts that are written together in one name and
// count as one: Japanese and Korean mix Han with their own scripts (as in
// Unicode TS 39's restriction levels).
var scriptGroups = [][]string{{"Han", "Hiragana", "Katakana"}, {"Han", "Hangul"}, {"Han", "Bopomofo"}}

// CleanBadgeName checks a name for the badge (build spec, design section
// 6) and returns it as it will be signed: NFKC, single spaces. Every
// refusal says why, in plain words.
func CleanBadgeName(raw string) (string, error) { return cleanBadgeName(raw, true) }

// cleanBadgeName is CleanBadgeName; with issuing false it applies only
// the rules badges were issued under before WEB-03, so a badge issued
// then can still be mailed again under the name it carries.
func cleanBadgeName(raw string, issuing bool) (string, error) {
	if len(raw) > 512 {
		return "", nameError("That name is too long: at most 64 characters.")
	}
	// Invisible and direction-changing characters are refused before
	// anything else: they can make a name read differently than it is.
	for _, r := range raw {
		switch {
		case r == unicode.ReplacementChar:
			return "", nameError("That name has a character that could not be read.")
		case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Cc, r) && r != ' ', unicode.Is(unicode.Co, r), unicode.Is(unicode.Cs, r),
			r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF, r == 0x034F, r == 0x115F, r == 0x1160, r == 0x3164, r == 0xFFA0, r == 0x2800:
			return "", nameError("That name has an invisible or direction-changing character. Type it again by hand.")
		}
	}
	// Phones turn ' into a typographic apostrophe; both mean the same.
	s := strings.NewReplacer("’", "'", "ʼ", "'").Replace(raw)
	s = norm.NFKC.String(s)
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == ' ' }), " ")
	n := 0
	letters := 0
	marks := 0 // combining marks on the current letter
	for _, r := range s {
		n++
		if !unicode.Is(unicode.M, r) {
			marks = 0
		}
		switch {
		case unicode.IsLetter(r):
			letters++
		case unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r):
			// Stacked marks can draw over the lines around a name; no
			// script needs more than a few on one letter (FB-09).
			if marks++; marks > maxMarksPerLetter {
				return "", nameError("A letter of a name has at most 3 accents or other marks.")
			}
		case r == ' ' || r == '.' || r == '\'' || r == '-':
		case unicode.IsDigit(r) || unicode.IsNumber(r):
			return "", nameError("A name has no digits.")
		case r == '@' || r == '/' || r == ':':
			return "", nameError("A name cannot be an address or a link.")
		default:
			return "", nameError(fmt.Sprintf("A name has only letters, spaces and . ' - (not %q).", r))
		}
	}
	if n < 2 || n > 64 {
		return "", nameError("A name has 2 to 64 characters.")
	}
	if letters == 0 {
		return "", nameError("A name needs letters.")
	}
	if r, _ := utf8First(s); unicode.Is(unicode.M, r) {
		return "", nameError("A name cannot start with a combining mark.")
	}
	if err := checkScripts(s); err != nil {
		return "", err
	}
	if looksLikeDomain(s) {
		return "", nameError("A name cannot be an address or a link.")
	}
	words := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '.' || r == '\'' || r == '-' })
	for _, w := range append(words, strings.Join(words, "")) {
		if denySkeletons[skeleton(w)] || issuing && claimSkeletons[skeleton(w)] {
			return "", nameError("A name cannot claim to speak for the project or a vendor (such as \"Signalith\", \"admin\" or \"official\"), or a title or rank (such as \"Certified\" or \"Instructor\").")
		}
	}
	if issuing {
		if err := checkNameShape(s); err != nil {
			return "", err
		}
	}
	return s, nil
}

// checkNameShape refuses a name that reads as more than a name (WEB-03):
// a dot only after an initial or a short title, a hyphen only between
// letters, and at most maxNameWords words.
func checkNameShape(s string) error {
	if len(strings.Fields(s)) > maxNameWords {
		return nameError(fmt.Sprintf("A name has at most %d words.", maxNameWords))
	}
	rs := []rune(s)
	for i, r := range rs {
		switch r {
		case '-':
			if i == 0 || i == len(rs)-1 || !unicode.IsLetter(rs[i-1]) && !unicode.Is(unicode.M, rs[i-1]) || !unicode.IsLetter(rs[i+1]) {
				return nameError("A hyphen joins two parts of a name, as in Anne-Marie.")
			}
		case '.':
			j := i
			for j > 0 && (unicode.IsLetter(rs[j-1]) || unicode.Is(unicode.M, rs[j-1])) {
				j--
			}
			word := strings.ToLower(string(rs[j:i]))
			if word == "" || (!nameTitles[word] && countLetters(word) != 1) {
				return nameError("A dot may follow only an initial or a short title, as in J. R. Smith or Jr.")
			}
		}
	}
	return nil
}

func countLetters(s string) int {
	n := 0
	for _, r := range s {
		if unicode.IsLetter(r) {
			n++
		}
	}
	return n
}

func utf8First(s string) (rune, bool) {
	for _, r := range s {
		return r, true
	}
	return 0, false
}

// scriptOf names the script of a rune, or "" for Common and Inherited.
func scriptOf(r rune) string {
	if unicode.Is(unicode.Common, r) || unicode.Is(unicode.Inherited, r) {
		return ""
	}
	for name, t := range unicode.Scripts {
		if unicode.Is(t, r) {
			return name
		}
	}
	return "?"
}

// checkScripts allows Latin plus at most one other script (or one of the
// script groups) in the whole name, and one script (or group) per word,
// so a look-alike letter cannot hide inside a Latin word.
func checkScripts(s string) error {
	fits := func(set map[string]bool) bool {
		if len(set) <= 1 {
			return true
		}
		for _, g := range scriptGroups {
			in := 0
			for sc := range set {
				for _, m := range g {
					if sc == m {
						in++
					}
				}
			}
			if in == len(set) {
				return true
			}
		}
		return false
	}
	other := map[string]bool{}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '-' || r == '.' || r == '\'' }) {
		ws := map[string]bool{}
		for _, r := range w {
			if sc := scriptOf(r); sc != "" {
				if sc == "?" {
					return nameError("That name has a character from an unknown script.")
				}
				ws[sc] = true
				if sc != "Latin" {
					other[sc] = true
				}
			}
		}
		if !fits(ws) {
			return nameError("Each word of a name is written in one script.")
		}
	}
	if !fits(other) {
		return nameError("A name uses Latin letters and at most one other script.")
	}
	return nil
}

// looksLikeDomain finds a dot between two runs of two or more letters, as
// in example.com, while J.R.R. Tolkien stays a name.
func looksLikeDomain(s string) bool {
	rs := []rune(s)
	for i, r := range rs {
		if r != '.' {
			continue
		}
		before, after := 0, 0
		for j := i - 1; j >= 0 && (unicode.IsLetter(rs[j]) || unicode.Is(unicode.M, rs[j])); j-- {
			before++
		}
		for j := i + 1; j < len(rs) && (unicode.IsLetter(rs[j]) || unicode.Is(unicode.M, rs[j])); j++ {
			after++
		}
		if before >= 2 && after >= 2 {
			return true
		}
	}
	return false
}

// confusable maps letters that look like a Latin letter to it: Cyrillic,
// Greek and other look-alikes, and the Latin letters that look like each
// other (i, l and I).
var confusable = map[rune]string{
	'а': "a", 'ɑ': "a", 'α': "a", 'в': "b", 'ь': "b", 'β': "b", 'с': "c", 'ϲ': "c", 'ⅽ': "c", 'ԁ': "d", 'ⅾ': "d",
	'е': "e", 'ё': "e", 'ε': "e", 'є': "e", 'ғ': "f", 'ɡ': "g", 'һ': "h", 'н': "h", 'η': "n",
	'і': "l", 'ї': "l", 'ı': "l", 'ɩ': "l", 'ι': "l", 'ӏ': "l", 'ǀ': "l", 'i': "l", 'ј': "j", 'ϳ': "j",
	'к': "k", 'κ': "k", 'ł': "l", 'ⅼ': "l", 'м': "m", 'ⅿ': "m", 'п': "n",
	'о': "o", 'ο': "o", 'σ': "o", 'օ': "o", 'ø': "o", 'р': "p", 'ρ': "p", 'ԛ': "q", 'г': "r",
	'ѕ': "s", 'ꜱ': "s", 'т': "t", 'τ': "t", 'υ': "u", 'ս': "u", 'ц': "u", 'ν': "v", 'ѵ': "v", 'ⅴ': "v",
	'ԝ': "w", 'ѡ': "w", 'ω': "w", 'х': "x", 'χ': "x", 'ⅹ': "x", 'у': "y", 'γ': "y", 'ү': "y", 'ʐ': "z", 'ᴢ': "z",
	'đ': "d", 'ħ': "h", 'ŧ': "t", 'ƚ': "l", 'ɫ': "l",
}

var folder = cases.Fold()

// skeleton is a simple confusable skeleton: case folded, marks dropped,
// look-alike letters mapped to one Latin letter, and "rn" and "vv" read
// as "m" and "w".
func skeleton(w string) string {
	w = folder.String(norm.NFKC.String(w))
	var b strings.Builder
	for _, r := range norm.NFD.String(w) {
		if unicode.Is(unicode.M, r) {
			continue
		}
		if m, ok := confusable[r]; ok {
			b.WriteString(m)
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	out = strings.ReplaceAll(out, "rn", "m")
	out = strings.ReplaceAll(out, "vv", "w")
	return out
}
