// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/archivecrypt"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/retention"
	"github.com/jrsamsanchez/signalith/internal/secrets"
	"github.com/jrsamsanchez/signalith/internal/shared"
)

// TestArchiveEncryption checks that archives are encrypted with the
// master key and the cluster key, that another server of the cluster
// reads them with the cluster key alone, and that archives written
// before encryption still read.
func TestArchiveEncryption(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", filepath.Join(dir, "state"))
	c := config.Default()
	if !c.ArchiveEncryption() {
		t.Fatal("archive encryption is off by default")
	}
	ck, err := shared.NewClusterKey()
	if err != nil {
		t.Fatal(err)
	}
	cluster := func() *secrets.Key { return ck.SecretsKey() }
	mem := retention.NewMemory()
	write := func(a *retention.Archive, index string) retention.Manifest {
		t.Helper()
		mem.AddIndex(index, 1, retention.Doc{ID: "a", Source: []byte(`{"user":"alice"}`)}, retention.Doc{ID: "b", Source: []byte(`{"user":"bob"}`)})
		m, err := a.Write(context.Background(), mem, retention.Source{Index: index, Category: "endpoint", Day: index[len(index)-10:]}, 2)
		if err != nil {
			t.Fatal(err)
		}
		return *m
	}
	read := func(a *retention.Archive, m retention.Manifest) error {
		n := 0
		err := a.Read(m, func(retention.Doc) error { n++; return nil })
		if err == nil && n != 2 {
			t.Errorf("%s: read %d documents", m.ID, n)
		}
		return err
	}
	folder := filepath.Join(dir, "archive")

	plain := write(&retention.Archive{Dir: folder}, "signalith-endpoint-2026.07.01")
	a := &retention.Archive{Dir: folder}
	archiveCrypto(a, c, cluster)
	m := write(a, "signalith-endpoint-2026.07.02")
	if m.Encryption != archivecrypt.Scheme || strings.Count(m.KID, ",") != 1 {
		t.Errorf("manifest encryption %q kid %q", m.Encryption, m.KID)
	}
	if b, _ := os.ReadFile(filepath.Join(folder, m.File)); !strings.HasPrefix(string(b), "SGLARC1\n") || strings.Contains(string(b), "alice") {
		t.Error("the archive file is not encrypted")
	}
	if err := read(a, m); err != nil {
		t.Errorf("%s: %v", m.ID, err)
	}
	// A plain archive no key authenticates (written before encryption,
	// and before manifests had MACs) needs the override while archives
	// are encrypted (CRYPTO-01).
	if len(plain.MAC) != 0 {
		t.Fatalf("an archive written without keys has MACs %q", plain.MAC)
	}
	if err := read(a, plain); !errors.Is(err, retention.ErrUnauthenticated) {
		t.Errorf("a plain archive no key authenticates: %v", err)
	}
	over := config.Default()
	over.Retention.AllowUnauthenticatedArchives = true
	ao := &retention.Archive{Dir: folder}
	archiveCrypto(ao, over, cluster)
	if err := read(ao, plain); err != nil {
		t.Errorf("with retention.allow_unauthenticated_archives: %v", err)
	}

	// decrypt gives the plain gzip, as written before encryption.
	var out bytes.Buffer
	if err := archiveDecrypt(a, m, &out); err != nil {
		t.Fatal(err)
	}
	if zr, err := gzip.NewReader(&out); err != nil {
		t.Errorf("decrypt: %v", err)
	} else if b, _ := io.ReadAll(zr); !strings.Contains(string(b), "alice") {
		t.Errorf("decrypt: %q", b)
	}

	// Another server: its own master key, the same cluster key.
	t.Setenv("SIGNALITH_STATE_DIR", filepath.Join(dir, "other"))
	other := &retention.Archive{Dir: folder}
	archiveCrypto(other, config.Default(), cluster)
	if err := read(other, m); err != nil {
		t.Errorf("another server of the cluster: %v", err)
	}
	// A server with neither key.
	stranger := &retention.Archive{Dir: folder}
	archiveCrypto(stranger, config.Default(), nil)
	if err := read(stranger, m); err == nil || !strings.Contains(err.Error(), "no key") {
		t.Errorf("a server without the keys: %v", err)
	}

	// Turned off: new archives are plain, encrypted ones still read.
	t.Setenv("SIGNALITH_STATE_DIR", filepath.Join(dir, "state"))
	off := config.Default()
	no := false
	off.Retention.EncryptArchives = &no
	b := &retention.Archive{Dir: folder}
	archiveCrypto(b, off, nil)
	p := write(b, "signalith-endpoint-2026.07.03")
	if p.Encryption != "" || len(p.MAC) != 1 {
		t.Errorf("encryption off: %q, MACs %q", p.Encryption, p.MAC)
	}
	// Its manifest is authenticated, so it reads once encryption is on.
	if err := read(a, p); err != nil {
		t.Errorf("a plain archive with a MAC, encryption on: %v", err)
	}
	if err := read(b, m); err != nil {
		t.Errorf("encryption off, reading an encrypted archive: %v", err)
	}
}

// TestArchiveManifestForgery checks that an encrypted archive cannot be
// swapped for a plain one by rewriting its manifest (CRYPTO-01), and that
// encrypted archives written before manifests had MACs still read.
func TestArchiveManifestForgery(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", filepath.Join(dir, "state"))
	ck, err := shared.NewClusterKey()
	if err != nil {
		t.Fatal(err)
	}
	cluster := func() *secrets.Key { return ck.SecretsKey() }
	folder := filepath.Join(dir, "archive")
	a := &retention.Archive{Dir: folder}
	archiveCrypto(a, config.Default(), cluster)
	mem := retention.NewMemory()
	const index = "signalith-endpoint-2026.07.02"
	mem.AddIndex(index, 1, retention.Doc{ID: "a", Source: []byte(`{"user":"alice"}`)})
	m, err := a.Write(context.Background(), mem, retention.Source{Index: index, Category: "endpoint", Day: "2026-07-02"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.MAC) != 2 {
		t.Fatalf("MACs %q, want one for the master key and one for the cluster key", m.MAC)
	}
	// Another server of the cluster checks the cluster key's MAC.
	t.Setenv("SIGNALITH_STATE_DIR", filepath.Join(dir, "other"))
	other := &retention.Archive{Dir: folder}
	archiveCrypto(other, config.Default(), cluster)
	if err := other.Verify(*m); err != nil {
		t.Errorf("another server of the cluster: %v", err)
	}
	t.Setenv("SIGNALITH_STATE_DIR", filepath.Join(dir, "state"))

	// An encrypted archive whose manifest has no MAC is refused: the
	// file's encryption does not name its day, so it could be another
	// day's archive (CRYPTO-01).
	old := *m
	old.MAC = nil
	if err := a.Verify(old); !errors.Is(err, retention.ErrUnauthenticatedEncrypted) {
		t.Errorf("an encrypted archive without a MAC: %v", err)
	}
	// One written before manifests had MACs reads once an admin trusts it,
	// not because a list of 0.4.2 (format 1, the file's checksum alone)
	// names it.
	manifestFile := filepath.Join(folder, m.ID+".json")
	saved, err := os.ReadFile(manifestFile)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := json.Marshal(old); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(manifestFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	listFile := legacyArchivesFile(config.Default(), folder)
	if err := writeLegacyList(listFile, legacyArchiveList{Format: 1, Dir: folder, Manifests: map[string]string{old.ID: old.SHA256}}); err != nil {
		t.Fatal(err)
	}
	if err := a.Verify(old); !errors.Is(err, retention.ErrUnauthenticatedEncrypted) || !strings.Contains(err.Error(), "trust-legacy") {
		t.Errorf("an encrypted archive from before MACs, on the list 0.4.2 made by itself: %v", err)
	}
	if ids, _ := untrustedLegacyArchives(a, config.Default()); len(ids) != 1 || ids[0] != old.ID {
		t.Errorf("untrusted archives %q", ids)
	}
	log := newLogger(io.Discard)
	var out bytes.Buffer
	if err := trustLegacyArchives(config.Default(), folder, []string{old.ID}, false, false, "", &out, log); err == nil ||
		!strings.Contains(out.String(), index) || !regexpLine(out.String(), old.ID+`\s.*\syes\s+yes\s`) {
		t.Errorf("trust-legacy without -yes: %v\n%s", err, out.String())
	}
	d := printedDigest(t, out.String())
	// A copy of its file under another ID, with a manifest naming another
	// index and day, is not trusted, and neither is the original while the
	// copy is there.
	copied := old
	copied.ID, copied.File, copied.Index, copied.Day = "signalith-endpoint-2026.07.09", "signalith-endpoint-2026.07.09.ndjson.gz", "signalith-endpoint-2026.07.09", "2026-07-09"
	data, err := os.ReadFile(filepath.Join(folder, m.File))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, copied.File), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := json.Marshal(copied); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(filepath.Join(folder, copied.ID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := trustLegacyArchives(config.Default(), folder, nil, true, true, d, &out, log); err == nil || !strings.Contains(out.String(), "Not trusted: "+copied.ID) ||
		!strings.Contains(out.String(), "Not trusted: "+old.ID) {
		t.Errorf("trust-legacy -all with a copied archive: %v\n%s", err, out.String())
	}
	if err := a.Verify(copied); !errors.Is(err, retention.ErrUnauthenticatedEncrypted) {
		t.Errorf("a copied archive: %v", err)
	}
	for _, f := range []string{copied.File, copied.ID + ".json"} {
		if err := os.Remove(filepath.Join(folder, f)); err != nil {
			t.Fatal(err)
		}
	}
	// -yes needs the digest, and the one printed for what was shown.
	if err := trustLegacyArchives(config.Default(), folder, []string{old.ID}, false, true, "", &out, log); err == nil {
		t.Error("trust-legacy -yes without -digest")
	}
	if err := trustLegacyArchives(config.Default(), folder, []string{old.ID}, false, true, strings.Repeat("0", 32), &out, log); err == nil {
		t.Error("trust-legacy -yes with another digest")
	}
	if err := a.Verify(old); !errors.Is(err, retention.ErrUnauthenticatedEncrypted) {
		t.Errorf("after a refused trust-legacy: %v", err)
	}
	out.Reset()
	if err := trustLegacyArchives(config.Default(), folder, []string{old.ID}, false, true, d, &out, log); err != nil {
		t.Fatalf("trust-legacy: %v\n%s", err, out.String())
	}
	if err := a.Verify(old); err != nil {
		t.Errorf("an encrypted archive from before MACs, trusted: %v", err)
	}
	// Once trusted, its manifest cannot name another index or day, even
	// with the same checksum.
	moved := old
	moved.Index, moved.Day = "signalith-endpoint-2026.07.09", "2026-07-09"
	if err := a.Verify(moved); !errors.Is(err, retention.ErrUnauthenticatedEncrypted) {
		t.Errorf("a trusted encrypted manifest naming another day: %v", err)
	}
	// Another archive put in its place (another checksum) is refused, and
	// reads with the override.
	swapped := old
	swapped.SHA256 = strings.Repeat("0", 64)
	if err := a.Verify(swapped); !errors.Is(err, retention.ErrUnauthenticatedEncrypted) {
		t.Errorf("another archive under a listed archive's name: %v", err)
	}
	overEnc := config.Default()
	overEnc.Retention.AllowUnauthenticatedArchives = true
	aoe := &retention.Archive{Dir: folder}
	archiveCrypto(aoe, overEnc, cluster)
	if err := aoe.Verify(swapped); errors.Is(err, retention.ErrUnauthenticatedEncrypted) {
		t.Errorf("with the override: %v", err)
	}
	if err := os.WriteFile(manifestFile, saved, 0o600); err != nil {
		t.Fatal(err)
	}

	// Forge: a plain gzip of other events and a manifest that matches it.
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte(`{"_id":"x","_source":{"user":"mallory"}}` + "\n"))
	zw.Close()
	if err := os.WriteFile(filepath.Join(folder, m.File), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	forged := *m
	forged.Encryption, forged.KID = "", ""
	forged.SHA256, forged.Bytes, forged.Docs = hex.EncodeToString(sum[:]), int64(buf.Len()), 1
	// With the MACs kept, they no longer match: refused, even with the
	// override.
	over := config.Default()
	over.Retention.AllowUnauthenticatedArchives = true
	ao := &retention.Archive{Dir: folder}
	archiveCrypto(ao, over, cluster)
	for _, x := range []*retention.Archive{a, ao} {
		if err := x.Verify(forged); err == nil || !strings.Contains(err.Error(), "changed") {
			t.Errorf("a forged manifest with the old MACs: %v", err)
		}
	}
	// Without MACs it is refused while archives are encrypted.
	forged.MAC = nil
	if err := a.Verify(forged); !errors.Is(err, retention.ErrUnauthenticated) {
		t.Errorf("a forged plain archive without MACs: %v", err)
	}
	// The manifest file, as restore reads it, is refused the same way.
	b, _ := json.Marshal(forged)
	if err := os.WriteFile(filepath.Join(folder, m.ID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := a.Get(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Read(got, func(retention.Doc) error { t.Error("a forged event was read"); return nil }); err == nil {
		t.Error("a forged archive read")
	}
}

// TestArchivePlainManifestAuthenticated checks that, with archive
// encryption off, a plain archive whose manifest has no MAC is refused
// until an admin trusts it with signalith archive trust-legacy (SH-32),
// and that the server never lists plain archives by itself.
func TestArchivePlainManifestAuthenticated(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", filepath.Join(dir, "state"))
	off := config.Default()
	no := false
	off.Retention.EncryptArchives = &no
	folder := filepath.Join(dir, "archive")
	mem := retention.NewMemory()
	write := func(a *retention.Archive, index string) retention.Manifest {
		t.Helper()
		mem.AddIndex(index, 1, retention.Doc{ID: index, Source: []byte(`{"user":"alice"}`)})
		m, err := a.Write(context.Background(), mem, retention.Source{Index: index, Category: "endpoint", Day: index[len(index)-10:]}, 1)
		if err != nil {
			t.Fatal(err)
		}
		return *m
	}
	// Written by a version before manifests had MACs (no keys).
	old := write(&retention.Archive{Dir: folder}, "signalith-endpoint-2026.07.01")
	a := &retention.Archive{Dir: folder}
	archiveCrypto(a, off, nil)
	if err := a.Verify(old); !errors.Is(err, retention.ErrUnauthenticatedPlain) || !strings.Contains(err.Error(), "trust-legacy") {
		t.Errorf("a plain archive without a MAC, not listed: %v", err)
	}
	// New plain archives have a MAC and read.
	p := write(a, "signalith-endpoint-2026.07.02")
	if len(p.MAC) != 1 {
		t.Fatalf("a plain archive's MACs %q", p.MAC)
	}
	if err := a.Verify(p); err != nil {
		t.Errorf("a plain archive with a MAC: %v", err)
	}
	// Stripping its MAC does not make it read.
	stripped := p
	stripped.MAC = nil
	if err := a.Verify(stripped); !errors.Is(err, retention.ErrUnauthenticatedPlain) {
		t.Errorf("a plain archive whose MAC was removed: %v", err)
	}

	// The list an earlier version wrote (format 1) covers encrypted
	// archives only, and one of format 2 listed plain archives unchecked:
	// this version keeps the encrypted ones and lists no plain one.
	file := legacyArchivesFile(off, folder)
	v2 := legacyArchiveList{Format: 2, Dir: folder, Manifests: map[string]string{"signalith-endpoint-2026.06.30": "abc"},
		Plain: map[string]string{old.ID: manifestDigest(old)}}
	b, err := json.Marshal(v2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Verify(old); !errors.Is(err, retention.ErrUnauthenticatedPlain) {
		t.Errorf("a plain archive on a format 2 list: %v", err)
	}
	l, err := readLegacyList(file)
	if err != nil {
		t.Fatal(err)
	}
	if l.Manifests["signalith-endpoint-2026.06.30"] != "abc" || len(l.Plain) != 0 {
		t.Errorf("format 2 list: %+v", l)
	}
	if err := a.Verify(old); !errors.Is(err, retention.ErrUnauthenticatedPlain) {
		t.Errorf("a plain archive from before MACs, before trust-legacy: %v", err)
	}
	ids, err := untrustedLegacyArchives(a, off)
	if err != nil || len(ids) != 1 || ids[0] != old.ID {
		t.Errorf("untrusted archives %q %v", ids, err)
	}

	// trust-legacy without -yes shows it and changes nothing.
	var out bytes.Buffer
	log := newLogger(io.Discard)
	if err := trustLegacyArchives(off, folder, []string{old.ID}, false, false, "", &out, log); err == nil || !strings.Contains(out.String(), old.ID) {
		t.Errorf("trust-legacy without -yes: %v\n%s", err, out.String())
	}
	d := printedDigest(t, out.String())
	if err := a.Verify(old); !errors.Is(err, retention.ErrUnauthenticatedPlain) {
		t.Errorf("after trust-legacy without -yes: %v", err)
	}
	// With -yes it lists it, and leaves an audit line for the server.
	out.Reset()
	if err := trustLegacyArchives(off, folder, []string{old.ID}, false, true, d, &out, log); err != nil {
		t.Fatalf("trust-legacy: %v\n%s", err, out.String())
	}
	if err := a.Verify(old); err != nil {
		t.Errorf("a plain archive from before MACs, trusted: %v", err)
	}
	if l, _ := readLegacyList(file); l.Format != legacyListFormat || l.Manifests["signalith-endpoint-2026.06.30"] != "abc" || len(l.Plain) != 1 || len(l.Encrypted) != 0 {
		t.Errorf("list after trust-legacy: %+v", l)
	}
	inbox, _ := os.ReadDir(filepath.Join(off.StateDir(), auditSpoolDir, auditInboxDir))
	if len(inbox) != 1 {
		t.Errorf("%d audit lines left, want 1", len(inbox))
	}
	if ids, _ := untrustedLegacyArchives(a, off); len(ids) != 0 {
		t.Errorf("untrusted after trust-legacy: %q", ids)
	}
	// A damaged file is not trusted.
	bad := write(&retention.Archive{Dir: folder}, "signalith-endpoint-2026.07.04")
	if err := os.WriteFile(filepath.Join(folder, bad.File), bytes.Repeat([]byte{0}, int(bad.Bytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := trustLegacyArchives(off, folder, nil, true, false, "", &out, log); err == nil || !strings.Contains(out.String(), "Not trusted: "+bad.ID) {
		t.Errorf("trust-legacy -all of a damaged archive: %v\n%s", err, out.String())
	}
	if err := os.Remove(filepath.Join(folder, bad.File)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(folder, bad.ID+".json")); err != nil {
		t.Fatal(err)
	}
	// A listed manifest that names another day is refused.
	moved := old
	moved.Day = "2026-01-01"
	if err := a.Verify(moved); !errors.Is(err, retention.ErrUnauthenticatedPlain) {
		t.Errorf("a listed plain manifest naming another day: %v", err)
	}
	// A plain archive without a MAC added later is refused until trusted.
	late := write(&retention.Archive{Dir: folder}, "signalith-endpoint-2026.07.03")
	if err := a.Verify(late); !errors.Is(err, retention.ErrUnauthenticatedPlain) {
		t.Errorf("a plain archive without a MAC added after the upgrade: %v", err)
	}
	// The override reads it.
	over := *off
	over.Retention.AllowUnauthenticatedArchives = true
	ao := &retention.Archive{Dir: folder}
	archiveCrypto(ao, &over, nil)
	if err := ao.Verify(late); err != nil {
		t.Errorf("with the override: %v", err)
	}
	// With encryption on, listed plain archives still need a MAC, and
	// trust-legacy does not list plain ones.
	on := &retention.Archive{Dir: folder}
	archiveCrypto(on, config.Default(), nil)
	if err := on.Verify(old); !errors.Is(err, retention.ErrUnauthenticated) {
		t.Errorf("a listed plain archive, encryption on: %v", err)
	}
	out.Reset()
	if err := trustLegacyArchives(config.Default(), folder, []string{late.ID}, false, false, "", &out, log); err == nil || !strings.Contains(out.String(), "archives are encrypted here") {
		t.Errorf("trust-legacy of a plain archive, encryption on: %v\n%s", err, out.String())
	}
	// No keys: nothing reads unchecked.
	if err := (&retention.Archive{Dir: folder}).Verify(old); !errors.Is(err, retention.ErrNoManifestKeys) {
		t.Errorf("an archive read without keys: %v", err)
	}
}

// printedDigest is the digest a trust-legacy run without -yes printed.
func printedDigest(t *testing.T, out string) string {
	t.Helper()
	_, d, ok := strings.Cut(out, "Digest of these manifests: ")
	if !ok {
		t.Fatalf("no digest printed:\n%s", out)
	}
	d, _, _ = strings.Cut(d, "\n")
	return d
}

// regexpLine reports whether a line of out matches expr.
func regexpLine(out, expr string) bool {
	re := regexp.MustCompile(expr)
	for line := range strings.Lines(out) {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

// TestTrustLegacyDryRunWritesNothing checks that trust-legacy without
// -yes leaves no list in the state folder, so a dry run as root cannot
// leave one the server's account cannot read (S2).
func TestTrustLegacyDryRunWritesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", filepath.Join(dir, "state"))
	off := config.Default()
	no := false
	off.Retention.EncryptArchives = &no
	folder := filepath.Join(dir, "archive")
	mem := retention.NewMemory()
	const index = "signalith-endpoint-2026.07.01"
	mem.AddIndex(index, 1, retention.Doc{ID: "a", Source: []byte(`{"user":"alice"}`)})
	m, err := (&retention.Archive{Dir: folder}).Write(context.Background(), mem, retention.Source{Index: index, Category: "endpoint", Day: "2026-07-01"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := trustLegacyArchives(off, folder, nil, true, false, "", &out, newLogger(io.Discard)); err == nil || !strings.Contains(out.String(), m.ID) {
		t.Fatalf("dry run: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(legacyArchivesFile(off, folder)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the dry run left a list: %v", err)
	}
}
