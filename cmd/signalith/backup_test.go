// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/cluster"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/oslocal"
	"github.com/jrsamsanchez/signalith/internal/snapshots"
)

// backupInstall makes an install in a new folder: signalith.yaml with
// its folders next to it, and a state folder of its own, as the systemd
// unit and Docker give one. It returns the config file.
func backupInstall(t *testing.T, files map[string]string) string {
	t.Helper()
	top := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", filepath.Join(top, "state"))
	for _, v := range []string{"SIGNALITH_LOOKUPS_DIR", "SIGNALITH_DETECTIONS_DIR", "SIGNALITH_DASHBOARDS_DIR", "SIGNALITH_ARCHIVE_DIR", "SIGNALITH_SETTINGS_FILE"} {
		t.Setenv(v, "")
	}
	cfg := filepath.Join(top, "etc", "signalith.yaml")
	files["etc/signalith.yaml"] = "lookups:\n  dir: ../data/lookups\ndetections:\n  dir: ../data/detections\ndashboards:\n  dir: ../data/dashboards\n"
	for name, body := range files {
		p := filepath.Join(top, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

func loadForBackup(t *testing.T, path string) *config.Config {
	t.Helper()
	c, err := config.LoadUnchecked(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func zipEntries(t *testing.T, name string) map[string]string {
	t.Helper()
	zr, err := zip.OpenReader(name)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	out := map[string]string{}
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		r.Close()
		out[f.Name] = string(b)
	}
	return out
}

func TestBackupAndRestore(t *testing.T) {
	src := backupInstall(t, map[string]string{
		"state/keys/master.key":      "the key",
		"state/keys/cluster-abc.key": "sealed cluster key",
		"state/tls/ca.pem":           "ca",
		"state/node.id":              `{"node_id":"n_1","name":"siem-a"}`,
		"state/cluster/lock":         "",
		"state/last-backup.json":     `{"at":"2026-01-02T03:04:05Z","file":"old.zip"}`,
		"data/lookups/users.json":    "[]",
		"data/lookups/settings.yaml": "retention:\n  days: 30\n",
		"data/lookups/assets.csv":    "host\nweb-01\n",
		"data/detections/mine.yml":   "id: mine\n",
		"data/dashboards/soc.json":   "{}",
		"data/archive/day.ndjson.gz": "events",
	})
	c := loadForBackup(t, src)
	zipFile := filepath.Join(t.TempDir(), "b.zip")
	m, err := writeBackup(zipFile, c, false, false, "")
	if err != nil {
		t.Fatal(err)
	}
	got := zipEntries(t, zipFile)
	for _, want := range []string{"config/signalith.yaml", "state/keys/master.key", "state/keys/cluster-abc.key", "state/tls/ca.pem", "state/node.id",
		"settings/settings.yaml", "users/users.json", "lookups/assets.csv", "detections/mine.yml", "dashboards/soc.json", manifestName} {
		if _, ok := got[want]; !ok {
			t.Errorf("backup has no %s; it has %v", want, keys(got))
		}
	}
	for _, not := range []string{"state/cluster/lock", "state/last-backup.json", "state/signalith-backup.zip", "lookups/settings.yaml", "lookups/users.json", "archive/day.ndjson.gz"} {
		if _, ok := got[not]; ok {
			t.Errorf("backup has %s", not)
		}
	}
	if m.Files != len(got)-1 {
		t.Errorf("manifest counts %d files, the zip has %d", m.Files, len(got)-1)
	}
	// It never overwrites a file.
	if _, err := writeBackup(zipFile, c, false, false, ""); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("second backup to the same file: %v", err)
	}

	// Restore on another install, laid out the same way, replaces its
	// own files with the backup's and sets the others aside.
	dst := backupInstall(t, map[string]string{
		"state/keys/master.key":      "a new key",
		"state/keys/cluster-new.key": "sealed with the new key",
		"data/lookups/users.json":    `[{"name":"new"}]`,
		"data/lookups/extra.csv":     "set aside",
		"data/archive/new-day.gz":    "kept",
		"state/last-backup.json":     `{"at":"2026-01-02T03:04:05Z","file":"this-install.zip"}`,
	})
	dc := loadForBackup(t, dst)
	if err := restoreBackup(zipFile, "", dc, true, os.Stdin, io.Discard); err != nil {
		t.Fatal(err)
	}
	top := filepath.Dir(filepath.Dir(dst))
	for name, want := range map[string]string{
		"state/keys/master.key":      "the key",
		"state/node.id":              `{"node_id":"n_1","name":"siem-a"}`,
		"data/lookups/users.json":    "[]",
		"data/lookups/settings.yaml": "retention:\n  days: 30\n",
		"data/archive/new-day.gz":    "kept",
		"state/last-backup.json":     `{"at":"2026-01-02T03:04:05Z","file":"this-install.zip"}`,
		"data/detections/mine.yml":   "id: mine\n",
		"etc/signalith.yaml":         got["config/signalith.yaml"],
	} {
		b, err := os.ReadFile(filepath.Join(top, filepath.FromSlash(name)))
		if err != nil || string(b) != want {
			t.Errorf("%s = %q, %v; want %q", name, b, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(top, "data", "archive", "day.ndjson.gz")); err == nil {
		t.Error("restore wrote an archived day that was not backed up")
	}
	aside, _ := filepath.Glob(filepath.Join(top, "state", setAsidePrefix+"*"))
	if len(aside) != 1 {
		t.Fatalf("set aside in %v", aside)
	}
	for _, name := range []string{"state/keys/cluster-new.key", "lookups/extra.csv"} {
		if _, err := os.Stat(filepath.Join(aside[0], filepath.FromSlash(name))); err != nil {
			t.Errorf("%s was not set aside: %v", name, err)
		}
	}
	for _, name := range []string{"state/keys/cluster-new.key", "data/lookups/extra.csv"} {
		if _, err := os.Stat(filepath.Join(top, filepath.FromSlash(name))); err == nil {
			t.Errorf("%s is still in place", name)
		}
	}
	// A backup of the restored install leaves what was set aside out.
	again := filepath.Join(t.TempDir(), "again.zip")
	if _, err := writeBackup(again, dc, false, false, ""); err != nil {
		t.Fatal(err)
	}
	for name := range zipEntries(t, again) {
		if strings.Contains(name, setAsidePrefix) {
			t.Errorf("backup holds %s", name)
		}
	}
}

func TestBackupOptions(t *testing.T) {
	src := backupInstall(t, map[string]string{
		"state/keys/master.key":      "the key",
		"state/keys/master.key.old":  "the old key",
		"data/archive/day.ndjson.gz": "events",
	})
	c := loadForBackup(t, src)
	zipFile := filepath.Join(t.TempDir(), "b.zip")
	m, err := writeBackup(zipFile, c, true, true, "")
	if err != nil {
		t.Fatal(err)
	}
	got := zipEntries(t, zipFile)
	if _, ok := got["archive/day.ndjson.gz"]; !ok {
		t.Errorf("-archive: no archived day in %v", keys(got))
	}
	for name := range got {
		if strings.Contains(name, "master.key") {
			t.Errorf("-no-master-key: backup has %s", name)
		}
	}
	if !m.NoMasterKey {
		t.Error("the manifest does not say the key was left out")
	}
	// Restoring it keeps the master key in place.
	dst := backupInstall(t, map[string]string{"state/keys/master.key": "this install's key"})
	if err := restoreBackup(zipFile, "", loadForBackup(t, dst), true, os.Stdin, io.Discard); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(dst)), "state", "keys", "master.key"))
	if err != nil || string(b) != "this install's key" {
		t.Errorf("master key after restore: %q, %v", b, err)
	}
}

// The default: the master key goes in a file of its own next to the zip,
// and restore -master-key puts it back.
func TestBackupMasterKeyFile(t *testing.T) {
	src := backupInstall(t, map[string]string{
		"state/keys/master.key":     "the key",
		"state/keys/master.key.old": "the old key",
		"state/node.id":             `{"node_id":"n_1"}`,
	})
	c := loadForBackup(t, src)
	zipFile := filepath.Join(t.TempDir(), "signalith-backup-x.zip")
	keyFile := masterKeyFileName(zipFile)
	if !strings.HasSuffix(keyFile, "signalith-backup-x.master-key.zip") || !isBackupFile(filepath.Base(keyFile)) {
		t.Fatalf("key file name %s", keyFile)
	}
	if n, err := writeMasterKey(keyFile, c); err != nil || n != 2 {
		t.Fatalf("writeMasterKey: %d, %v", n, err)
	}
	if _, err := writeMasterKey(keyFile, c); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("writing over the key file: %v", err)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(keyFile); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("key file mode: %v, %v", st.Mode(), err)
		}
	}
	m, err := writeBackup(zipFile, c, false, true, filepath.Base(keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if !m.NoMasterKey || m.MasterKeyFile != filepath.Base(keyFile) {
		t.Errorf("manifest: %+v", m)
	}
	for name := range zipEntries(t, zipFile) {
		if strings.Contains(name, "master.key") {
			t.Errorf("backup has %s", name)
		}
	}
	got := zipEntries(t, keyFile)
	if got["state/keys/master.key"] != "the key" || got["state/keys/master.key.old"] != "the old key" || len(got) != 2 {
		t.Errorf("key file holds %v", got)
	}

	keyPath := func(dst string) string {
		return filepath.Join(filepath.Dir(filepath.Dir(dst)), "state", "keys", "master.key")
	}
	// Without -master-key the install keeps its own key.
	dst := backupInstall(t, map[string]string{"state/keys/master.key": "this install's key"})
	var out strings.Builder
	if err := restoreBackup(zipFile, "", loadForBackup(t, dst), true, os.Stdin, &out); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(keyPath(dst)); string(b) != "this install's key" {
		t.Errorf("master key after restore: %q", b)
	}
	if !strings.Contains(out.String(), filepath.Base(keyFile)) {
		t.Errorf("restore does not name the key file:\n%s", out.String())
	}
	// With it the key comes back, and this install's other key files are
	// set aside.
	dst = backupInstall(t, map[string]string{
		"state/keys/master.key":       "this install's key",
		"state/keys/master.key.dpapi": "this install's dpapi key",
	})
	if err := restoreBackup(zipFile, keyFile, loadForBackup(t, dst), true, os.Stdin, io.Discard); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(keyPath(dst)); string(b) != "the key" {
		t.Errorf("master key after restore -master-key: %q", b)
	}
	if b, _ := os.ReadFile(keyPath(dst) + ".old"); string(b) != "the old key" {
		t.Errorf("old master key after restore -master-key: %q", b)
	}
	if _, err := os.Stat(keyPath(dst) + ".dpapi"); err == nil {
		t.Error("this install's dpapi key was left beside the restored key")
	}

	// A key file must hold only master key files.
	bad := filepath.Join(t.TempDir(), "bad.master-key.zip")
	f, err := os.Create(bad)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("state/keys/../tls/server.key")
	w.Write([]byte("x"))
	zw.Close()
	f.Close()
	if err := restoreBackup(zipFile, bad, loadForBackup(t, dst), true, os.Stdin, io.Discard); err == nil || !strings.Contains(err.Error(), "not a master key file") {
		t.Errorf("restore with a bad key file: %v", err)
	}
}

func TestRestoreRefuses(t *testing.T) {
	src := backupInstall(t, map[string]string{"state/node.id": `{"node_id":"n_1"}`})
	zipFile := filepath.Join(t.TempDir(), "b.zip")
	if _, err := writeBackup(zipFile, loadForBackup(t, src), false, false, ""); err != nil {
		t.Fatal(err)
	}

	// While a server holds the state folder.
	dst := backupInstall(t, map[string]string{})
	dc := loadForBackup(t, dst)
	l, err := cluster.OpenLocal(dc.StateDir(), cluster.LocalOptions{Name: "siem-b"})
	if err != nil {
		t.Fatal(err)
	}
	err = restoreBackup(zipFile, "", dc, true, os.Stdin, io.Discard)
	l.Close()
	if err == nil || !strings.Contains(err.Error(), "Stop it first") {
		t.Errorf("restore while running: %v", err)
	}
	if err := restoreBackup(zipFile, "", dc, true, os.Stdin, io.Discard); err != nil {
		t.Errorf("restore once stopped: %v", err)
	}

	// A zip that is not a backup, or whose names leave its folders.
	for name, entries := range map[string][]string{
		"not a backup": {"state/node.id"},
		"escapes":      {manifestName, "state/../../evil"},
	} {
		bad := filepath.Join(t.TempDir(), "bad.zip")
		f, _ := os.Create(bad)
		zw := zip.NewWriter(f)
		for _, e := range entries {
			w, _ := zw.Create(e)
			if e == manifestName {
				io.WriteString(w, `{"format":1,"roots":[{"role":"state","dir":true}]}`)
			} else {
				io.WriteString(w, "x")
			}
		}
		zw.Close()
		f.Close()
		if err := restoreBackup(bad, "", dc, true, os.Stdin, io.Discard); err == nil {
			t.Errorf("%s: restored", name)
		}
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TestBackupRecordsItself checks that signalith backup notes the backup
// in the state folder, for the Health page.
func TestBackupRecordsItself(t *testing.T) {
	src := backupInstall(t, map[string]string{"state/keys/master.key": "the key"})
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := cmdBackup([]string{"-c", src, "-o", out}); err != nil {
		t.Fatal(err)
	}
	r := snapshots.ReadFilesBackup(loadForBackup(t, src).StateDir())
	if r == nil || r.File != out || r.Files == 0 || time.Since(r.At) > time.Hour {
		t.Fatalf("record: %+v", r)
	}
}

// A restore onto a computer where Signalith installed OpenSearch keeps
// that OpenSearch's client certificates: the backup's are from another
// OpenSearch's CA and would lock Signalith out of this one.
func TestRestoreKeepsLocalOpenSearchCertificates(t *testing.T) {
	noServiceSettings(t)
	osYAML := "opensearch:\n  url: https://127.0.0.1:9201\n  ca_file: opensearch/ca.pem\n  cert_file: opensearch/client.pem\n  key_file: opensearch/client-key.pem\n"
	install := func(which string) (*config.Config, string) {
		cfg := backupInstall(t, map[string]string{
			"etc/opensearch/ca.pem":         which + " ca",
			"etc/opensearch/client.pem":     which + " cert",
			"etc/opensearch/client-key.pem": which + " key",
			"data/lookups/assets.csv":       which + " assets",
		})
		b, _ := os.ReadFile(cfg)
		os.WriteFile(cfg, append(b, osYAML...), 0o600)
		return loadForBackup(t, cfg), filepath.Join(filepath.Dir(cfg), "opensearch")
	}
	old, _ := install("old")
	// The old computer's OpenSearch took port 9201, also on the page.
	page := &config.PageSettings{}
	if err := page.Set("opensearch.url", "https://127.0.0.1:9201", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := (config.PageFile{Config: old.Path()}).Write(page); err != nil {
		t.Fatal(err)
	}
	old = loadForBackup(t, old.Path())
	zipFile := filepath.Join(t.TempDir(), "b.zip")
	if _, err := writeBackup(zipFile, old, false, true, ""); err != nil {
		t.Fatal(err)
	}
	c, client := install("new")
	l := oslocal.Layout{Data: t.TempDir(), Client: client}
	if err := oslocal.SaveState(l, oslocal.State{Version: oslocal.Version, Port: 9200}); err != nil {
		t.Fatal(err)
	}
	prev := localLayout
	localLayout = func() oslocal.Layout { return l }
	t.Cleanup(func() { localLayout = prev })
	var out strings.Builder
	if err := restoreBackup(zipFile, "", c, true, os.Stdin, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for f, want := range map[string]string{"ca.pem": "new ca", "client.pem": "new cert", "client-key.pem": "new key"} {
		if b, _ := os.ReadFile(filepath.Join(client, f)); string(b) != want {
			t.Errorf("%s is %q, want %q", f, b, want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(c.LookupsDir(), "assets.csv")); string(b) != "old assets" {
		t.Errorf("assets.csv is %q, want the backup's", b)
	}
	if !strings.Contains(out.String(), "kept as they are: opensearch-ca, opensearch-cert, opensearch-key") {
		t.Errorf("output does not say the certificates were kept:\n%s", out.String())
	}
	// The address is this computer's again, on the page and in the
	// config, with this layout's certificate files (FIN-DATA-02).
	got, err := config.LoadSaved(c.Path())
	if err != nil {
		t.Fatal(err)
	}
	ca, cert, key := l.ClientFiles()
	o := got.Config.OpenSearch
	if o.URL != "https://127.0.0.1:9200" {
		t.Errorf("opensearch.url is %q after the restore, want this computer's", o.URL)
	}
	if gca, gcert, gkey := got.Config.OpenSearchTLSFiles(); gca != ca || gcert != cert || gkey != key {
		t.Errorf("certificate files %s %s %s, want %s %s %s", gca, gcert, gkey, ca, cert, key)
	}
	if y, _ := config.LoadUnchecked(c.Path()); y == nil || y.OpenSearch.URL != "https://127.0.0.1:9200" {
		t.Errorf("signalith.yaml still names the old address: %+v", y)
	}
}

// A restored file that replaces one keeps that file's group read bit:
// the packages make signalith.yaml root's, readable by the service's
// group, and a restore that made it root's alone stopped the service.
func TestRestoreKeepsGroupReadOfReplacedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes")
	}
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "b.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	h := &zip.FileHeader{Name: "config/signalith.yaml"}
	h.SetMode(0o600)
	w, _ := zw.CreateHeader(h)
	io.WriteString(w, "restored\n")
	zw.Close()
	zf.Close()
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	kept := filepath.Join(dir, "signalith.yaml")
	if err := os.WriteFile(kept, []byte("old\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	os.Chmod(kept, 0o640)
	fresh := filepath.Join(dir, "new.yaml")
	for _, dest := range []string{kept, fresh} {
		if err := restoreOne(restoreFile{entry: zr.File[0], dest: dest}); err != nil {
			t.Fatal(err)
		}
	}
	for dest, want := range map[string]os.FileMode{kept: 0o640, fresh: 0o600} {
		st, err := os.Stat(dest)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", filepath.Base(dest), st.Mode().Perm(), want)
		}
		if b, _ := os.ReadFile(dest); string(b) != "restored\n" {
			t.Errorf("%s holds %q", filepath.Base(dest), b)
		}
	}
}

// A link left in the state folder, even one named like a backup, is set
// aside by restore, and nothing is written through it (FIN-DATA-04).
func TestRestoreDoesNotFollowLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links")
	}
	src := backupInstall(t, map[string]string{
		"state/signalith-backup-x.zip/evil": "planted\n",
		"state/sub/inner/file":              "kept\n",
	})
	c := loadForBackup(t, src)
	zipFile := filepath.Join(t.TempDir(), "b.zip")
	if _, err := writeBackup(zipFile, c, false, false, ""); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	for _, name := range []string{"signalith-backup-x.zip", "sub"} {
		p := filepath.Join(c.StateDir(), name)
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, p); err != nil {
			t.Fatal(err)
		}
	}
	err := restoreBackup(zipFile, "", c, true, os.Stdin, io.Discard)
	if entries, _ := os.ReadDir(outside); len(entries) > 0 {
		t.Fatalf("restore wrote through a link: %v (restore: %v)", entries, err)
	}
	if b, err := os.ReadFile(filepath.Join(c.StateDir(), "signalith-backup-x.zip", "evil")); err != nil || string(b) != "planted\n" {
		t.Errorf("the backup's file is not back in the state folder: %q %v", b, err)
	}
}

// Restoring into a role folder through a link that leads out of it is
// refused for that file (os.Root).
func TestRestoreOneRefusesLinkOutOfItsFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links")
	}
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "b.zip")
	zf, _ := os.Create(zipPath)
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("state/sub/file")
	io.WriteString(w, "x")
	zw.Close()
	zf.Close()
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	state, outside := filepath.Join(dir, "state"), t.TempDir()
	os.Mkdir(state, 0o700)
	os.Symlink(outside, filepath.Join(state, "sub"))
	if err := restoreOne(restoreFile{entry: zr.File[0], dest: filepath.Join(state, "sub", "file"), root: state}); err == nil {
		t.Error("restore wrote through a link out of its folder")
	}
	if entries, _ := os.ReadDir(outside); len(entries) > 0 {
		t.Errorf("written outside: %v", entries)
	}
}

// Files signalith.yaml places outside the usual folders are backed up too
// (FIN-DATA-05).
func TestBackupCopiesFilesPlacedElsewhere(t *testing.T) {
	cfg := backupInstall(t, map[string]string{
		"other/tickets.yaml": "connections: []\n",
		"other/crl.pem":      "crl\n",
		"other/openvas.pem":  "ca\n",
		"data/lookups/a.csv": "a\n",
	})
	b, _ := os.ReadFile(cfg)
	b = append(b, []byte("ticketing:\n  file: ../other/tickets.yaml\nopensearch:\n  crl_file: ../other/crl.pem\nvulns:\n  openvas_ca_file: "+filepath.Join(filepath.Dir(cfg), "..", "other", "openvas.pem")+"\n")...)
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	c := loadForBackup(t, cfg)
	zipFile := filepath.Join(t.TempDir(), "b.zip")
	if _, err := writeBackup(zipFile, c, false, false, ""); err != nil {
		t.Fatal(err)
	}
	got := zipEntries(t, zipFile)
	for _, want := range []string{"ticketing/tickets.yaml", "opensearch-crl/crl.pem", "openvas-ca/openvas.pem"} {
		if _, ok := got[want]; !ok {
			t.Errorf("the backup has no %s: %v", want, keys(got))
		}
	}
}

// A link at a file role inside a folder the server writes, such as the
// lookups' tickets.yaml, is not followed but listed as skipped (N3); a
// relative vulns.openvas_ca_file is listed as skipped too (N4).
func TestBackupDoesNotFollowLinkAtTicketsFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links")
	}
	cfg := backupInstall(t, map[string]string{"data/lookups/a.csv": "a\n"})
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("root only\n"), 0o600)
	b, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, append(b, []byte("vulns:\n  openvas_ca_file: certs/openvas.pem\n")...), 0o600)
	c := loadForBackup(t, cfg)
	if err := os.Symlink(secret, c.TicketingFile()); err != nil {
		t.Fatal(err)
	}
	zipFile := filepath.Join(t.TempDir(), "b.zip")
	m, err := writeBackup(zipFile, c, false, false, "")
	if err != nil {
		t.Fatal(err)
	}
	for name := range zipEntries(t, zipFile) {
		if strings.Contains(name, "tickets.yaml") || strings.Contains(name, "openvas") {
			t.Errorf("%s is in the backup", name)
		}
	}
	got := strings.Join(m.Skipped, "\n")
	if !strings.Contains(got, "tickets.yaml: not a regular file") || !strings.Contains(got, "openvas_ca_file") {
		t.Errorf("skipped: %s", got)
	}
}

// A role folder inside another, such as state/scripts, that is a link
// when the file is written is not followed out of the outer folder (N5).
func TestRestoreOneRefusesLinkedRoleFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links")
	}
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "b.zip")
	zf, _ := os.Create(zipPath)
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("scripts/run.sh")
	io.WriteString(w, "x")
	zw.Close()
	zf.Close()
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	state, outside := filepath.Join(dir, "state"), t.TempDir()
	os.Mkdir(state, 0o700)
	scripts := filepath.Join(state, "scripts")
	os.Symlink(outside, scripts)
	err = restoreOne(restoreFile{entry: zr.File[0], dest: filepath.Join(scripts, "run.sh"), root: scripts, outer: state})
	if err == nil {
		t.Error("restore wrote through a linked role folder")
	}
	if entries, _ := os.ReadDir(outside); len(entries) > 0 {
		t.Errorf("written outside: %v", entries)
	}
}
