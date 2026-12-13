// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/audit"
	"github.com/jrsamsanchez/signalith/internal/cluster"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/oslocal"
	"github.com/jrsamsanchez/signalith/internal/securefile"
	"github.com/jrsamsanchez/signalith/internal/snapshots"
	"golang.org/x/term"
)

const backupUsage = `Usage:
  signalith backup  [-c file] [-o file.zip] [-archive] [-include-master-key | -no-master-key]
  signalith restore [-c file] [-yes] [-master-key file] file.zip

backup copies this server's own files into one zip file: signalith.yaml,
the state folder (master key, cluster key, HTTPS certificate and
authority, identity), the settings saved on the Settings page, users,
detections, lists, dashboards, notifications, response actions,
playbooks and the certificate files signalith.yaml names. It can run
while the server runs. Events, findings and cases are in OpenSearch: back
them up with an OpenSearch snapshot (see docs/backup.md).

  -o              the zip file to write (default: signalith-backup-<server>-<time>.zip
                  in the current folder)
  -archive        also copy the archived days (retention's archive folder),
                  which can be large
  -include-master-key
                  put the master key in the zip too, for one file to keep
  -no-master-key  write no copy of the master key at all

The master key is not in the zip: it is written next to it, as
<zip name>.master-key.zip, since it decrypts the passwords and keys the
zip holds. Store that file somewhere other than the backups. The zip
still holds the HTTPS and OpenSearch keys: keep it private too.

restore puts the files of such a zip back where this install keeps them,
replacing files with the same name. Stop the server first. It shows what
it will write and asks first (-yes skips the question).

  -master-key     the .master-key.zip file written with the backup, to put
                  the master key back too
  -yes            do not ask first

Only restore backups you made and kept private: a backup brings back
settings and response scripts the server runs.`

// backupFormat is the version of the zip's layout.
const backupFormat = 1

// manifestName is the zip entry that describes the backup.
const manifestName = "signalith-backup.json"

// backupRoot is one folder or file a backup copies, under its role: the
// name of its folder in the zip, and how restore finds where the same
// thing goes on another install.
type backupRoot struct {
	Role string `json:"role"`
	Path string `json:"path"`
	Dir  bool   `json:"dir"`
}

// backupManifest is signalith-backup.json in the zip.
type backupManifest struct {
	Format  int          `json:"format"`
	Made    time.Time    `json:"made"`
	Version string       `json:"signalith_version"`
	Host    string       `json:"host"`
	Config  string       `json:"config"`
	Roots   []backupRoot `json:"roots"`
	Files   int          `json:"files"`
	Skipped []string     `json:"skipped,omitempty"`
	// NoMasterKey is set when the master key was left out.
	NoMasterKey bool `json:"no_master_key,omitempty"`
	// MasterKeyFile is the name of the file the master key was written
	// to instead, if any.
	MasterKeyFile string `json:"master_key_file,omitempty"`
	Archive       bool   `json:"archive,omitempty"`
}

// backupConfig loads the config at path the way the server sees it: with
// the service's folders on Linux and Windows, and the Settings page's
// changes when they can be read. Nothing is decrypted.
func backupConfig(path string, out io.Writer) (*config.Config, error) {
	useServiceEnv(path, out)
	if s, err := config.LoadSaved(path); err == nil && s.Config != nil {
		return s.Config, nil
	}
	return config.LoadUnchecked(path)
}

// backupRoots lists what a backup of c copies. A file belongs to the most
// specific root it is in, so each is copied once, and restore puts it
// where the same root is on the other install.
func backupRoots(c *config.Config, archive bool) []backupRoot {
	abs := func(p string) string {
		if p == "" {
			return ""
		}
		if a, err := filepath.Abs(p); err == nil {
			return a
		}
		return p
	}
	ca, cert, key := c.OpenSearchTLSFiles()
	auditCert, auditKey := c.OpenSearchAuditFiles()
	tlsCert, tlsKey := c.TLSFiles()
	roots := []backupRoot{
		{Role: "config", Path: c.Path()},
		{Role: "state", Path: c.StateDir(), Dir: true},
		{Role: "lookups", Path: c.LookupsDir(), Dir: true},
		{Role: "detections", Path: c.DetectionsDir(), Dir: true},
		{Role: "dashboards", Path: c.DashboardsDir(), Dir: true},
		{Role: "scripts", Path: c.ResponseScriptsDir(), Dir: true},
		{Role: "archive", Path: c.ArchiveDir(), Dir: true},
		{Role: "settings", Path: c.SettingsFile()},
		{Role: "users", Path: c.UsersFile()},
		{Role: "directory", Path: c.DirectoryFile()},
		{Role: "intel-feeds", Path: c.IntelFeedsFile()},
		{Role: "notifications", Path: c.NotifyFile()},
		{Role: "response", Path: c.ResponseFile()},
		{Role: "playbooks", Path: c.PlaybooksFile()},
		{Role: "server-tls-cert", Path: tlsCert},
		{Role: "server-tls-key", Path: tlsKey},
		{Role: "opensearch-ca", Path: ca},
		{Role: "opensearch-cert", Path: cert},
		{Role: "opensearch-key", Path: key},
		{Role: "opensearch-audit-cert", Path: auditCert},
		{Role: "opensearch-audit-key", Path: auditKey},
		{Role: "opensearch-crl", Path: c.OpenSearchCRLFile()},
		{Role: "ticketing", Path: c.TicketingFile()},
	}
	// The server reads a relative vulns.openvas_ca_file from its working
	// folder, which a command run by hand does not share: only an
	// absolute one is backed up (N4).
	if f := c.Vulns.OpenVASCAFile; filepath.IsAbs(f) {
		roots = append(roots, backupRoot{Role: "openvas-ca", Path: f})
	}
	if c.Auth.LDAP != nil {
		roots = append(roots, backupRoot{Role: "ldap-ca", Path: c.Auth.LDAP.CACertFile})
	}
	var out []backupRoot
	for _, r := range roots {
		r.Path = abs(r.Path)
		if r.Path == "" || (r.Role == "archive" && !archive) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// inDirRole reports whether p lies inside the folder of one of the roles
// all, which the server may write.
func inDirRole(p string, all []backupRoot) bool {
	return enclosingDirRole(p, all) != ""
}

// enclosingDirRole returns the innermost folder of a role of all that p
// lies inside (not p itself), or "".
func enclosingDirRole(p string, all []backupRoot) string {
	best := ""
	for _, o := range all {
		if !o.Dir || o.Path == "" || samePath(o.Path, p) {
			continue
		}
		if rel, err := filepath.Rel(o.Path, p); err == nil && filepath.IsLocal(rel) && len(o.Path) > len(best) {
			best = o.Path
		}
	}
	return best
}

// samePath compares paths as the file system does: without case on Windows.
func samePath(a, b string) bool {
	if filepath.Separator == '\\' {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// skipInBackup reports files a backup leaves out, and a restore leaves in
// place: the state folder's lock (held by the running server), the record
// of the last backup (which a restore would turn back) and, with noKey,
// the master key.
func skipInBackup(role, rel string, noKey bool) bool {
	rel = filepath.ToSlash(rel)
	if role != "state" {
		return false
	}
	if rel == "cluster/lock" || rel == snapshots.FilesBackupName {
		return true
	}
	return noKey && masterKeyEntry(rel)
}

func cmdBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, backupUsage) }
	cfg := configFlag(fs)
	outFile := fs.String("o", "", "zip file to write")
	archive := fs.Bool("archive", false, "also copy the archived days")
	withKey := fs.Bool("include-master-key", false, "put the master key in the zip")
	noKey := fs.Bool("no-master-key", false, "write no copy of the master key")
	fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New(backupUsage)
	}
	if *withKey && *noKey {
		return errors.New("give -include-master-key or -no-master-key, not both")
	}
	c, err := backupConfig(*cfg, os.Stderr)
	if err != nil {
		return err
	}
	name := *outFile
	if name == "" {
		host, _ := os.Hostname()
		if id, err := cluster.ReadIdentity(c.StateDir()); err == nil && id.Name != "" {
			host = id.Name
		}
		name = fmt.Sprintf("signalith-backup-%s-%s.zip", safeName(host), time.Now().Format("20060102-150405"))
	}
	keyName := ""
	if !*withKey && !*noKey {
		keyName = masterKeyFileName(name)
		n, err := writeMasterKey(keyName, c)
		if err != nil {
			return err
		}
		if n == 0 {
			os.Remove(keyName)
			keyName = ""
		}
	}
	m, err := writeBackup(name, c, *archive, !*withKey, filepath.Base(keyName))
	if err != nil {
		if keyName != "" {
			os.Remove(keyName)
		}
		return err
	}
	// The Health page shows when this server's files were last backed up.
	abs, aerr := filepath.Abs(name)
	if aerr != nil {
		abs = name
	}
	if err := snapshots.WriteFilesBackup(c.StateDir(), snapshots.FilesBackup{At: m.Made, File: abs, Files: m.Files, Archive: *archive, Version: version}); err != nil {
		fmt.Fprintln(os.Stderr, "Could not note this backup for the Health page:", err)
	}
	fmt.Printf("Wrote %s: %d files from:\n", name, m.Files)
	for _, r := range m.Roots {
		fmt.Printf("  %-16s %s\n", r.Role, r.Path)
	}
	for _, s := range m.Skipped {
		fmt.Println("Not copied:", s)
	}
	switch {
	case keyName != "":
		fmt.Printf("\nThe master key is in %s. Store it somewhere other than the backup: without it the passwords and keys in the backup cannot be read, and with it anyone holding the backup can read them. Restore it with -master-key.\n", keyName)
		fmt.Println("The backup still holds the HTTPS and OpenSearch keys: keep it private too.")
	case *withKey:
		fmt.Println("\nThis file holds the master key and the passwords and keys it decrypts, and the HTTPS keys: keep it as private as the key.")
	default:
		fmt.Println("\nThe master key was left out. Keep a copy of it apart: without it the passwords and keys in this backup cannot be read.")
		fmt.Println("The backup still holds the HTTPS and OpenSearch keys: keep it private.")
	}
	fmt.Println("Events, findings and cases are in OpenSearch: back them up with an OpenSearch snapshot (see https://signalith.io/docs/backup/).")
	return nil
}

// isBackupFile reports a backup left in a folder it copies, such as one
// made in the Docker volume to copy it out: backups never hold backups.
func isBackupFile(name string) bool {
	name = strings.ToLower(name)
	return strings.HasPrefix(name, "signalith-backup") && strings.HasSuffix(name, ".zip")
}

// masterKeyFileName is the file the master key of the backup name is
// written to.
func masterKeyFileName(name string) string {
	return strings.TrimSuffix(name, filepath.Ext(name)) + ".master-key.zip"
}

// createPrivate creates the new file name, private to this account
// (see securefile.MakePrivateFile) before anything is written to it.
func createPrivate(name string) (*os.File, error) {
	// O_EXCL: never write through a file or link someone put there.
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("%s already exists; give another name with -o", name)
		}
		return nil, err
	}
	if err := securefile.MakePrivateFile(f); err != nil {
		f.Close()
		os.Remove(name)
		return nil, fmt.Errorf("could not make %s private: %w", name, err)
	}
	return f, nil
}

// masterKeyEntry reports whether rel, a path in the state folder, is the
// master key or one of its copies (master.key.old while it is changed,
// master.key.dpapi on Windows).
func masterKeyEntry(rel string) bool {
	return strings.HasPrefix(filepath.ToSlash(rel), "keys/master.key")
}

// writeMasterKey writes the master key files of c to the new zip file
// name, under the same names a backup gives them, and returns how many
// there were.
func writeMasterKey(name string, c *config.Config) (int, error) {
	f, err := createPrivate(name)
	if err != nil {
		return 0, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(name)
		}
	}()
	zw := zip.NewWriter(f)
	dir := filepath.Join(c.StateDir(), "keys")
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	n := 0
	for _, e := range ents {
		if !e.Type().IsRegular() || !masterKeyEntry("keys/"+e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return 0, err
		}
		if err := addFile(zw, "state/keys/"+e.Name(), filepath.Join(dir, e.Name()), info); err != nil {
			return 0, err
		}
		n++
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}
	if err := f.Sync(); err != nil {
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	ok = true
	return n, nil
}

func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, s)
	if s == "" {
		return "server"
	}
	return s
}

// writeBackup writes the zip file name with the files of c.
// With noKey the master key is left out; keyFile names the file it was
// written to instead, if any.
func writeBackup(name string, c *config.Config, archive, noKey bool, keyFile string) (*backupManifest, error) {
	outAbs, err := filepath.Abs(name)
	if err != nil {
		return nil, err
	}
	f, err := createPrivate(name)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(name)
		}
	}()
	m := &backupManifest{Format: backupFormat, Made: time.Now().UTC(), Version: version, Config: c.Path(), NoMasterKey: noKey, MasterKeyFile: keyFile, Archive: archive}
	m.Host, _ = os.Hostname()
	all := backupRoots(c, archive)
	if f := c.Vulns.OpenVASCAFile; f != "" && !filepath.IsAbs(f) {
		m.Skipped = append(m.Skipped, "vulns.openvas_ca_file "+f+": give it as a full path to have it backed up")
	}
	// Roots the archived days are in are left out of their parents too,
	// unless -archive.
	skipDirs := []string{}
	if !archive {
		skipDirs = append(skipDirs, c.ArchiveDir())
	}
	zw := zip.NewWriter(f)
	used := map[string]bool{}
	for _, r := range all {
		if used[r.Path] {
			continue
		}
		if !r.Dir {
			// Copied once, under the first role that names it. In a folder
			// the server writes (the lookups' tickets.yaml, users.json), a
			// link is not followed, as in the folder's own walk (N3).
			if inDirRole(r.Path, all) {
				if lst, err := os.Lstat(r.Path); err == nil && !lst.Mode().IsRegular() {
					m.Skipped = append(m.Skipped, r.Path+": not a regular file")
					continue
				}
			}
			st, err := os.Stat(r.Path)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				m.Skipped = append(m.Skipped, fmt.Sprintf("%s: %v", r.Path, err))
				continue
			}
			if !st.Mode().IsRegular() || samePath(r.Path, outAbs) {
				continue
			}
			used[r.Path] = true
			if err := addFile(zw, r.Role+"/"+filepath.Base(r.Path), r.Path, st); err != nil {
				return nil, err
			}
			m.Roots = append(m.Roots, r)
			m.Files++
			continue
		}
		st, err := os.Stat(r.Path)
		if err != nil || !st.IsDir() {
			continue
		}
		used[r.Path] = true
		n := 0
		err = ownFiles(r, all, skipDirs, noKey, func(p, rel string, d fs.DirEntry) error {
			if samePath(p, outAbs) {
				return nil
			}
			if !d.Type().IsRegular() {
				m.Skipped = append(m.Skipped, p+": not a regular file")
				return nil
			}
			info, err := d.Info()
			if err != nil {
				m.Skipped = append(m.Skipped, fmt.Sprintf("%s: %v", p, err))
				return nil
			}
			if err := addFile(zw, r.Role+"/"+filepath.ToSlash(rel), p, info); err != nil {
				return err
			}
			n++
			return nil
		}, func(p string, err error) { m.Skipped = append(m.Skipped, fmt.Sprintf("%s: %v", p, err)) })
		if err != nil {
			return nil, err
		}
		m.Roots = append(m.Roots, r)
		m.Files += n
	}
	mf, err := zw.Create(manifestName)
	if err != nil {
		return nil, err
	}
	enc := json.NewEncoder(mf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	ok = true
	return m, nil
}

// setAsidePrefix starts the name of the folder restore moves files to
// that the backup does not have.
const setAsidePrefix = "before-restore-"

// ownFiles calls fn for each file in the folder root r that belongs to it:
// not in a folder or file that is a root of its own (all), nor in
// skipDirs, nor the state folder's lock or, with noKey, its master key,
// nor an earlier backup or files an earlier restore set aside. onErr hears
// of what cannot be read.
func ownFiles(r backupRoot, all []backupRoot, skipDirs []string, noKey bool, fn func(p, rel string, d fs.DirEntry) error, onErr func(p string, err error)) error {
	return filepath.WalkDir(r.Path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			onErr(p, err)
			if d != nil && d.IsDir() && p != r.Path {
				return fs.SkipDir
			}
			return nil
		}
		if p == r.Path {
			return nil
		}
		if d.IsDir() {
			for _, o := range all {
				if o.Dir && samePath(o.Path, p) && !samePath(o.Path, r.Path) {
					return fs.SkipDir
				}
			}
			if slices.ContainsFunc(skipDirs, func(s string) bool { return samePath(s, p) }) || strings.HasPrefix(d.Name(), setAsidePrefix) {
				return fs.SkipDir
			}
			return nil
		}
		// Only a real file is an earlier backup: a link of any name is
		// set aside by restore, not followed (FIN-DATA-04).
		if d.Type().IsRegular() && isBackupFile(d.Name()) {
			return nil
		}
		for _, o := range all {
			if !o.Dir && samePath(o.Path, p) {
				return nil // under its own role
			}
		}
		rel, err := filepath.Rel(r.Path, p)
		if err != nil || skipInBackup(r.Role, rel, noKey) {
			return nil
		}
		return fn(p, rel, d)
	})
}

func addFile(zw *zip.Writer, name, p string, info fs.FileInfo) error {
	src, err := os.Open(p)
	if err != nil {
		return fmt.Errorf("could not read %s: %w", p, err)
	}
	defer src.Close()
	h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: info.ModTime()}
	h.SetMode(info.Mode().Perm())
	w, err := zw.CreateHeader(h)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, src); err != nil {
		return fmt.Errorf("could not read %s: %w", p, err)
	}
	return nil
}

// restoreFile is one file restore writes.
type restoreFile struct {
	entry *zip.File
	dest  string
	// root is the role's folder dest is in; empty for a file role.
	root string
	// outer is the innermost role folder that holds root (or, for a file
	// role, dest's folder), which the server may write; "" if none.
	outer string
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, backupUsage) }
	cfg := configFlag(fs)
	yes := fs.Bool("yes", false, "do not ask before writing")
	keyFile := fs.String("master-key", "", "the .master-key.zip file written with the backup")
	rest, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New(backupUsage)
	}
	c, err := backupConfig(*cfg, os.Stderr)
	if err != nil {
		return err
	}
	return restoreBackup(rest[0], *keyFile, c, *yes, os.Stdin, os.Stdout)
}

// restoreBackup restores the backup zip name and, when keyFile is set, the
// master key written next to it.
func restoreBackup(name, keyFile string, c *config.Config, yes bool, in *os.File, out io.Writer) error {
	zr, err := zip.OpenReader(name)
	if err != nil {
		return fmt.Errorf("could not open %s: %w", name, err)
	}
	defer zr.Close()
	m, err := readBackupManifest(&zr.Reader)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if busy, err := cluster.InUse(c.StateDir()); err != nil {
		return err
	} else if busy {
		return fmt.Errorf("Signalith is running with the state folder %s. Stop it first (sudo systemctl stop signalith, Stop-Service Signalith, or docker compose stop signalith), then run restore again", c.StateDir())
	}
	here := map[string]backupRoot{}
	hereAll := backupRoots(c, true)
	for _, r := range hereAll {
		here[r.Role] = r
	}
	backed := map[string]backupRoot{}
	for _, r := range m.Roots {
		backed[r.Role] = r
	}
	var files []restoreFile
	perRole := map[string]int{}
	var unknown []string
	keep := keptForLocalOpenSearch(c)
	kept := map[string]bool{}
	for _, e := range zr.File {
		if e.Name == manifestName || strings.HasSuffix(e.Name, "/") {
			continue
		}
		role, rel, ok := strings.Cut(e.Name, "/")
		if !ok || !filepath.IsLocal(filepath.FromSlash(rel)) || strings.Contains(rel, "\\") {
			return fmt.Errorf("%s: %q is not a file a backup holds", name, e.Name)
		}
		if keep[role] {
			kept[role] = true
			continue
		}
		dst, ok := here[role]
		if _, inBackup := backed[role]; !ok || !inBackup {
			unknown = append(unknown, e.Name)
			continue
		}
		dest, top := dst.Path, ""
		if dst.Dir {
			dest, top = filepath.Join(dst.Path, filepath.FromSlash(rel)), dst.Path
		}
		top0 := top
		if top0 == "" {
			top0 = filepath.Dir(dest)
		}
		files = append(files, restoreFile{entry: e, dest: dest, root: top, outer: enclosingDirRole(top0, hereAll)})
		perRole[role]++
	}
	keepKey := m.NoMasterKey
	if keyFile != "" {
		kr, err := zip.OpenReader(keyFile)
		if err != nil {
			return fmt.Errorf("could not open %s: %w", keyFile, err)
		}
		defer kr.Close()
		n := 0
		for _, e := range kr.File {
			role, rel, _ := strings.Cut(e.Name, "/")
			if role != "state" || path.Dir(rel) != "keys" || !masterKeyEntry(rel) || !filepath.IsLocal(filepath.FromSlash(rel)) || strings.Contains(rel, "\\") {
				return fmt.Errorf("%s: %q is not a master key file", keyFile, e.Name)
			}
			files = append(files, restoreFile{entry: e, dest: filepath.Join(c.StateDir(), filepath.FromSlash(rel)), root: c.StateDir(), outer: enclosingDirRole(c.StateDir(), backupRoots(c, true))})
			perRole["master key"]++
			n++
		}
		if n == 0 {
			return fmt.Errorf("%s holds no master key", keyFile)
		}
		here["master key"] = backupRoot{Role: "master key", Path: filepath.Join(c.StateDir(), "keys")}
		keepKey = false
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].dest < files[j].dest })
	extra, err := extraFiles(c, m, files, keepKey)
	if err != nil {
		return err
	}
	aside := filepath.Join(c.StateDir(), setAsidePrefix+time.Now().Format("20060102-150405"))
	fmt.Fprintf(out, "Backup of %s made %s (Signalith %s), %d files.\n", m.Host, m.Made.Local().Format("2006-01-02 15:04"), m.Version, len(files))
	fmt.Fprintln(out, "Restore writes them here, replacing files with the same name:")
	var roles []string
	for r := range perRole {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	for _, r := range roles {
		fmt.Fprintf(out, "  %-16s %4d  -> %s\n", r, perRole[r], here[r].Path)
	}
	for _, u := range unknown {
		fmt.Fprintln(out, "  not restored (this install has no place for it):", u)
	}
	if len(kept) > 0 {
		var k []string
		for r := range kept {
			k = append(k, r)
		}
		sort.Strings(k)
		fmt.Fprintf(out, "  kept as they are: %s, the certificates of the OpenSearch Signalith installed on this computer\n", strings.Join(k, ", "))
	}
	if len(extra) > 0 {
		fmt.Fprintf(out, "%d files here that the backup does not have (such as keys and certificates made since) are moved to %s.\n", len(extra), aside)
	}
	if keepKey {
		if m.MasterKeyFile != "" {
			fmt.Fprintf(out, "The backup has no master key: its key was written to %s. Give that file with -master-key, or put the key back in place by hand (see docs/encryption.md); otherwise the stored passwords and keys must be entered again.\n", m.MasterKeyFile)
		} else {
			fmt.Fprintln(out, "The backup has no master key: put the key it was made with back in place too (see docs/encryption.md), or the stored passwords and keys must be entered again.")
		}
	}
	if !yes {
		if !term.IsTerminal(int(in.Fd())) {
			return errors.New("add -yes to restore when not at a terminal")
		}
		fmt.Fprint(out, "Restore these files? [y/N] ")
		line, _ := bufio.NewReader(in).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("nothing was changed")
		}
	}
	for _, e := range extra {
		to := filepath.Join(aside, e.role, e.rel)
		if err := mkdirOwned(filepath.Dir(to)); err != nil {
			return fmt.Errorf("could not set %s aside: %w", e.path, err)
		}
		if err := os.Rename(e.path, to); err != nil {
			return fmt.Errorf("could not set %s aside: %w", e.path, err)
		}
	}
	var failed []string
	written := 0
	var readOnly []string
	for _, f := range files {
		if err := restoreOne(f); err != nil {
			if isReadOnly(err) {
				readOnly = append(readOnly, f.dest)
				continue
			}
			failed = append(failed, fmt.Sprintf("%s: %v", f.dest, err))
			continue
		}
		written++
	}
	fmt.Fprintf(out, "Restored %d files.\n", written)
	if len(kept) > 0 {
		if err := keepLocalOpenSearchAddress(c.Path(), out); err != nil {
			failed = append(failed, "the address of the OpenSearch on this computer: "+err.Error())
		}
	}
	// The audit records written between an OpenSearch snapshot and this
	// backup are named as lost to the restore, not removed (STO3-04).
	spool := filepath.Join(c.StateDir(), auditSpoolDir)
	if err := audit.MarkRestored(spool); err != nil {
		fmt.Fprintln(out, "Could not note the restore in the audit spool folder:", err)
	} else {
		giveToOwnerOf(filepath.Join(spool, audit.RestoredFile), spool)
	}
	if len(readOnly) > 0 {
		// The Docker quick start mounts signalith.yaml and the setup
		// step's certificates read-only: those stay as they are.
		fmt.Fprintln(out, "Left as they are, on a read-only file system:")
		for _, f := range readOnly {
			fmt.Fprintln(out, " ", f)
		}
	}
	if len(failed) > 0 {
		fmt.Fprintln(out, "Not restored:")
		for _, f := range failed {
			fmt.Fprintln(out, " ", f)
		}
		return fmt.Errorf("%d files could not be written", len(failed))
	}
	fmt.Fprintln(out, "Start Signalith again. If you also restored OpenSearch from a snapshot, then run: signalith cluster accept-restore")
	return nil
}

// extraFile is a file of this install a restore sets aside.
type extraFile struct{ role, rel, path string }

// extraFiles lists the files in the folders a restore writes that the
// backup does not have: a server would otherwise find a mix of both, such
// as a cluster key made here, encrypted with a master key the backup
// replaces. Archived days are never set aside, nor, with keepKey, the
// master key.
func extraFiles(c *config.Config, m *backupManifest, files []restoreFile, keepKey bool) ([]extraFile, error) {
	writes := map[string]bool{}
	for _, f := range files {
		writes[filepath.Clean(f.dest)] = true
	}
	backed := map[string]bool{}
	for _, r := range m.Roots {
		backed[r.Role] = true
	}
	all := backupRoots(c, true)
	var out []extraFile
	for _, r := range all {
		if !r.Dir || !backed[r.Role] || r.Role == "archive" {
			continue
		}
		if st, err := os.Stat(r.Path); err != nil || !st.IsDir() {
			continue
		}
		err := ownFiles(r, all, []string{c.ArchiveDir()}, keepKey, func(p, rel string, d fs.DirEntry) error {
			if !writes[filepath.Clean(p)] {
				out = append(out, extraFile{role: r.Role, rel: rel, path: p})
			}
			return nil
		}, func(string, error) {})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func readBackupManifest(zr *zip.Reader) (*backupManifest, error) {
	for _, e := range zr.File {
		if e.Name != manifestName {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return nil, err
		}
		defer r.Close()
		var m backupManifest
		if err := json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(&m); err != nil {
			return nil, fmt.Errorf("its %s cannot be read: %w", manifestName, err)
		}
		if m.Format != backupFormat {
			return nil, fmt.Errorf("it was made by a newer Signalith (backup format %d); restore it with that version", m.Format)
		}
		return &m, nil
	}
	return nil, errors.New("this is not a Signalith backup (it has no " + manifestName + ")")
}

// restoreOne writes one file through a temporary file renamed into place,
// so a file is never left half written. It is private to the account
// that owns the folder it goes in, which is the server's. Everything
// below the role's folder (f.root) goes through an os.Root opened there,
// so a link left in that folder cannot send a file elsewhere (FIN-DATA-04).
func restoreOne(f restoreFile) error {
	r, err := f.entry.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	top := f.root
	if top == "" {
		top = filepath.Dir(f.dest)
	}
	rel, err := filepath.Rel(top, f.dest)
	if err != nil || !filepath.IsLocal(rel) {
		return fmt.Errorf("%s is not inside %s", f.dest, top)
	}
	root, err := openRestoreRoot(top, f.outer)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := mkdirOwnedIn(root, filepath.Dir(rel)); err != nil {
		return err
	}
	tmpRel := filepath.Join(filepath.Dir(rel), "."+filepath.Base(rel)+".restore-"+newRunID())
	tmp, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			tmp.Close()
			root.Remove(tmpRel)
		}
	}()
	if _, err := io.Copy(tmp, r); err != nil {
		return err
	}
	// Owner only, keeping whether it may be run (response scripts). A
	// file it replaces keeps its group's read and run bits, so the
	// config that root owns and the service's group reads stays readable.
	perm := f.entry.Mode().Perm()&0o700 | 0o600
	old, oldErr := root.Lstat(rel)
	replaces := oldErr == nil && old.Mode().IsRegular()
	if replaces {
		perm |= old.Mode().Perm() & 0o050
	}
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	owner := old
	if !replaces {
		owner, err = root.Stat(filepath.Dir(rel))
		if err != nil {
			return err
		}
	}
	chownLike(root, tmpRel, owner)
	if err := root.Rename(tmpRel, rel); err != nil {
		return err
	}
	done = true
	return nil
}

// openRestoreRoot opens the folder top, made if missing. When top lies
// inside outer, a folder the server may write, it is opened through
// outer's os.Root, so a link put in place of top cannot lead out of outer
// (N5).
func openRestoreRoot(top, outer string) (*os.Root, error) {
	if outer == "" {
		if err := mkdirOwned(top); err != nil {
			return nil, err
		}
		return os.OpenRoot(top)
	}
	rel, err := filepath.Rel(outer, top)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("%s is not inside %s", top, outer)
	}
	if err := mkdirOwned(outer); err != nil {
		return nil, err
	}
	o, err := os.OpenRoot(outer)
	if err != nil {
		return nil, err
	}
	defer o.Close()
	if err := mkdirOwnedIn(o, rel); err != nil {
		return nil, err
	}
	return o.OpenRoot(rel)
}

// mkdirOwnedIn makes the folder rel in root and the ones above it that
// are missing, each private and owned by the owner of the one above it.
func mkdirOwnedIn(root *os.Root, rel string) error {
	if rel == "." {
		return nil
	}
	if st, err := root.Lstat(rel); err == nil {
		if !st.IsDir() {
			return fmt.Errorf("%s is not a folder", filepath.Join(root.Name(), rel))
		}
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(rel)
	if err := mkdirOwnedIn(root, parent); err != nil {
		return err
	}
	if err := root.Mkdir(rel, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if st, err := root.Stat(parent); err == nil {
		chownLike(root, rel, st)
	}
	return nil
}

// mkdirOwned makes dir and the folders above it that are missing, each
// private and owned by the owner of the folder above it.
func mkdirOwned(dir string) error {
	if st, err := os.Stat(dir); err == nil {
		if !st.IsDir() {
			return fmt.Errorf("%s is not a folder", dir)
		}
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dir)
	if parent == dir {
		return fmt.Errorf("%s does not exist", dir)
	}
	if err := mkdirOwned(parent); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	giveToOwnerOf(dir, parent)
	return nil
}

// keepLocalOpenSearchAddress points the restored settings of the config
// at path back at the OpenSearch Signalith installed on this computer,
// whose certificates the restore kept: the backup's address, port and
// certificate paths are the other computer's (FIN-DATA-02). They are set
// where the backup had them: the Settings page's file, signalith.yaml, or
// both.
func keepLocalOpenSearchAddress(path string, out io.Writer) error {
	l := localLayout()
	st, err := oslocal.LoadState(l)
	if err != nil || st == nil {
		return err
	}
	url := st.URL()
	ca, cert, key := l.ClientFiles()
	var set []string
	pf := config.PageFile{Config: path}
	p, err := pf.Read()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(p.Keys(), func(k string) bool { return strings.HasPrefix(k, "opensearch.") }) {
		const by = "signalith restore"
		now := time.Now()
		for k, v := range map[string]any{"opensearch.url": url, "opensearch.ca_file": ca, "opensearch.cert_file": cert,
			"opensearch.key_file": key, "opensearch.tls_skip_verify": false, "opensearch.username": ""} {
			if err := p.Set(k, v, by, now); err != nil {
				return err
			}
		}
		p.Remove("opensearch.password")
		if err := pf.Write(p); err != nil {
			return err
		}
		set = append(set, "the Settings page's file")
	}
	if y, err := config.LoadUnchecked(path); err == nil && y.OpenSearch.URL != "" {
		_, ycert, _ := y.OpenSearchTLSFiles()
		if rel, err := filepath.Rel(l.Client, ycert); err == nil && filepath.IsLocal(rel) &&
			(y.OpenSearch.URL != url || ycert != cert) {
			before, _ := os.Stat(path)
			if err := config.SetOpenSearch(path, url, ca, cert, key); err != nil {
				return err
			}
			if before != nil {
				keepModeAndOwner(path, before)
			}
			set = append(set, filepath.Base(path))
		}
	}
	if len(set) > 0 {
		fmt.Fprintf(out, "Kept this computer's OpenSearch address (%s) in %s.\n", url, strings.Join(set, " and "))
	}
	return nil
}

// localLayout is where Signalith installs OpenSearch on this computer;
// tests replace it.
var localLayout = oslocal.DefaultLayout

// keptForLocalOpenSearch lists the roles a restore leaves as they are:
// when Signalith installed OpenSearch on this computer, the certificates
// in its client folder belong to that OpenSearch, made by its own CA, and
// the backup's, from another OpenSearch, would lock Signalith out of it.
func keptForLocalOpenSearch(c *config.Config) map[string]bool {
	l := localLayout()
	if st, err := oslocal.LoadState(l); err != nil || st == nil {
		return nil
	}
	out := map[string]bool{}
	for _, r := range backupRoots(c, false) {
		if !strings.HasPrefix(r.Role, "opensearch-") {
			continue
		}
		if rel, err := filepath.Rel(l.Client, r.Path); err == nil && filepath.IsLocal(rel) {
			out[r.Role] = true
		}
	}
	return out
}
