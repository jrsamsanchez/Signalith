// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jrsamsanchez/signalith/internal/archivecrypt"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/retention"
	"github.com/jrsamsanchez/signalith/internal/secrets"
	"github.com/jrsamsanchez/signalith/internal/securefile"
	"github.com/jrsamsanchez/signalith/internal/shared"
)

// Archive files are encrypted (internal/archivecrypt) with a key of their
// own, which is kept in the file encrypted with this server's master key
// and, on servers that share their settings, with the cluster key too, so
// that any server of the cluster can read any archive. Archives are read
// with every key this server has: the master key, the previous one kept
// after a rotation, and the cluster keys in its state folder.

// manifestMACField is what archive manifests are authenticated as.
const manifestMACField = "retention.archive_manifest"

// archiveCrypto makes a encrypt the archives it writes, unless
// retention.encrypt_archives is false, and read encrypted ones. cluster,
// when set, gives the cluster key in use now, nil when there is none.
func archiveCrypto(a *retention.Archive, c *config.Config, cluster func() *secrets.Key) {
	if a == nil {
		return
	}
	keys := c.Keyring()
	store := shared.KeyStore{Dir: c.StateDir(), Master: keys}
	a.Unseal = func(r io.Reader) (io.Reader, error) {
		openers := []secrets.Opener{keys}
		if cluster != nil {
			if k := cluster(); k != nil {
				openers = append(openers, k)
			}
		}
		// Cluster keys this server joined with earlier, still kept.
		if saved, err := store.ClusterKeys(); err == nil {
			for _, k := range saved {
				openers = append(openers, k.SecretsKey())
			}
		}
		return archivecrypt.Unseal(r, secrets.Chain(openers...))
	}
	// Manifests are authenticated with the same keys, encrypted or not, so
	// that a manifest cannot be rewritten to call an encrypted archive
	// plain, and a plain archive cannot be put in the folder by someone
	// without the keys (SH-32).
	encrypt := c.ArchiveEncryption()
	a.MAC = func(msg []byte) ([]string, error) {
		// The master key is made if there is none yet, as Seal does when
		// archives are encrypted: a manifest without a MAC would not read
		// back.
		var macs []string
		tag, err := keys.MACOrCreate(manifestMACField, msg)
		switch {
		case err == nil:
			macs = append(macs, tag)
		case encrypt:
			// Seal needs the master key too.
			return nil, err
		}
		if cluster != nil {
			if k := cluster(); k != nil {
				macs = append(macs, k.MAC(manifestMACField, msg))
			}
		}
		if len(macs) == 0 {
			return nil, err
		}
		return macs, nil
	}
	a.Authenticate = func(msg []byte, macs []string) (bool, error) {
		checkers := []interface {
			CheckMAC(field string, msg []byte, tag string) error
		}{keys}
		if cluster != nil {
			if k := cluster(); k != nil {
				checkers = append(checkers, k)
			}
		}
		if saved, err := store.ClusterKeys(); err == nil {
			for _, k := range saved {
				checkers = append(checkers, k.SecretsKey())
			}
		}
		ok := false
		for _, tag := range macs {
			for _, ch := range checkers {
				err := ch.CheckMAC(manifestMACField, msg, tag)
				if err == nil {
					ok = true
					break
				}
				if !errors.Is(err, secrets.ErrMACKey) {
					return false, err
				}
			}
		}
		return ok, nil
	}
	a.RequireAuthenticated = encrypt
	a.AllowUnauthenticated = c.Retention.AllowUnauthenticatedArchives
	legacy := legacyArchivesFile(c, a.Dir)
	a.Legacy = func(m retention.Manifest) bool { return legacyArchive(legacy, m) }
	if !encrypt {
		return
	}
	a.Encryption = archivecrypt.Scheme
	a.Seal = func(w io.Writer) (io.WriteCloser, []string, error) {
		wrappers := []archivecrypt.Wrapper{keys}
		if cluster != nil {
			if k := cluster(); k != nil {
				wrappers = append(wrappers, k)
			}
		}
		return archivecrypt.Seal(w, wrappers...)
	}
}

// clusterKey is the cluster key in use now, nil when this server has
// none.
func (r *runner) clusterKey() *secrets.Key {
	if r.shared == nil {
		return nil
	}
	if k := r.shared.Hub().Keys().Active(); k != nil {
		return k.SecretsKey()
	}
	return nil
}

// archivesNeedKey refuses when an archive in the archive folder was
// encrypted with the master key kid alone, so removing that key would
// make it unreadable. Archives also encrypted with a cluster key are
// left out: the cluster key still opens them.
func archivesNeedKey(c *config.Config, kid, file string) error {
	// The manifests are read as they are, whether or not their data files
	// are still beside them.
	dir := c.ArchiveDir()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the previous master key was not removed: the archive folder %s cannot be read to check whether archives need it: %w", dir, err)
	}
	var need []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var m retention.Manifest
		if json.Unmarshal(b, &m) != nil || m.Format != retention.ArchiveFormat || m.Encryption == "" || m.KID == "" {
			continue
		}
		if ids := strings.Split(m.KID, ","); !slices.ContainsFunc(ids, func(id string) bool { return id != kid }) {
			need = append(need, m.ID)
		}
	}
	slices.Sort(need)
	if len(need) == 0 {
		return nil
	}
	names := need
	if len(names) > 5 {
		names = append(slices.Clone(names[:5]), fmt.Sprintf("and %d more", len(need)-5))
	}
	return fmt.Errorf("the previous master key was not removed: %d archived %s in %s %s encrypted with it and would no longer open: %s. "+
		"Keep the previous key as long as you keep those archives (move its file, %s, only together with a backup of them)",
		len(need), plural(len(need), "day", "days"), dir, plural(len(need), "is", "are"), strings.Join(names, ", "), file)
}

// Encrypted archives written before manifests had MACs (0.3.0 to 0.4.1)
// have none, and the encryption of their files names no index or day, so
// a MAC is what stops one day's archive standing in for another's
// (CRYPTO-01). So that upgrading keeps them readable without an override,
// the server lists them the first time a version with MACs starts, in its
// state folder (which the archive folder's owner cannot write): each such
// archive's ID and checksum. A manifest without a MAC is then accepted
// only when it is on that list with the same checksum; any other needs
// retention.allow_unauthenticated_archives.
//
// Plain archives without a MAC are not listed on their own (SH-32): a
// plain file needs no key to make, so anything in the folder when the
// server first started would have been accepted for good. An admin lists
// them instead, after checking them, with signalith archive trust-legacy,
// which records the digest of each one's whole manifest (MACMessage), so
// not even the day a listed manifest names can change, and leaves an
// audit line. The server says at every start how many archives without a
// MAC are not listed. Listed plain archives read only while archives are
// not encrypted: while they are, a plain archive needs a MAC or the
// override, as before.

// legacyArchiveList is the file legacyArchivesFile names.
type legacyArchiveList struct {
	Format int    `json:"format"`
	Dir    string `json:"dir"`
	// Manifests maps an encrypted archive's ID to its file's SHA-256.
	Manifests map[string]string `json:"manifests"`
	// Plain maps a plain archive's ID to the SHA-256 of its manifest's
	// MACMessage (format 3; only signalith archive trust-legacy adds to
	// it).
	Plain map[string]string `json:"plain,omitempty"`
}

// legacyListFormat is the format of the list recordLegacyArchives writes.
// Format 2 lists (development builds only) filled Plain by themselves at
// the first start; their Plain entries are not trusted.
const legacyListFormat = 3

// manifestDigest is what a plain archive's manifest is listed by.
func manifestDigest(m retention.Manifest) string {
	sum := sha256.Sum256(m.MACMessage())
	return hex.EncodeToString(sum[:])
}

// legacyArchivesFile is the list of an archive folder's encrypted
// archives without MACs, in the state folder.
func legacyArchivesFile(c *config.Config, dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(c.StateDir(), "archive-legacy-"+hex.EncodeToString(sum[:6])+".json")
}

// legacyArchive reports whether m is on the list in file.
func legacyArchive(file string, m retention.Manifest) bool {
	l, err := readLegacyList(file)
	if err != nil {
		return false
	}
	if m.Encryption == "" {
		sum, ok := l.Plain[m.ID]
		return ok && sum == manifestDigest(m)
	}
	sum, ok := l.Manifests[m.ID]
	return ok && m.SHA256 != "" && sum == m.SHA256
}

func readLegacyList(file string) (legacyArchiveList, error) {
	var l legacyArchiveList
	data, err := os.ReadFile(file)
	if err != nil {
		return l, err
	}
	if err := json.Unmarshal(data, &l); err != nil {
		return l, err
	}
	if l.Format < legacyListFormat {
		// A format 1 list never covered plain archives, and a format 2
		// list listed them without anyone checking them.
		l.Plain = nil
	}
	return l, nil
}

// writeLegacyList replaces the list in file with l, owned like the state
// folder, so that a server running under its own account still reads a
// list an admin wrote as root.
func writeLegacyList(file string, l legacyArchiveList) error {
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	if err := securefile.WriteFile(file, append(data, '\n')); err != nil {
		return err
	}
	giveToOwnerOf(file, filepath.Dir(file))
	return nil
}

// untrustedLegacyArchives returns the IDs of a's archives whose manifest
// has no MAC and is not on the list, for the warning at start.
func untrustedLegacyArchives(a *retention.Archive, c *config.Config) ([]string, error) {
	if a == nil || a.Dir == "" {
		return nil, nil
	}
	list, _, err := a.ListFiles()
	if err != nil {
		return nil, err
	}
	file := legacyArchivesFile(c, a.Dir)
	var out []string
	for _, m := range list {
		if len(m.MAC) == 0 && !legacyArchive(file, m) {
			out = append(out, m.ID)
		}
	}
	slices.Sort(out)
	return out, nil
}

// warnUntrustedArchives logs, at start, the archives that will not
// restore until an admin checks them and runs signalith archive
// trust-legacy.
func warnUntrustedArchives(log interface{ Warn(string, ...any) }, a *retention.Archive, c *config.Config) {
	ids, err := untrustedLegacyArchives(a, c)
	if err != nil || len(ids) == 0 {
		return
	}
	names := ids
	if len(names) > 5 {
		names = append(slices.Clone(names[:5]), fmt.Sprintf("and %d more", len(ids)-5))
	}
	log.Warn("archived days without a MAC on their manifest will not restore until you check them and run signalith archive trust-legacy (see docs/retention.md)",
		"folder", a.Dir, "count", len(ids), "archives", strings.Join(names, ", "))
}

// recordLegacyArchives writes the list of a's encrypted archives without
// MACs, once: the first time a server of a version with MACs starts with
// this archive folder. A list of an earlier format keeps its encrypted
// archives as they were listed then. Plain archives are never added here
// (SH-32): see trustLegacyArchives. Later archives always have MACs.
func recordLegacyArchives(a *retention.Archive, c *config.Config) error {
	if a == nil || a.Dir == "" {
		return nil
	}
	file := legacyArchivesFile(c, a.Dir)
	prev, err := readLegacyList(file)
	switch {
	case err == nil && prev.Format >= legacyListFormat:
		return nil
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return err
	}
	upgrade := err == nil
	l := legacyArchiveList{Format: legacyListFormat, Dir: a.Dir, Manifests: map[string]string{}, Plain: map[string]string{}}
	if upgrade {
		// The encrypted archives stay as they were listed then.
		l.Dir = prev.Dir
		for id, sum := range prev.Manifests {
			l.Manifests[id] = sum
		}
		return writeLegacyList(file, l)
	}
	list, _, err := a.ListFiles()
	if err != nil {
		// Try again at the next start rather than list nothing.
		return err
	}
	for _, m := range list {
		if len(m.MAC) == 0 && m.Encryption != "" {
			l.Manifests[m.ID] = m.SHA256
		}
	}
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, werr := f.Write(append(data, '\n'))
	if err := f.Close(); werr == nil {
		werr = err
	}
	return werr
}
