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

// Archives written before manifests had MACs (encrypted ones by 0.3.0 to
// 0.4.1, plain ones by any earlier version) have none. The encryption of
// a file names no index or day, so a MAC is what stops one day's archive
// standing in for another's (CRYPTO-01), and a plain file needs no key to
// make at all (SH-32). Such an archive restores without
// retention.allow_unauthenticated_archives only once an admin has checked
// it and listed it with signalith archive trust-legacy, which records the
// digest of its whole manifest (MACMessage, which covers the file's
// checksum too) in the server's state folder (which the archive folder's
// owner cannot write), so that not even the index or day a listed
// manifest names can change, and leaves an audit line. The server lists
// nothing by itself: 0.4.2 listed the encrypted archives it found at its
// first start by their file's checksum alone, which let a manifest keep
// its checksum and name another day, and let anyone who could write the
// folder before that start add an archive (that list is now only shown
// to the admin as a hint). The server says at every start how many
// archives without a MAC are not listed. Listed plain archives read only
// while archives are not encrypted: while they are, a plain archive needs
// a MAC or the override, as before.

// legacyArchiveList is the file legacyArchivesFile names.
type legacyArchiveList struct {
	Format int    `json:"format"`
	Dir    string `json:"dir"`
	// Manifests maps an encrypted archive's ID to its file's SHA-256, as
	// a server of 0.4.2 listed them by itself at its first start (formats
	// 1 to 3). It is no longer trusted: trust-legacy shows it as a hint.
	Manifests map[string]string `json:"manifests,omitempty"`
	// Plain maps a plain archive's ID to its manifestDigest (format 3 and
	// later; only signalith archive trust-legacy adds to it).
	Plain map[string]string `json:"plain,omitempty"`
	// Encrypted maps an encrypted archive's ID to its manifestDigest
	// (format 4; only signalith archive trust-legacy adds to it).
	Encrypted map[string]string `json:"encrypted,omitempty"`
}

// legacyListFormat is the format of the list trust-legacy writes. Format
// 2 lists (development builds only) filled Plain by themselves at the
// first start; their Plain entries are not trusted. Lists before format 4
// listed encrypted archives by their file's checksum alone, unchecked.
const legacyListFormat = 4

// manifestDigest is what an archive's manifest is listed by: the digest
// of everything its MAC would cover, file checksum, index and day
// included.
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

// legacyArchive reports whether m is on the list in file, with the
// manifest it was listed with.
func legacyArchive(file string, m retention.Manifest) bool {
	l, err := readLegacyList(file)
	if err != nil {
		return false
	}
	if m.SHA256 == "" {
		return false
	}
	list := l.Plain
	if m.Encryption != "" {
		list = l.Encrypted
	}
	sum, ok := list[m.ID]
	return ok && sum == manifestDigest(m)
}

// readLegacyList reads the list in file, leaving out what its format
// does not trust.
func readLegacyList(file string) (legacyArchiveList, error) {
	var l legacyArchiveList
	data, err := os.ReadFile(file)
	if err != nil {
		return l, err
	}
	if err := json.Unmarshal(data, &l); err != nil {
		return l, err
	}
	if l.Format < 3 {
		// A format 1 list never covered plain archives, and a format 2
		// list listed them without anyone checking them.
		l.Plain = nil
	}
	if l.Format < 4 {
		l.Encrypted = nil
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
	log.Warn("archived days without a MAC on their manifest (written before 0.4.2, encrypted or not) will not restore until you check them and run signalith archive trust-legacy (see docs/retention.md)",
		"folder", a.Dir, "count", len(ids), "archives", strings.Join(names, ", "))
}
