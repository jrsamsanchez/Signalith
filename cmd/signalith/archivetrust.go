// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/retention"
)

// trustLegacyArchives lists, after checking them, archives in folder
// whose manifest has no MAC, so that they restore without
// retention.allow_unauthenticated_archives (SH-32, CRYPTO-01). ids names
// them; all takes every one not listed yet. Each archive's file must
// match its manifest (checksum, event count, and for an encrypted one, a
// key here opens it), and no other archive may have the same file. Each
// is listed by the digest of its whole manifest, index and day included.
// Without yes it only shows what it would list, and the digest of that
// set; with yes, digest must be that digest, so that what is trusted is
// what the admin was shown. It leaves an audit line for the server.
func trustLegacyArchives(c *config.Config, folder string, ids []string, all, yes bool, digest string, out io.Writer, log *slog.Logger) error {
	if all == (len(ids) > 0) {
		return errors.New("name the archive IDs to trust, or -all for every archive without a MAC; list them with: signalith archive list")
	}
	if yes && digest == "" {
		return errors.New("-yes needs the -digest that the same command without -yes prints, after you have checked the archives it shows")
	}
	a := &retention.Archive{Dir: folder}
	archiveCrypto(a, c, nil)
	// A missing list is made only when something is trusted (and then
	// owned like the state folder): a dry run as root leaves nothing the
	// server could not read.
	file := legacyArchivesFile(c, folder)
	l, err := readLegacyList(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not read the list of archives from before MACs (%s): %w", file, err)
	}
	list, problems, err := a.ListFiles()
	if err != nil {
		return err
	}
	byID := map[string]retention.Manifest{}
	bySum := map[string][]string{}
	for _, m := range list {
		byID[m.ID] = m
		if m.SHA256 != "" {
			bySum[m.SHA256] = append(bySum[m.SHA256], m.ID)
		}
	}
	if all {
		for _, m := range list {
			if len(m.MAC) == 0 && !legacyArchive(file, m) {
				ids = append(ids, m.ID)
			}
		}
		if len(ids) == 0 {
			fmt.Fprintf(out, "Every archive in %s has a MAC or is trusted already; nothing to do.\n", folder)
			for _, p := range problems {
				fmt.Fprintln(out, "Problem:", p)
			}
			return nil
		}
	}
	// The file is read with the manifest check off: what is checked here
	// is that the file matches the manifest the admin is about to trust.
	check := *a
	check.AllowUnauthenticated = true
	encrypted := c.ArchiveEncryption()
	var ok []retention.Manifest
	var failed []string
	for _, id := range ids {
		m, found := byID[id]
		var why string
		switch {
		case !found:
			why = "no such archive in " + folder + " (or its manifest cannot be read; see signalith archive list)"
		case len(m.MAC) > 0:
			if err := a.Verify(m); err != nil {
				why = "its manifest has a MAC, and it does not read: " + err.Error()
			} else {
				fmt.Fprintf(out, "%s: its manifest has a valid MAC already; nothing to do.\n", id)
				continue
			}
		case legacyArchive(file, m):
			fmt.Fprintf(out, "%s: trusted already.\n", id)
			continue
		case len(bySum[m.SHA256]) > 1:
			// A genuine file is never the same as another archive's: this
			// one, or the other, is a copy under another index or day.
			why = "its file is the same as that of " + strings.Join(slices.DeleteFunc(slices.Clone(bySum[m.SHA256]), func(o string) bool { return o == id }), ", ") +
				", so one of them names another index or day than its file holds; remove the copy, then try again"
		case m.Encryption == "" && encrypted:
			why = "it is a plain archive and archives are encrypted here, so a plain one may stand in for an encrypted one; " +
				"it is not listed (restore it with -allow-unauthenticated if you know it is genuine)"
		default:
			if err := check.Verify(m); err != nil {
				why = "its file does not match its manifest: " + err.Error()
			}
		}
		if why != "" {
			failed = append(failed, id+": "+why)
			continue
		}
		ok = append(ok, m)
	}
	for _, f := range failed {
		fmt.Fprintln(out, "Not trusted:", f)
	}
	if len(ok) == 0 {
		if len(failed) > 0 {
			return fmt.Errorf("%d of %d archives cannot be trusted", len(failed), len(ids))
		}
		return nil
	}
	fmt.Fprintf(out, "\nThese archives have no MAC on their manifest. Trust them only if you know an earlier version of\nSignalith wrote them and nobody else could have written to %s since.\n"+
		"The dates written and created come from that folder too; check the index and days against your own records:\n\n", folder)
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tINDEX\tDAYS\tEVENTS\tENCRYPTED\tLISTED BY 0.4.2\tFILE WRITTEN\tCREATED (MANIFEST)")
	for _, m := range ok {
		written := "?"
		if st, err := os.Stat(filepath.Join(folder, m.File)); err == nil {
			written = st.ModTime().UTC().Format(time.DateTime)
		}
		enc, listed := "no", "-"
		if m.Encryption != "" {
			enc, listed = "yes", "no"
			if sum, found := l.Manifests[m.ID]; found && sum == m.SHA256 {
				listed = "yes"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", m.ID, m.Index, archiveSpan(m), m.Docs, enc, listed, written, m.Created.UTC().Format(time.DateTime))
	}
	tw.Flush()
	want := trustDigest(ok)
	if !yes {
		fmt.Fprintf(out, "\nDigest of these manifests: %s\n", want)
		return fmt.Errorf("nothing was trusted: check the archives above, then run the same command again with -yes -digest %s", want)
	}
	if digest != want {
		return errors.New("nothing was trusted: the archives above are not the ones the -digest was printed for (an archive was added, removed or changed since); check them again and use the digest the command prints now")
	}
	if l.Format < 3 {
		l.Plain = nil
	}
	if l.Plain == nil {
		l.Plain = map[string]string{}
	}
	if l.Encrypted == nil {
		l.Encrypted = map[string]string{}
	}
	if l.Dir == "" {
		l.Dir = folder
	}
	var trusted []string
	for _, m := range ok {
		if m.Encryption == "" {
			l.Plain[m.ID] = manifestDigest(m)
		} else {
			l.Encrypted[m.ID] = manifestDigest(m)
		}
		trusted = append(trusted, m.ID)
	}
	l.Format = legacyListFormat
	if err := writeLegacyList(file, l); err != nil {
		return fmt.Errorf("could not write the list of trusted archives (%s): %w", file, err)
	}
	slices.Sort(trusted)
	cliAudit(log, c.StateDir(), cliUser(), "legacy archives trusted", "folder", folder, "count", len(trusted),
		"archives", strings.Join(trusted, ","), "list", file)
	fmt.Fprintf(out, "\nTrusted %d %s, in %s; they restore without -allow-unauthenticated from now on (the server reads the list at each restore).\n"+
		"If the server uses another state folder (SIGNALITH_STATE_DIR in its service), run this again with that one set.\n",
		len(trusted), plural(len(trusted), "archive", "archives"), file)
	if len(failed) > 0 {
		return fmt.Errorf("%d of %d archives cannot be trusted", len(failed), len(ids))
	}
	return nil
}

// trustDigest is the digest of the manifests trust-legacy shows, which
// its -yes run must be given back.
func trustDigest(ms []retention.Manifest) string {
	lines := make([]string, 0, len(ms))
	for _, m := range ms {
		lines = append(lines, m.ID+" "+manifestDigest(m)+"\n")
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	return hex.EncodeToString(sum[:16])
}
