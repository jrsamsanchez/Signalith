// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/retention"
	"github.com/jrsamsanchez/signalith/internal/store"
)

const archiveUsage = `Usage:
  signalith archive list    [-c file] [-dir folder]
  signalith archive verify  [-c file] [-dir folder] [-allow-unauthenticated] <file or id>...
  signalith archive decrypt [-c file] [-dir folder] <file or id>...
  signalith archive restore [-c file] [-dir folder] [-keep-days N] [-confirm] [-offline [-force]] [-allow-unauthenticated] <file or id>...
  signalith archive trust-legacy [-c file] [-dir folder] [-yes -digest <digest>] (-all | <id>...)

An archived day is a <index>.ndjson.gz file with a <index>.json manifest
beside it. Name it by its file path or, for files in the archive folder,
by its ID (the file name without .ndjson.gz). Archives are encrypted
with this server's master key and, on servers that share their settings,
the cluster key; decrypt writes them to standard output as plain gzip,
for other tools: signalith archive decrypt <id> | zcat | head. The archive folder is
retention.archive_dir, SIGNALITH_ARCHIVE_DIR, or an "archive" folder next
to lookups.dir; -dir overrides it. Installs that set SIGNALITH_ARCHIVE_DIR
for the service (the systemd unit sets /var/lib/signalith/archive) need
the same here, or -dir.

On servers that share their archives (a cluster at level 4 or later),
restore asks the server that runs retention to restore the days and shows
its progress; -confirm restores even when the disk check asks first.
-offline restores from the files here instead, for when no server runs:
it is refused while a server that runs retention is up, unless -force.

Each manifest carries a MAC made with the master key and the cluster key,
so it cannot be changed without them. While archives are encrypted
(retention.encrypt_archives), a plain archive whose manifest no key here
authenticates is refused: it may be a forged file put in place of an
encrypted one. Archives written plain before encryption was turned on, or
before manifests had MACs, need -allow-unauthenticated here (verify and
-offline restore), or retention.allow_unauthenticated_archives: true in
the server's signalith.yaml for a restore through the server.

Archives written by an earlier version without a MAC on their manifest
(plain ones, and encrypted ones from before 0.4.2) restore once an admin
trusts them: trust-legacy checks each named archive's file against its
manifest and shows them with a digest; run again with -yes -digest
<digest> to record the digest of each manifest (index and days included)
in the server's state folder, with an audit line. Run it as the server's
account (or root), with the server's config, on each server that
restores from the folder. -all takes every archive without a MAC not
trusted yet. Plain archives are not trusted while archives are
encrypted.

restore installs Signalith's index template first, if it is missing, so restored days get
the same field types as live ones, even on a new OpenSearch.`

func cmdArchive(args []string) error {
	if len(args) == 0 {
		return errors.New(archiveUsage)
	}
	sub := args[0]
	fs := flag.NewFlagSet("archive "+sub, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, archiveUsage) }
	path := configFlag(fs)
	dir := fs.String("dir", "", "archive folder (default: from the config file)")
	keep := fs.Int("keep-days", retention.DefaultRestoreDays, "days a restored day stays searchable before retention may delete it again")
	confirm := fs.Bool("confirm", false, "restore even when the disk check asks first (servers that share their archives)")
	offline := fs.Bool("offline", false, "restore from the files here, not through the server that runs retention")
	force := fs.Bool("force", false, "with -offline, restore even while a server runs retention")
	unauth := fs.Bool("allow-unauthenticated", false, "read plain archives whose manifest no key here authenticates (written before encryption was turned on)")
	yes := fs.Bool("yes", false, "trust-legacy: record the archives, after showing them")
	all := fs.Bool("all", false, "trust-legacy: every archive without a MAC not trusted yet")
	digest := fs.String("digest", "", "trust-legacy: with -yes, the digest the run without -yes printed")
	fs.Parse(args[1:])
	c, err := config.Load(*path)
	if err != nil {
		return err
	}
	if *unauth {
		c.Retention.AllowUnauthenticatedArchives = true
	}
	folder := c.ArchiveDir()
	if *dir != "" {
		folder = *dir
	}
	switch sub {
	case "list":
		return archiveList(folder)
	case "trust-legacy":
		return trustLegacyArchives(c, folder, fs.Args(), *all, *yes, *digest, os.Stdout, newLogger(os.Stderr))
	case "verify":
		return archiveEach(c, folder, fs.Args(), func(a *retention.Archive, m retention.Manifest) error {
			if err := a.Verify(m); err != nil {
				return err
			}
			fmt.Printf("%s: OK, %d events, sha256 %s\n", m.File, m.Docs, m.SHA256)
			return nil
		})
	case "decrypt":
		return archiveEach(c, folder, fs.Args(), func(a *retention.Archive, m retention.Manifest) error {
			return archiveDecrypt(a, m, os.Stdout)
		})
	case "restore":
		if *keep < 1 || *keep > retention.MaxRestoreDays {
			return fmt.Errorf("-keep-days must be between 1 and %d", retention.MaxRestoreDays)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		cl := newStore(c)
		hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, herr := cl.Health(hctx)
		if herr == nil {
			// Without the template, OpenSearch would guess field types (text
			// instead of keyword), and searches and stats on these days
			// would not work like on others. Starting the server later does
			// not fix indices that already exist.
			// One already there from this version or a later one, which a
			// server may have saved, is left as it is.
			_, herr = ingest.RestoreIndexTemplate(hctx, cl, c.OpenSearch.IndexPrefix, c.OpenSearch.EventIndexSettings(), nil)
			if herr != nil {
				herr = fmt.Errorf("could not install the index template, so nothing was restored: %w", herr)
			}
		} else {
			herr = errors.New(store.Unusable(herr))
		}
		cancel()
		if herr != nil {
			return herr
		}
		ac, err := openArchiveCluster(ctx, c, cl, os.Stderr)
		if err != nil {
			return err
		}
		if ac != nil && !*offline {
			if len(fs.Args()) == 0 {
				return errors.New("name at least one archive ID; list them with: signalith archive list")
			}
			return ac.restore(ctx, fs.Args(), *keep, *confirm, os.Stdout)
		}
		if *offline {
			if err := ac.offlineAllowed(*force); err != nil {
				return err
			}
		}
		until := time.Now().UTC().AddDate(0, 0, *keep).Format(time.DateOnly)
		return archiveEach(c, folder, fs.Args(), func(a *retention.Archive, m retention.Manifest) error {
			if cat, _, ok := retention.ParseIndex(c.OpenSearch.IndexPrefix, m.Index); !ok || cat != m.Category {
				return fmt.Errorf("it was archived from %s, which is not a %s-* daily index", m.Index, c.OpenSearch.IndexPrefix)
			}
			mgr := &retention.Manager{Cluster: retention.NewOpenSearch(cl), Prefix: c.OpenSearch.IndexPrefix, Archive: a}
			fmt.Printf("Restoring %s (%d events) into %s...\n", m.File, m.Docs, m.Index)
			last := time.Now()
			n, err := mgr.RestoreArchive(ctx, m, until, func(done int64) {
				if time.Since(last) > 5*time.Second {
					fmt.Printf("  %d of %d events\n", done, m.Docs)
					last = time.Now()
				}
			})
			if err != nil {
				return err
			}
			fmt.Printf("Restored %d events into %s; it stays searchable until %s.\n", n, m.Index, until)
			return nil
		})
	default:
		return fmt.Errorf("unknown archive command %q\n\n%s", sub, archiveUsage)
	}
}

func archiveList(folder string) error {
	a := &retention.Archive{Dir: folder}
	list, problems, err := a.List()
	if err != nil {
		return err
	}
	fmt.Printf("Archive folder: %s\n\n", folder)
	if _, err := os.Stat(folder); errors.Is(err, os.ErrNotExist) {
		fmt.Println("That folder does not exist yet. If the server archives elsewhere (systemd installs")
		fmt.Println("use /var/lib/signalith/archive), name that folder with -dir, or set")
		fmt.Println("SIGNALITH_ARCHIVE_DIR as the server does.")
		return nil
	}
	if len(list) == 0 {
		fmt.Println("No archived days.")
	} else {
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "DAYS\tCATEGORY\tEVENTS\tSIZE\tID")
		var total int64
		days, months := 0, 0
		for _, m := range list {
			name := m.Category
			if c, ok := retention.CategoryByID(m.Category); ok {
				name = c.Name
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", archiveSpan(m), name, m.Docs, humanBytes(m.Bytes), m.ID)
			total += m.Bytes
			if _, _, _, ok := m.MonthSpan(); ok {
				months++
			} else {
				days++
			}
		}
		tw.Flush()
		fmt.Printf("\n%s, %s.\n", archiveCount(days, months), humanBytes(total))
	}
	for _, p := range problems {
		fmt.Println("Problem:", p)
	}
	return nil
}

// archiveSpan is what an archive holds: its day, or for the archive of a
// monthly index, the month and its first and last days.
func archiveSpan(m retention.Manifest) string {
	if month, first, last, ok := m.MonthSpan(); ok {
		return month + " (" + first + ".." + last + ")"
	}
	return m.Day
}

// archiveCount counts archived days and months, as "3 archived days and
// 1 archived month".
func archiveCount(days, months int) string {
	count := func(n int, what string) string {
		if n == 1 {
			return "1 archived " + what
		}
		return fmt.Sprintf("%d archived %ss", n, what)
	}
	switch {
	case months == 0:
		return count(days, "day")
	case days == 0:
		return count(months, "month")
	}
	return count(days, "day") + " and " + count(months, "month")
}

// archiveDecrypt writes the archive m as plain gzip to w. A plain archive
// is copied as it is.
func archiveDecrypt(a *retention.Archive, m retention.Manifest, w io.Writer) error {
	f, err := os.Open(filepath.Join(a.Dir, m.File))
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if m.Encryption != "" {
		if a.Unseal == nil {
			return fmt.Errorf("the archive is encrypted (%s) and this server cannot decrypt it", m.Encryption)
		}
		if r, err = a.Unseal(f); err != nil {
			return err
		}
	}
	_, err = io.Copy(w, r)
	return err
}

// archiveEach runs fn for each named archive, reporting every failure.
func archiveEach(c *config.Config, folder string, names []string, fn func(*retention.Archive, retention.Manifest) error) error {
	if len(names) == 0 {
		return errors.New("name at least one archive file or ID; list them with: signalith archive list")
	}
	failed := 0
	for _, name := range names {
		a, id := &retention.Archive{Dir: folder}, name
		if strings.ContainsAny(name, `/\`) || strings.HasSuffix(name, ".ndjson.gz") || strings.HasSuffix(name, ".json") {
			a.Dir = filepath.Dir(name)
			id = strings.TrimSuffix(strings.TrimSuffix(filepath.Base(name), ".ndjson.gz"), ".json")
		}
		archiveCrypto(a, c, nil)
		m, err := a.Get(id)
		if err == nil {
			err = fn(a, m)
		}
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d failed", failed, len(names))
	}
	return nil
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
