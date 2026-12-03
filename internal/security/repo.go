// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

// dnf, yum and zypper accept any repomd.xml with a good signature, however
// old: they have nothing like apt's Valid-Until. So whoever controls what
// a server downloads could serve an old, signed copy of Signalith's rpm
// repository and hold it on an old release (SH-26). The repository's
// repomd.xml carries the time it was built as its revision, under its
// signature (deploy/repos/build.sh), and signalith.io rebuilds it every
// week, so the copy dnf last accepted says how far behind this server is.
// The check looks at that copy; it cannot stop a replay, only show one.

// RepoFacts is what this computer's package manager holds of Signalith's
// rpm repository. nil in Facts when the repository is not set up here.
type RepoFacts struct {
	// Config is the repository's .repo file.
	Config string
	// Cache is the newest copy of repomd.xml the package manager kept,
	// and Built the build time it carries; empty when none was found.
	Cache string
	Built time.Time
}

// repoMaxAge is how old the repository data may be: apt's Valid-Until
// gives the apt repository 14 days (deploy/repos/build.sh).
const repoMaxAge = 14 * 24 * time.Hour

// The .repo files the install steps make (docs/install-packages.md), and
// where dnf 4, dnf 5, yum and zypper keep a repository's repomd.xml.
var (
	repoConfigs = []string{"etc/yum.repos.d/signalith.repo", "etc/zypp/repos.d/signalith.repo"}
	repoCaches  = []string{
		"var/cache/dnf/signalith-*/repodata/repomd.xml",
		"var/cache/libdnf5/signalith-*/repodata/repomd.xml",
		"var/cache/yum/*/*/signalith/repomd.xml",
		"var/cache/zypp/raw/signalith/repodata/repomd.xml",
	}
	repoRevision = regexp.MustCompile(`<revision>\s*([0-9]{9,12})\s*</revision>`)
)

// repoFacts reads Signalith's rpm repository data under root ("/").
func repoFacts(root string) *RepoFacts {
	var out *RepoFacts
	for _, c := range repoConfigs {
		if st, err := os.Stat(filepath.Join(root, c)); err == nil && st.Mode().IsRegular() {
			out = &RepoFacts{Config: "/" + c}
			break
		}
	}
	if out == nil {
		return nil
	}
	for _, pattern := range repoCaches {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		for _, m := range matches {
			b, err := readSmall(m, 1<<20)
			if err != nil {
				continue
			}
			sub := repoRevision.FindSubmatch(b)
			if sub == nil {
				continue
			}
			sec, err := strconv.ParseInt(string(sub[1]), 10, 64)
			if err != nil {
				continue
			}
			if t := time.Unix(sec, 0).UTC(); t.After(out.Built) {
				out.Built = t
				rel, _ := filepath.Rel(root, m)
				out.Cache = "/" + filepath.ToSlash(rel)
			}
		}
	}
	return out
}

// readSmall reads a file of at most limit bytes.
func readSmall(name string, limit int64) ([]byte, error) {
	st, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, fs.ErrInvalid
	}
	return os.ReadFile(name)
}

// checkPackageRepo: host.package_repo, on Linux servers installed from
// Signalith's rpm repository.
func checkPackageRepo(f *Facts) *Check {
	r := f.PackageRepo
	if r == nil {
		return nil
	}
	refresh := "sudo dnf makecache --repo signalith"
	if filepath.Base(filepath.Dir(r.Config)) == "repos.d" && filepath.Base(filepath.Dir(filepath.Dir(r.Config))) == "zypp" {
		refresh = "sudo zypper refresh signalith"
	}
	fix := func(steps ...string) *Fix {
		return &Fix{Steps: steps, Commands: map[string]string{"linux": refresh}, Docs: doc(docSecRepo)}
	}
	if r.Cache == "" {
		return &Check{State: Unknown, Line: "Signalith's package repository is set up (" + r.Config + "), but this computer holds none of its data yet.",
			Fix: fix("Fetch it once, then re-check.")}
	}
	age := f.Now.Sub(r.Built)
	if age > repoMaxAge {
		return &Check{State: Attention,
			Line:    "The Signalith package repository data this computer last accepted was built " + ago(f.Now, r.Built) + ", so it may not see new releases.",
			Details: []string{"Read from " + r.Cache + ". signalith.io rebuilds the repository every week."},
			Fix: fix("Fetch the repository data again, then re-check.",
				"If it is still old while this computer reaches signalith.io, something on the way may be serving an old signed copy: compare with https://signalith.io/rpm/repodata/repomd.xml from another network, and with the latest release on the releases page.")}
	}
	return &Check{State: Good, Line: "The Signalith package repository data this computer last accepted was built " + ago(f.Now, r.Built) + "."}
}
