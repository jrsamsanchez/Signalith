// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/oslocal"
	"github.com/jrsamsanchez/signalith/internal/ospki"
	"github.com/jrsamsanchez/signalith/internal/retention"
	"github.com/jrsamsanchez/signalith/internal/securefile"
	"github.com/jrsamsanchez/signalith/internal/snapshots"
)

const opensearchUsage = `usage:
  signalith opensearch install [-zip FILE] [-proxy HOST:PORT] [-heap SIZE]
                                             install or upgrade the OpenSearch Signalith runs on this computer
  signalith opensearch remove                remove it, keeping its data
  signalith opensearch status                show what is installed
  signalith opensearch adopt -c CONFIG       on an upgrade: install it when CONFIG's OpenSearch was never set up
  signalith opensearch snapshot-role on|off  give Signalith the role scheduled snapshots need, or take it away
  signalith opensearch snapshot create [NAME] | list | restore NAME | delete NAME
                                             take, list, restore or delete snapshots of Signalith's indices
  signalith opensearch audit-retention DAYS  keep the audit records DAYS days (0: forever), then OpenSearch deletes them

The Windows installer runs these; on Linux, run them as root after
installing Signalith's package (docs/install-packages.md). install
downloads OpenSearch ` + oslocal.Version + ` for this system and checks its SHA-512;
-zip uses a copy of that file instead, for a computer without internet
access; -proxy downloads through a proxy (by default the computer's own
proxy setting is used). -heap sets OpenSearch's Java heap, such as 4g
(1 GB to 31 GB, at most half of this computer's memory), or auto for a
quarter of the memory, 1 to 8 GB; later runs without -heap keep it.
adopt installs it the same way, and points CONFIG at it, only when
CONFIG still has the address older installers wrote (plain http on this
computer, port 9200, no sign-in) and nothing answers there. On Linux,
install also sets Signalith to use it. snapshot-role on gives Signalith's
certificates the signalith_snapshots role, which lets it take and delete
snapshots, for scheduled snapshots (docs/backup.md), and registers the
snapshots folder as the repository "signalith"; off takes the role away.
snapshot keeps snapshots of Signalith's indices in that folder
(` + "`signalith opensearch snapshot`" + ` alone explains it).
Install and upgrade also store this version's roles (roles.yml and
roles_mapping.yml) and make the audit retention policy, 400 days, if
there is none: neither of Signalith's logins may delete audit records,
so OpenSearch does (docs/audit.md). audit-retention changes it.
`

// settingsCurrent says whether opensearch.yml is the one this Signalith
// writes for port.
func settingsCurrent(l oslocal.Layout, port int) bool {
	b, err := os.ReadFile(filepath.Join(l.Config(), "opensearch.yml"))
	return err == nil && string(b) == oslocal.Settings(l, port)
}

// localOpenSearch is what installing OpenSearch needs from the system.
type localOpenSearch interface {
	// prepare makes Data private and checks home may be changed only by
	// administrators, before anything there is used.
	prepare(l oslocal.Layout, home string) error
	exists() bool
	stop() error
	remove() error
	// install creates the service for the program in home, running as its
	// own account, which it gives the folders OpenSearch writes to.
	install(l oslocal.Layout, home string) error
	start() error
	securityAdmin(l oslocal.Layout, home string, port int) error
	memoryMB() uint64
}

func cmdOpenSearch(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, opensearchUsage)
		return errors.New("an opensearch command is required")
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet("opensearch "+cmd, flag.ExitOnError)
	def := oslocal.DefaultLayout()
	var l oslocal.Layout
	fs.StringVar(&l.Home, "home", def.Home, "folder for OpenSearch's program")
	fs.StringVar(&l.Data, "data", def.Data, "folder for OpenSearch's config, data and logs")
	fs.StringVar(&l.Client, "client", def.Client, "folder for Signalith's certificate for OpenSearch")
	zip := fs.String("zip", "", "the OpenSearch "+oslocal.Version+" release file for this system ("+oslocal.File()+") to install, instead of downloading it")
	proxy := fs.String("proxy", "", "the proxy to download through (host:port); by default the computer's own proxy setting")
	heapFlag := fs.String("heap", "", "OpenSearch's Java heap, such as 4g or 4096m, or auto (a quarter of this computer's memory, 1 to 8 GB); empty keeps the one chosen before")
	path := configFlag(fs)
	fs.Parse(args)
	heap := heapKept
	if *heapFlag != "" {
		mb, err := oslocal.ParseHeap(*heapFlag)
		if err != nil {
			return err
		}
		heap = mb
	}
	sys, err := newLocalOpenSearch()
	if err != nil {
		return err
	}
	client, err := oslocal.Client(*proxy)
	if err != nil {
		return err
	}
	installPrefix = prefixIn(*path)
	// These leave an audit line in the state folder of the config: one
	// that cannot be read would leave none, so they stop (N6). remove
	// does not, as an uninstall may run it after the config is gone.
	switch cmd {
	case "snapshot", "audit-retention", "snapshot-role":
		if _, err := config.LoadFileOnly(*path); err != nil {
			return fmt.Errorf("could not read Signalith's config, whose server records who ran this command: %w (give it with -c)", err)
		}
	}
	switch cmd {
	case "install":
		if err := installOpenSearch(context.Background(), os.Stdout, sys, l, *zip, client, heap); err != nil {
			return err
		}
		return afterOpenSearchInstall(os.Stdout, l)
	case "adopt":
		applyServiceEnv(*path)
		c, err := loadConfig(*path, newLogger(os.Stderr))
		if err != nil {
			return err
		}
		return adoptOpenSearch(context.Background(), os.Stdout, sys, l, *zip, client, heap, *path, c, answers)
	case "remove":
		return removeOpenSearch(os.Stdout, sys, l)
	case "snapshot-role":
		if fs.NArg() != 1 || fs.Arg(0) != "on" && fs.Arg(0) != "off" {
			return errors.New("usage: signalith opensearch snapshot-role on|off")
		}
		st, err := oslocal.LoadState(l)
		if err != nil {
			return err
		}
		if st == nil {
			return errors.New("Signalith has not installed OpenSearch on this computer; on another OpenSearch, map the signalith_snapshots role yourself (docs/backup.md)")
		}
		admin, err := openSearchClient(filepath.Join(l.CA(), ospki.RootCAFile), filepath.Join(l.CA(), ospki.AdminCertFile), filepath.Join(l.CA(), ospki.AdminKeyFile))
		if err != nil {
			return err
		}
		if err := setSnapshotRole(os.Stdout, admin, st.URL(), fs.Arg(0) == "on"); err != nil || fs.Arg(0) == "off" {
			return err
		}
		// The snapshots folder, as the repository scheduled snapshots use
		// by default.
		local := localAdmin(l, st.Port)
		defer local.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := registerSnapshots(ctx, local, l); err != nil {
			return err
		}
		fmt.Printf("The snapshots folder %s is registered as the repository %q.\n", l.Snapshots(), oslocal.SnapshotRepository)
		return nil
	case "snapshot":
		return cmdOpenSearchSnapshot(os.Stdout, l, fs.Args(), installPrefix, *path)
	case "audit-retention":
		days, err := strconv.Atoi(fs.Arg(0))
		if fs.NArg() != 1 || err != nil || days < 0 || days > retention.MaxKeepDays {
			return errors.New("usage: signalith opensearch audit-retention DAYS (0 keeps the audit records forever)")
		}
		st, err := oslocal.LoadState(l)
		if err != nil {
			return err
		}
		if st == nil {
			return errors.New("Signalith has not installed OpenSearch on this computer; on another OpenSearch, change the audit retention policy with its admin login (docs/audit.md)")
		}
		admin := localAdmin(l, st.Port)
		defer admin.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return setAuditRetention(ctx, os.Stdout, admin, installPrefix, days)
	case "status":
		st, err := oslocal.LoadState(l)
		if err != nil {
			return err
		}
		fmt.Printf("Release installed: %s, SHA-512 %s\n", oslocal.URL(), oslocal.SHA512())
		if st == nil {
			fmt.Println("Signalith has not installed OpenSearch on this computer.")
			return nil
		}
		fmt.Printf("OpenSearch %s at %s, the %s service (there: %v)\n", st.Version, st.URL(), oslocal.ServiceName, sys.exists())
		if st.HeapMB > 0 {
			fmt.Printf("Java heap: %d MB, chosen with -heap\n", st.HeapMB)
		} else {
			fmt.Printf("Java heap: %d MB, a quarter of this computer's memory (choose another with -heap)\n", oslocal.HeapMB(sys.memoryMB()))
		}
		if oslocal.Newer(oslocal.Version, st.Version) {
			fmt.Printf("This Signalith installs OpenSearch %s; upgrade to it with: signalith opensearch install\n", oslocal.Version)
		}
		return nil
	}
	fmt.Fprint(os.Stderr, opensearchUsage)
	return fmt.Errorf("unknown opensearch command %q", cmd)
}

// installPrefix is opensearch.index_prefix of the config install and
// adopt run for, which names the audit retention policy.
var installPrefix = "signalith"

// prefixIn returns opensearch.index_prefix of the config file at path,
// or "signalith" when it cannot be read.
func prefixIn(path string) string {
	if c, err := config.LoadFileOnly(path); err == nil && c.OpenSearch.IndexPrefix != "" {
		return c.OpenSearch.IndexPrefix
	}
	return "signalith"
}

// securityAfterInstall stores this version's roles and the audit
// retention policy. OpenSearch runs on without them, with the roles it
// had, so a failure is said, not fatal: the next install or upgrade tries
// again.
func securityAfterInstall(ctx context.Context, out io.Writer, l oslocal.Layout, port int) {
	sctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := applyLocalSecurity(sctx, out, l, port, installPrefix); err != nil {
		fmt.Fprintf(out, "Warning: could not store this version's OpenSearch roles and audit retention policy (%v). "+
			"Run signalith opensearch install again to retry.\n", err)
	}
}

// setSnapshotRole maps the signalith_snapshots role to Signalith's
// certificates, or removes the mapping, with OpenSearch's admin
// certificate (admin). roles_mapping.yml leaves it out, since it lets
// Signalith delete snapshots, until scheduled snapshots are wanted.
func setSnapshotRole(out io.Writer, admin *http.Client, url string, on bool) error {
	method, body := http.MethodDelete, ""
	if on {
		method, body = http.MethodPut, `{"users":["`+ospki.ClientName+`","`+ospki.ServerClientPrefix+`*"]}`
	}
	req, err := http.NewRequest(method, url+"/_plugins/_security/api/rolesmapping/"+snapshots.Role, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := admin.Do(req)
	if err != nil {
		return fmt.Errorf("OpenSearch does not answer at %s: %w", url, err)
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	switch {
	case !on && resp.StatusCode == http.StatusNotFound:
		fmt.Fprintln(out, "Signalith did not have the snapshot role.")
		return nil
	case resp.StatusCode/100 != 2:
		return fmt.Errorf("OpenSearch refused the change (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	case on:
		fmt.Fprintln(out, "Signalith may now take and delete snapshots. Register a snapshot repository and turn on scheduled snapshots in Settings > Server > Backups (docs/backup.md).")
	default:
		fmt.Fprintln(out, "Signalith may no longer take or delete snapshots. Turn scheduled snapshots off in Settings > Server > Backups, and delete its policy if it is still there (docs/backup.md).")
	}
	return nil
}

// installOpenSearch installs OpenSearch, or upgrades the one installed
// before to the pinned version, and waits until it answers with its
// security settings loaded. Its config, data and certificates are kept.
// heap is the Java heap in MB chosen with -heap, 0 for automatic, or
// heapKept for the one chosen before.
func installOpenSearch(ctx context.Context, out io.Writer, sys localOpenSearch, l oslocal.Layout, zip string, client *http.Client, heap int) error {
	return installOpenSearchFrom(ctx, out, sys, l, zip, client, heap, oslocal.FirstPort)
}

// heapKept is installOpenSearch's heap when -heap is not given: the heap
// chosen before, or automatic on a new install.
const heapKept = -1

// installOpenSearchFrom is installOpenSearch with a new install taking
// the first free port from firstPort.
func installOpenSearchFrom(ctx context.Context, out io.Writer, sys localOpenSearch, l oslocal.Layout, zip string, client *http.Client, heap, firstPort int) error {
	st, err := oslocal.LoadState(l)
	if err != nil {
		return err
	}
	// fresh is a new install: it unpacks the release it checked, never a
	// program someone left in Home.
	fresh := st == nil
	// The heap, checked before anything is changed: one given with -heap
	// must suit this computer, and one chosen before that no longer does
	// (the computer has less memory now) gives way to the automatic one.
	total := sys.memoryMB()
	kept := 0
	if st != nil {
		kept = st.HeapMB
	}
	chosen := kept
	if heap != heapKept {
		chosen = heap
		if heap > 0 {
			if err := oslocal.CheckHeap(heap, total); err != nil {
				return err
			}
		}
	} else if kept > 0 {
		if err := oslocal.CheckHeap(kept, total); err != nil {
			fmt.Fprintf(out, "Warning: the Java heap chosen before, %d MB, no longer suits this computer (%v); using a quarter of its memory instead.\n", kept, err)
			chosen = 0
		}
	}
	// Too little memory: a new install stops unless a heap was chosen for
	// it, and an upgrade or a repair carries on with a warning.
	if w := oslocal.MemoryWarning(total); w != "" {
		if fresh && heap == heapKept {
			return fmt.Errorf("%s. Give OpenSearch more memory, or to install anyway choose its heap: "+
				"signalith opensearch install -heap 1g (the Windows installer: OPENSEARCHHEAP=1g)", w)
		}
		fmt.Fprintln(out, "Warning: "+w+".")
	}
	heapMB, keptMB := chosen, kept
	if heapMB == 0 {
		heapMB = oslocal.HeapMB(total)
	}
	if keptMB == 0 {
		keptMB = oslocal.HeapMB(total)
	}
	if fresh || chosen != kept {
		fmt.Fprintf(out, "OpenSearch's Java heap: %d MB.\n", heapMB)
	}
	if fresh {
		// A new install starts from an empty folder: files someone left
		// there are not trusted.
		if entries, err := os.ReadDir(l.Data); err == nil && len(entries) > 0 {
			return fmt.Errorf("%s already has files in it, but Signalith did not install OpenSearch there. Check what is in it, "+
				"move it aside (or delete it if you don't need it), and run the installer again", l.Data)
		}
		if err := sys.prepare(l, ""); err != nil {
			return err
		}
		port, err := oslocal.FreePort(firstPort)
		if err != nil {
			return err
		}
		// From here on, this is an OpenSearch Signalith installs: a run
		// again (after a failure, an upgrade or a repair) carries on with
		// it, on the same port.
		st = &oslocal.State{Version: oslocal.Version, Port: port, HeapMB: chosen}
		if err := oslocal.SaveState(l, *st); err != nil {
			return err
		}
	} else if err := sys.prepare(l, ""); err != nil {
		return err
	}
	version := oslocal.Version
	if oslocal.Newer(st.Version, version) {
		// Never down: an older OpenSearch cannot read a newer one's data.
		version = st.Version
	}
	home := l.VersionHome(version)
	// opensearch.yml as this Signalith writes it: an upgrade of Signalith
	// that changes it (such as path.repo, added for snapshots) writes it
	// and the service again.
	if !fresh && st.Version == version && chosen == kept && sys.exists() && settingsCurrent(l, st.Port) {
		if _, err := os.Stat(filepath.Join(home, "bin")); err == nil {
			fmt.Fprintf(out, "OpenSearch %s is installed; checking it runs.\n", version)
			// An upgrade of Signalith alone may bring certificates it
			// lacks, such as the audit certificate.
			if err := oslocal.MakeCerts(l, time.Now()); err != nil {
				return fmt.Errorf("making OpenSearch's certificates: %w", err)
			}
			if err := sys.prepare(l, home); err != nil {
				return err
			}
			if err := sys.start(); err != nil {
				return err
			}
			if err := waitOpenSearch(ctx, out, sys, l, home, st.Port); err != nil {
				return err
			}
			securityAfterInstall(ctx, out, l, st.Port)
			return nil
		}
	}
	if _, err := os.Stat(filepath.Join(home, "bin")); fresh || err != nil {
		if version != oslocal.Version {
			return fmt.Errorf("OpenSearch %s is not in %s any more; install Signalith with OpenSearch %s or newer", version, home, version)
		}
		if err := unpackRelease(ctx, out, l, zip, client, home); err != nil {
			return err
		}
	}
	if err := sys.prepare(l, home); err != nil {
		return err
	}
	// The OpenSearch running now, which an upgrade goes back to when the
	// new one's service cannot be set up or started.
	var previous string
	// Stopped before its settings are written, so it changes nothing
	// while they are.
	if sys.exists() {
		if st.Version != version {
			if _, err := os.Stat(filepath.Join(l.VersionHome(st.Version), "bin")); err == nil {
				previous = st.Version
			}
		}
		fmt.Fprintln(out, "Stopping OpenSearch to set it up again...")
		if err := sys.stop(); err != nil {
			return err
		}
		if err := sys.remove(); err != nil {
			return err
		}
	}
	port := st.Port
	if err := oslocal.MakeCerts(l, time.Now()); err != nil {
		return fmt.Errorf("making OpenSearch's certificates: %w", err)
	}
	if err := oslocal.WriteConfig(l, home, port, heapMB); err != nil {
		return fmt.Errorf("writing OpenSearch's settings: %w", err)
	}
	if err := startService(out, sys, l, home, version, port, chosen); err != nil {
		if previous == "" {
			return err
		}
		fmt.Fprintf(out, "OpenSearch %s did not start (%v); going back to OpenSearch %s...\n", version, err, previous)
		if sys.exists() {
			sys.stop()
			sys.remove()
		}
		back := oslocal.WriteConfig(l, l.VersionHome(previous), port, keptMB)
		if back == nil {
			back = startService(out, sys, l, l.VersionHome(previous), previous, port, kept)
		}
		if back != nil {
			return fmt.Errorf("upgrading OpenSearch to %s failed (%w), and going back to %s failed too (%v). "+
				"Its data is kept in %s; run the installer again to retry", version, err, previous, back, l.Data)
		}
		return fmt.Errorf("upgrading OpenSearch to %s failed, so OpenSearch %s runs again: %w", version, previous, err)
	}
	if err := waitOpenSearch(ctx, out, sys, l, home, port); err != nil {
		return err
	}
	securityAfterInstall(ctx, out, l, port)
	// Older versions' programs.
	if entries, err := os.ReadDir(l.Home); err == nil {
		for _, e := range entries {
			if e.Name() != version {
				os.RemoveAll(filepath.Join(l.Home, e.Name()))
			}
		}
	}
	return nil
}

// unpackRelease checks there is room, downloads the release (or copies
// zip), checks it against the pin and unpacks it to home, in place of
// whatever was there. The tests change it.
var unpackRelease = func(ctx context.Context, out io.Writer, l oslocal.Layout, zip string, client *http.Client, home string) error {
	if err := oslocal.CheckRoom(l); err != nil {
		return err
	}
	if w := oslocal.DiskWarning(l); w != "" {
		fmt.Fprintln(out, "Warning: "+w)
	}
	file, err := oslocal.Fetch(ctx, zip, l.Download(), client, out)
	if err != nil {
		return err
	}
	defer os.Remove(file)
	if err := os.RemoveAll(home); err != nil {
		return err
	}
	fmt.Fprintf(out, "Unpacking OpenSearch %s to %s...\n", filepath.Base(home), home)
	return oslocal.Extract(file, home)
}

// oldDefaultOpenSearch is the address installers before 0.3.1 wrote when
// they were given none: an OpenSearch the user was to install themselves.
const oldDefaultOpenSearch = "127.0.0.1:9200"

// adoptOpenSearch is for an upgrade of an install made before the
// installer set up OpenSearch. When the config still has the old default
// address with no sign-in and nothing answers there, Signalith has never
// reached an OpenSearch, so this installs one as a new install does and
// points the config file at it. Any other config is left as it is.
func adoptOpenSearch(ctx context.Context, out io.Writer, sys localOpenSearch, l oslocal.Layout, zip string, client *http.Client, heap int, path string, c *config.Config, answers func(addr string) bool) error {
	if st, err := oslocal.LoadState(l); err != nil || st != nil {
		return err
	}
	if why := openSearchInUse(c, answers); why != "" {
		fmt.Fprintf(out, "Keeping the OpenSearch in %s: %s.\n", path, why)
		return nil
	}
	// Too little memory: the upgrade carries on, with the config as it is,
	// rather than failing on an OpenSearch the install never had.
	if w := oslocal.MemoryWarning(sys.memoryMB()); w != "" && heap == heapKept {
		fmt.Fprintf(out, "Not installing OpenSearch: %s. To install it anyway, choose its heap: signalith opensearch adopt -c %s -heap 1g\n", w, path)
		return nil
	}
	fmt.Fprintf(out, "Nothing answers at http://%s, the OpenSearch address in %s, so Signalith installs OpenSearch on this computer.\n", oldDefaultOpenSearch, path)
	// From the next port, so an OpenSearch of the user's that is only
	// stopped now can still start on 9200 later.
	if err := installOpenSearchFrom(ctx, out, sys, l, zip, client, heap, oslocal.FirstPort+1); err != nil {
		return err
	}
	st, err := oslocal.LoadState(l)
	if err != nil {
		return err
	}
	// The config as it was, to go back to.
	before := path + ".before-opensearch"
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := securefile.WriteFile(before, data); err != nil {
		return err
	}
	ca, cert, key := l.ClientFiles()
	if err := config.SetOpenSearch(path, st.URL(), ca, cert, key); err != nil {
		return err
	}
	fmt.Fprintf(out, "Signalith now uses OpenSearch at %s. The config as it was, with http://%s, is in %s: "+
		"if you run an OpenSearch of your own there, copy that file back over %s and restart the Signalith service.\n", st.URL(), oldDefaultOpenSearch, before, path)
	return nil
}

// openSearchInUse says why c's OpenSearch may be one the user runs, or ""
// when it is the old default, untouched, and nothing answers there.
func openSearchInUse(c *config.Config, answers func(addr string) bool) string {
	o := c.OpenSearch
	u, err := url.Parse(o.URL)
	if err != nil || u.Scheme != "http" || u.Port() != "9200" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
		return "it is not the address older installers wrote"
	}
	if len(o.URLs) > 0 || o.Username != "" || o.Password != "" || o.CAFile != "" || o.CertFile != "" || o.KeyFile != "" {
		return "it has more settings than the address"
	}
	for _, k := range c.PageKeys() {
		if strings.HasPrefix(k, "opensearch.") {
			return "it was changed on the Settings page"
		}
	}
	if answers(oldDefaultOpenSearch) {
		return "something answers at http://" + oldDefaultOpenSearch
	}
	return ""
}

// answers is whether something accepts connections at addr.
func answers(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// startService installs and starts the service for the version in home,
// and records it as the one installed.
func startService(out io.Writer, sys localOpenSearch, l oslocal.Layout, home, version string, port, heap int) error {
	if err := sys.install(l, home); err != nil {
		return err
	}
	if err := oslocal.SaveState(l, oslocal.State{Version: version, Port: port, HeapMB: heap}); err != nil {
		return err
	}
	fmt.Fprintf(out, "Starting OpenSearch %s (the %s service)...\n", version, oslocal.ServiceName)
	return sys.start()
}

// Waits, as variables so the tests take less time.
var (
	osAnswerWait   = 5 * time.Minute
	osSecurityWait = time.Minute
	osPoll         = 3 * time.Second
	osProgress     = 30 * time.Second
)

// waitOpenSearch waits until OpenSearch answers with its security
// settings loaded, and Signalith's certificate signs in. OpenSearch loads
// them by itself as it starts the first time, but tries only once, which
// can fail on a slow computer; then they are loaded with its tool.
func waitOpenSearch(ctx context.Context, out io.Writer, sys localOpenSearch, l oslocal.Layout, home string, port int) error {
	url := fmt.Sprintf("https://127.0.0.1:%d", port)
	health, err := openSearchClient(filepath.Join(l.Certs(), ospki.RootCAFile), "", "")
	if err != nil {
		return err
	}
	ca, cert, key := l.ClientFiles()
	signalith, err := openSearchClient(ca, cert, key)
	if err != nil {
		return err
	}
	status := func() int {
		resp, err := health.Get(url + "/_plugins/_security/health")
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	logs := fmt.Sprintf("its log, %s", filepath.Join(l.Logs(), "signalith.log"))
	start := time.Now()
	deadline := start.Add(osAnswerWait)
	next := start.Add(osProgress)
	code := 0
	for code = status(); code == 0; code = status() {
		if time.Now().After(deadline) {
			return fmt.Errorf("OpenSearch did not answer at %s. Its service may have stopped: see %s, and the service's own logs in %s", url, logs, l.Logs())
		}
		if time.Now().After(next) {
			if next.Equal(start.Add(osProgress)) {
				fmt.Fprintf(out, "Waiting for OpenSearch to answer at %s; its first start can take a few minutes, and Signalith waits up to %s.\n", url, osAnswerWait)
			}
			fmt.Fprintf(out, "  still starting (%s)\n", time.Since(start).Round(time.Second))
			next = next.Add(osProgress)
		}
		time.Sleep(osPoll)
	}
	tries := 0
	for code != http.StatusOK {
		wait := time.Now().Add(osSecurityWait)
		for code != http.StatusOK && time.Now().Before(wait) {
			time.Sleep(osPoll)
			code = status()
		}
		if code == http.StatusOK {
			break
		}
		if tries == 3 {
			return fmt.Errorf("OpenSearch answers, but its security settings are not loaded (HTTP %d). See %s", code, logs)
		}
		tries++
		fmt.Fprintln(out, "OpenSearch has not loaded its security settings by itself; loading them...")
		if err := sys.securityAdmin(l, home, port); err != nil {
			fmt.Fprintf(out, "  that did not work yet: %v\n", err)
		}
	}
	resp, err := signalith.Get(url + "/_cluster/health")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OpenSearch refused Signalith's certificate (HTTP %d). See %s", resp.StatusCode, logs)
	}
	fmt.Fprintf(out, "OpenSearch is running at %s, on this computer only, and Signalith signs in to it with its certificate.\n", url)
	return nil
}

// openSearchClient returns an HTTPS client that trusts only OpenSearch's
// CA, signing in with a certificate when one is given.
func openSearchClient(caFile, certFile, keyFile string) (*http.Client, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no certificate", caFile)
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if certFile != "" {
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{c}
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, Proxy: nil}}, nil
}

// homeRemoveWait is how long removeHome tries again while a file in the
// program folder is still open (homeInUse).
var homeRemoveWait = time.Minute

// removeHome removes OpenSearch's program folder, trying again for a while
// when a file there is still open after its service stopped.
func removeHome(dir string) error {
	err := os.RemoveAll(dir)
	for deadline := time.Now().Add(homeRemoveWait); err != nil && homeInUse(err) && time.Now().Before(deadline); {
		time.Sleep(time.Second)
		err = os.RemoveAll(dir)
	}
	return err
}

// removeOpenSearch removes the service and the program, keeping the
// config, data and certificates in Data, so installing Signalith again
// carries on with them.
func removeOpenSearch(out io.Writer, sys localOpenSearch, l oslocal.Layout) error {
	st, err := oslocal.LoadState(l)
	if err != nil {
		return err
	}
	if st == nil {
		fmt.Fprintln(out, "Signalith has not installed OpenSearch on this computer; nothing to remove.")
		return nil
	}
	if sys.exists() {
		if err := sys.stop(); err != nil {
			return err
		}
		if err := sys.remove(); err != nil {
			return err
		}
	}
	if err := removeHome(l.Home); err != nil {
		return err
	}
	fmt.Fprintf(out, "Removed OpenSearch's service and program. Its data, settings and certificates are kept in %s.\n", l.Data)
	return nil
}
