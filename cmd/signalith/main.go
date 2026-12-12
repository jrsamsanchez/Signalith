// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Command signalith is the Signalith SIEM server and admin CLI.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jrsamsanchez/signalith/internal/agentinv"
	"github.com/jrsamsanchez/signalith/internal/agenttokens"
	"github.com/jrsamsanchez/signalith/internal/api"
	"github.com/jrsamsanchez/signalith/internal/assets"
	"github.com/jrsamsanchez/signalith/internal/assistant"
	"github.com/jrsamsanchez/signalith/internal/auth"
	"github.com/jrsamsanchez/signalith/internal/baselines"
	"github.com/jrsamsanchez/signalith/internal/casefiles"
	"github.com/jrsamsanchez/signalith/internal/cases"
	"github.com/jrsamsanchez/signalith/internal/casetemplates"
	"github.com/jrsamsanchez/signalith/internal/chatops"
	"github.com/jrsamsanchez/signalith/internal/cluster"
	"github.com/jrsamsanchez/signalith/internal/compliancehist"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/content"
	"github.com/jrsamsanchez/signalith/internal/dashboards"
	"github.com/jrsamsanchez/signalith/internal/detect"
	"github.com/jrsamsanchez/signalith/internal/endpoint"
	"github.com/jrsamsanchez/signalith/internal/exceptionreqs"
	"github.com/jrsamsanchez/signalith/internal/findings"
	"github.com/jrsamsanchez/signalith/internal/findingviews"
	"github.com/jrsamsanchez/signalith/internal/geoip"
	"github.com/jrsamsanchez/signalith/internal/incontainer"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/intel"
	"github.com/jrsamsanchez/signalith/internal/keytrust"
	"github.com/jrsamsanchez/signalith/internal/lookuptables"
	"github.com/jrsamsanchez/signalith/internal/m365"
	"github.com/jrsamsanchez/signalith/internal/nlq"
	"github.com/jrsamsanchez/signalith/internal/notebooks"
	"github.com/jrsamsanchez/signalith/internal/notify"
	"github.com/jrsamsanchez/signalith/internal/okta"
	"github.com/jrsamsanchez/signalith/internal/playbooks"
	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/redact"
	"github.com/jrsamsanchez/signalith/internal/respond"
	"github.com/jrsamsanchez/signalith/internal/retention"
	"github.com/jrsamsanchez/signalith/internal/risk"
	"github.com/jrsamsanchez/signalith/internal/safelog"
	"github.com/jrsamsanchez/signalith/internal/sample"
	"github.com/jrsamsanchez/signalith/internal/search"
	"github.com/jrsamsanchez/signalith/internal/secrets"
	"github.com/jrsamsanchez/signalith/internal/securefile"
	"github.com/jrsamsanchez/signalith/internal/sensortune"
	"github.com/jrsamsanchez/signalith/internal/setupguide"
	"github.com/jrsamsanchez/signalith/internal/shared"
	"github.com/jrsamsanchez/signalith/internal/snapshots"
	"github.com/jrsamsanchez/signalith/internal/store"
	"github.com/jrsamsanchez/signalith/internal/summary"
	"github.com/jrsamsanchez/signalith/internal/syslog"
	"github.com/jrsamsanchez/signalith/internal/tenants"
	"github.com/jrsamsanchez/signalith/internal/ticketing"
	"github.com/jrsamsanchez/signalith/internal/tlsauto"
	"github.com/jrsamsanchez/signalith/internal/users"
	"github.com/jrsamsanchez/signalith/internal/vulnscan"
	"github.com/jrsamsanchez/signalith/web"
	"golang.org/x/term"
)

// version is set at build time with -ldflags "-X main.version=..."
var version = "dev"

const usage = `Signalith: an open-source SIEM.

Usage:
  signalith init      [-c file] [flags]   write a starter config file
  signalith serve     [-c file]           run the server
  signalith validate  [-c file]           check the config file
  signalith passwd    [-c file] [-local] [-reset-mfa]  set the admin password
  signalith settings  list|reset [-c file] [-file f] [key...]   show or undo changes made on the Settings page
  signalith initial-password [-c file]    print the first admin password the Docker quick start or a package made
  signalith query     [-c file] [-explain] "<query>"   run a query from the shell
  signalith ask       [-c file] [-ai] "<question>"     turn a question into a query
  signalith mcp       [-url URL] [-user name] [-check]  read-only MCP server for AI tools such as Claude Desktop
  signalith archive   list|verify|restore [-c file] ...  list, check or restore archived days
  signalith backup    [-c file] [-o file.zip] [-archive] [-no-master-key]  copy this server's files into one zip
  signalith restore   [-c file] [-yes] file.zip   put a backup's files back (with the server stopped)
  signalith sample-data load|remove|status [-c file] [-size ...]  load or remove a week of sample data to try
  signalith tokens    list|create|rename|revoke|legacy [-c file] ...  the tokens agents send with
  signalith secrets   status|encrypt|set|rotate-master [-c file] ...  the master key and stored passwords
  signalith content   status|install|remove [-c file] ...  content pack updates (newer tested rules)
  signalith agent-programs status|sign|keygen|pubkey ...  the Signalith Agent programs this server hands out, signed for agent updates
  signalith security  [-c file] [-json]   print the security report (exit 2 when something is at risk)
  signalith audit     verify [-c file] [-from date] [-to date] [-server name]  check the audit records were not changed or removed (exit 2 when they were)
  signalith report    verify file                                              check an exported case report is intact (exit 2 when it was changed)
  signalith cluster   status|found|export|import|export-key|import-key|reset-key|accept-restore|token|approve [-c file] ...  the settings the servers share in OpenSearch
  signalith join      '<token>' [-c file] [--name] [--listen] [--agent-listen] [--node-url] [--copy-syslog] [--no-start] [--merge] [--yes]   add this server to a cluster
  signalith opensearch-check <url> [--ca file] [--cert file --key file] [--user u]   check OpenSearch is ready for several servers
  signalith service   install|uninstall|start|stop     manage the Windows service
  signalith opensearch install|remove|status [-zip FILE] [-heap SIZE]   the OpenSearch Signalith sets up on this computer (Linux or Windows)
  signalith opensearch-certs [-ca-dir DIR] -node NAME [-san ...] [-peer ...] -out DIR   certificates to secure your own OpenSearch
  signalith bootstrap-docker [-opensearch-name NAME] [-nodes N] [-export-ca-key] [-apply-security] [-new-ca]   prepare the Docker quick start (its setup service runs this)
  signalith bootstrap-kubernetes -prefix NAME [-opensearch=false] [-opensearch-name NAME]   make the Helm chart's Kubernetes Secrets (its setup Job runs this)
  signalith version

The config file defaults to %s
(override with -c or the SIGNALITH_CONFIG environment variable).
On Linux, validate, settings, secrets and security use the folders, files
and master key the signalith service is given in its unit, when it runs
with the same config file. If the unit cannot be read, give settings and
validate the Settings page's file with -file (the service keeps it in
/var/lib/signalith/lookups/settings.yaml).
`

func defaultConfigPath() string {
	if p := os.Getenv("SIGNALITH_CONFIG"); p != "" {
		return p
	}
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return base + `\Signalith\signalith.yaml`
	}
	return "/etc/signalith/signalith.yaml"
}

func main() {
	runService()
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, defaultConfigPath())
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	// Audited commands leave a line before they run and one after (AUTH-03).
	finished := auditCLICommand(cmd, args)
	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "serve":
		err = cmdServe(args)
	case "validate":
		err = cmdValidate(args)
	case "passwd":
		err = cmdPasswd(args)
	case "settings":
		err = cmdSettings(args)
	case "initial-password":
		err = cmdInitialPassword(args)
	case "bootstrap-docker":
		err = cmdBootstrapDocker(args)
	case "bootstrap-kubernetes":
		err = cmdBootstrapKubernetes(args)
	case "opensearch":
		err = cmdOpenSearch(args)
	case "opensearch-certs":
		err = cmdOpenSearchCerts(args)
	case "query":
		err = cmdQuery(args)
	case "ask":
		err = cmdAsk(args)
	case "mcp":
		err = cmdMCP(args)
	case "service":
		err = cmdService(args)
	case "archive":
		err = cmdArchive(args)
	case "backup":
		err = cmdBackup(args)
	case "restore":
		err = cmdRestore(args)
	case "sample-data":
		err = cmdSampleData(args)
	case "tokens":
		err = cmdTokens(args)
	case "secrets":
		err = cmdSecrets(args)
	case "content":
		err = cmdContent(args)
	case "agent-programs":
		err = cmdAgentPrograms(args)
	case "security":
		err = cmdSecurity(args)
	case "audit":
		err = cmdAudit(args)
	case "report":
		err = cmdReport(args)
	case "cluster":
		err = cmdCluster(args)
	case "join":
		os.Exit(runJoinCommand(args))
	case "opensearch-check":
		err = cmdOpenSearchCheck(args)
	case "tcp-forward":
		err = cmdTCPForward(args)
	case "version", "-v", "--version":
		fmt.Println("signalith", version)
	case "help", "-h", "--help":
		fmt.Printf(usage, defaultConfigPath())
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n"+usage, cmd, defaultConfigPath())
		os.Exit(2)
	}
	finished(err)
	if code := reportExitCode(err); code != 0 {
		os.Exit(code)
	}
	if errors.Is(err, errTampered) {
		os.Exit(2)
	}
	if errors.Is(err, errUnverified) {
		fmt.Fprintln(os.Stderr, "Only the records' links were checked:", err)
		os.Exit(3)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func configFlag(fs *flag.FlagSet) *string {
	return fs.String("c", defaultConfigPath(), "config file")
}

// newPasswordEnv is the environment variable signalith init and signalith
// passwd take the built-in admin's new password from.
const newPasswordEnv = "SIGNALITH_NEW_PASSWORD"

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	path := configFlag(fs)
	listen := fs.String("listen", "0.0.0.0:9000", "address the web page and API listen on")
	agentListen := fs.String("agent-listen", "", "address agents send to (default: -listen's host, port "+config.DefaultAgentPort+"; off: the web port)")
	publicURL := fs.String("public-url", "", "URL agents use to reach this server (default: derived from -listen)")
	osURL := fs.String("opensearch", "http://127.0.0.1:9200", "OpenSearch URL")
	osUser := fs.String("opensearch-user", "", "OpenSearch username")
	osCA := fs.String("opensearch-ca", "", "OpenSearch's CA certificate file (opensearch.ca_file)")
	osCert := fs.String("opensearch-cert", "", "certificate file Signalith signs in to OpenSearch with (opensearch.cert_file)")
	osKey := fs.String("opensearch-key", "", "that certificate's key file (opensearch.key_file)")
	osInsecure := fs.Bool("opensearch-allow-insecure-http", false, "allow the OpenSearch username and password over plain http to another machine (sets opensearch.allow_insecure_http; prefer https)")
	// -admin-password is refused, with what to do instead: a password on
	// the command line is kept in the shell history and shown to other
	// users of the machine in the process list (AUTHRT-12).
	password := fs.String("admin-password", "", "no longer accepted: give the admin password in the "+newPasswordEnv+" environment variable (default: generate one)")
	// Plain syslog is unencrypted and anyone who can reach the port can
	// send fake events, so a new install takes syslog over TLS only.
	// Installers that want it pass an address, such as 0.0.0.0:514.
	syslogUDP := fs.String("syslog-udp", "", "address to receive plain, unencrypted syslog on over UDP, such as 0.0.0.0:514 (default: off)")
	syslogTCP := fs.String("syslog-tcp", "", "address to receive plain, unencrypted syslog on over TCP, such as 0.0.0.0:514 (default: off)")
	syslogTLS := fs.String("syslog-tls", "0.0.0.0:6514", "address to receive syslog on over TLS (empty: off)")
	force := fs.Bool("force", false, "overwrite an existing config file")
	savePassword := fs.Bool("save-password", false, "keep a generated admin password in "+initialPasswordFile+" next to the config file, for signalith initial-password, instead of printing it (for installers)")
	fs.Parse(args)

	if *password != "" {
		return errors.New("-admin-password is no longer accepted: a password on the command line is kept in the shell history and shown in the process list. " +
			"Give it in the " + newPasswordEnv + " environment variable instead, or leave it out to have one made; then change the one you typed with signalith passwd")
	}
	if _, err := os.Stat(*path); err == nil && !*force {
		return fmt.Errorf("%s already exists; use -force to overwrite it", *path)
	}
	// A service set up already (an install run again) keeps its master
	// key where it has it.
	useServiceEnv(*path, os.Stdout)
	c := config.Default()
	c.Auth.AdminUser = config.DefaultAdminUser
	// Admins of a new install use two-step sign-in: each is asked to set
	// it up right after their first sign-in (SH-05; NIST SP 800-63B AAL2).
	// An install made before keeps the value its file has.
	c.Auth.MFARequired = "admins"
	c.Server.Listen = *listen
	// Set, so the web port takes no agent traffic. By default on the web
	// page's host: a server whose page is on loopback only takes agents on
	// loopback only too.
	c.Server.AgentListen = *agentListen
	if c.Server.AgentListen == "" {
		c.Server.AgentListen = config.DefaultAgentListen(*listen)
	}
	c.Server.PublicURL = *publicURL
	// HTTPS with a certificate the server makes for itself, and no
	// agents over plain HTTP.
	c.Server.TLS = &config.ServerTLS{Mode: config.TLSAuto, PlaintextIngest: "deny"}
	c.OpenSearch.URL = *osURL
	c.OpenSearch.Username = *osUser
	c.OpenSearch.CAFile, c.OpenSearch.CertFile, c.OpenSearch.KeyFile = *osCA, *osCert, *osKey
	c.OpenSearch.AllowInsecureHTTP = *osInsecure
	// New installs receive syslog over TLS right away, and plain syslog
	// only when asked for (the Add data page turns it on); existing
	// configs without a syslog section keep it off.
	c.Syslog.UDP = *syslogUDP
	c.Syslog.TCP = *syslogTCP
	c.Syslog.TLS = *syslogTLS
	// The admin password comes from the environment, as for signalith
	// passwd, so that it is in no command line.
	pw, from := os.Getenv(newPasswordEnv), newPasswordEnv
	generated := pw == ""
	if generated {
		pw = config.RandomToken(9)
	} else if err := config.CheckNewPassword(c.Auth.AdminUser, pw); err != nil {
		return fmt.Errorf("%s: %w", from, err)
	}
	h, err := config.HashPassword(pw)
	if err != nil {
		return err
	}
	c.Auth.AdminPasswordHash = h
	// No shared agent token: Add data gives each agent its own (see
	// internal/agenttokens).
	if err := c.Validate(); err != nil {
		return err
	}
	if err := c.Save(*path); err != nil {
		return err
	}
	// An installer shows no output to whoever runs it, so the generated
	// password is kept where only administrators can read it until
	// signalith initial-password shows it.
	saved := generated && *savePassword
	if saved {
		if err := securefile.Replace(filepath.Join(filepath.Dir(*path), initialPasswordFile), []byte(pw+"\n")); err != nil {
			return fmt.Errorf("cannot keep the admin password: %w", err)
		}
	}
	fmt.Printf("Wrote %s\n\n", *path)
	fmt.Printf("  Web UI:      %s\n", c.Server.PublicURL)
	fmt.Printf("  Agents:      %s\n", c.AgentURL(c.Server.PublicURL))
	fmt.Printf("  HTTPS:       the server makes its own certificate when it starts; browsers warn\n")
	fmt.Printf("               until you trust it (see docs/https.md)\n")
	fmt.Printf("  User:        %s\n", c.Auth.AdminUser)
	switch {
	case saved:
		fmt.Printf("  Password:    show it with: signalith initial-password   (you choose your own at the first sign-in)\n")
	case generated:
		fmt.Printf("  Password:    %s   (shown once; you choose your own at the first sign-in)\n", pw)
	}
	if s := syslogSummary(c); s != "" {
		fmt.Printf("  Syslog:      %s\n", s)
	}
	if c.Syslog.UDP == "" && c.Syslog.TCP == "" {
		fmt.Printf("               Plain syslog (UDP and TCP 514) is off: it is unencrypted and can be forged.\n")
		fmt.Printf("               Add data > Syslog turns it on for devices that cannot send over TLS.\n")
	}
	// Make the master key now (sealing a value makes one when there is
	// none), so init can say where it is and to back it up.
	if _, err := c.Keyring().Seal("init", "make the master key"); err != nil {
		return fmt.Errorf("making the master key: %w", err)
	}
	// A password Signalith made must be changed at the first sign-in with
	// it. The packages keep it where only root can read it, so the server
	// is told its hash (see config.FirstPassword).
	if generated {
		if err := config.RecordFirstPassword(config.StateDirFor(*path), h); err != nil {
			return fmt.Errorf("cannot note the first admin password in the state folder: %w", err)
		}
	}
	if src, err := c.Keyring().Source(); err == nil {
		fmt.Printf("  Master key:  %s\n", src)
		if src.Created {
			fmt.Println("               It encrypts the passwords and keys Signalith stores. Back it up; see docs/encryption.md.")
		}
	}
	fmt.Printf("\nNext: start OpenSearch, then run: signalith serve -c %s\n", *path)
	return nil
}

// httpsSummary says how the web UI and agents are protected in transit.
func httpsSummary(c *config.Config) string {
	var s string
	switch c.Server.TLSMode() {
	case config.TLSOff:
		s = "HTTPS is off (server.tls.mode: off), so a reverse proxy in front must add it."
	case config.TLSFiles:
		cert, _ := c.TLSFiles()
		s = "HTTPS is on with the certificate in " + cert + "."
	default:
		s = "HTTPS is on with Signalith's own certificate, kept in " + c.TLSDir() + "."
	}
	if c.Server.HTTPS() {
		if c.Server.PlaintextIngest() {
			s += " Agents may still send over plain HTTP (server.tls.plaintext_ingest: allow); the Health page lists any that do."
		} else {
			s += " Agents must send over HTTPS."
		}
	}
	return s
}

// syslogSummary describes the syslog listeners, or "" when syslog is off.
func syslogSummary(c *config.Config) string {
	var parts []string
	for _, l := range []struct{ name, addr string }{{"UDP", c.Syslog.UDP}, {"TCP", c.Syslog.TCP}, {"TLS", c.Syslog.TLS}} {
		if l.addr != "" {
			parts = append(parts, l.name+" "+l.addr)
		}
	}
	s := strings.Join(parts, ", ")
	// public_port applies to UDP and TCP, whichever are on.
	var fwd []string
	for _, l := range []struct{ name, addr string }{{"UDP", c.Syslog.UDP}, {"TCP", c.Syslog.TCP}} {
		if l.addr != "" {
			fwd = append(fwd, l.name)
		}
	}
	if c.Syslog.PublicPort > 0 && len(fwd) > 0 {
		s += fmt.Sprintf(" (devices send %s to port %d)", strings.Join(fwd, " and "), c.Syslog.PublicPort)
	}
	return s
}

// printSyslogPorts prints the syslog listeners for install scripts, such
// as "udp 514 10.0.0.0/8,192.0.2.10/32" or "tcp 514 any".
func printSyslogPorts(c *config.Config) {
	allow := "any"
	if list := c.Syslog.AllowList(); len(list) > 0 {
		var parts []string
		for _, p := range list {
			parts = append(parts, p.String())
		}
		allow = strings.Join(parts, ",")
	}
	for _, l := range []struct{ proto, addr string }{{"udp", c.Syslog.UDP}, {"tcp", c.Syslog.TCP}, {"tls", c.Syslog.TLS}} {
		if _, port, err := net.SplitHostPort(l.addr); err == nil {
			fmt.Println(l.proto, port, allow)
		}
	}
}

// printWebPorts prints the web port, and the agent port when agents send
// to one of their own, one per line with whether other machines can reach
// it ("web 9000 any", "agents 7779 local"), for the installers' firewall
// rules.
func printWebPorts(c *config.Config) {
	for _, l := range []struct{ kind, addr string }{{"web", c.Server.Listen}, {"agents", c.Server.AgentAddr()}} {
		if host, port, err := net.SplitHostPort(l.addr); err == nil {
			fmt.Println(l.kind, port, listenScope(host))
		}
	}
}

// listenScope says whether a listen host takes connections from other
// machines ("any") or from this one alone ("local"), for installers that
// open the firewall only for the first.
func listenScope(host string) string {
	if host == "localhost" {
		return "local"
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
		return "local"
	}
	return "any"
}

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	path := configFlag(fs)
	ports := fs.Bool("syslog-ports", false, "only print the syslog listeners, one per line: protocol, port, and the allowed senders (any, or a comma-separated list); for installers")
	webPorts := fs.Bool("web-ports", false, "only print the web port and the agent port, one per line with any or local (web 9000 any, agents 7779 local); for installers")
	fileFlag := settingsFileFlag(fs)
	fs.Parse(args)
	// -file first: the service's settings below do not replace it.
	if err := useSettingsFile(*fileFlag); err != nil {
		return err
	}
	// The service's folders and master key, so this checks what it uses.
	// Installers read the -syslog-ports and -web-ports output, so
	// nothing else is printed then.
	if *ports || *webPorts {
		applyServiceEnv(*path)
	} else {
		useServiceEnv(*path, os.Stdout)
	}
	c, err := loadConfig(*path, newLogger(os.Stderr))
	if err != nil {
		return err
	}
	if *ports {
		printSyslogPorts(c)
		return nil
	}
	if *webPorts {
		printWebPorts(c)
		return nil
	}
	fmt.Printf("%s is valid.\n", *path)
	fmt.Println(httpsSummary(c))
	if n := len(c.Unreadable()); n > 0 {
		fmt.Printf("Warning: %d %s in it cannot be decrypted, so Signalith runs without %s (see the warnings below).\n",
			n, plural(n, "password or key", "passwords or keys"), plural(n, "it", "them"))
	}
	if n := len(c.PageUnreadable()); n > 0 {
		fmt.Printf("Warning: %d %s saved on the Settings page cannot be decrypted, so Signalith runs without %s (see the warnings below).\n",
			n, plural(n, "password or key", "passwords or keys"), plural(n, "it", "them"))
	}
	switch src, err := c.Keyring().Source(); {
	case err == nil:
		fmt.Printf("Master key for stored passwords and keys: %s, key id %s.\n", src, src.KeyID)
	case !errors.Is(err, secrets.ErrNoKey):
		fmt.Println("Warning:", err)
	}
	if p := c.SettingsProblem(); p != "" {
		fmt.Println("Warning:", p)
	} else if keys := c.PageKeys(); len(keys) > 0 {
		fmt.Printf("Changed on the Settings page (%s): %s.\n", c.SettingsFile(), strings.Join(keys, ", "))
	}
	for _, r := range c.Refused() {
		fmt.Printf("Set aside on the Settings page, not used: %s (%s)\n", r.Key, strings.TrimSuffix(r.Reason, "."))
	}
	if *fileFlag == "" {
		if note := serviceNote(c.SettingsFile(), *path, "validate", nil); strings.HasPrefix(note, "The Signalith service") {
			fmt.Println("Note:", note)
		}
	}
	for _, w := range c.SettingsWarnings() {
		fmt.Println("Warning:", w+".")
	}
	// The state folder holds the master key, the HTTPS certificate and
	// this server's identity and its lock.
	state, why := c.StateDirChoice()
	if why != "" {
		fmt.Println("Note:", strings.ToUpper(why[:1])+why[1:]+".")
	}
	warnings, err := cluster.CheckFolder(state)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Println("Warning:", w)
	}
	lib, problems, err := detect.NewLibrary(c.DetectionsDir())
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Println("Detection error:", p)
		}
		return fmt.Errorf("%d detection file(s) in %s need fixing", len(problems), c.DetectionsDir())
	}
	enabled := 0
	for _, d := range lib.List() {
		if d.Enabled {
			enabled++
		}
	}
	fmt.Printf("%d detections loaded, %d enabled (custom ones in %s).\n", len(lib.List()), enabled, c.DetectionsDir())
	lists, err := assets.NewStore(c.LookupsDir())
	if err != nil {
		return err
	}
	fmt.Printf("%d assets and %d identities loaded from %s.\n", len(lists.Assets()), len(lists.Identities()), c.LookupsDir())
	people, dir, err := openUsers(c)
	if err != nil {
		return err
	}
	n := people.Count()
	fmt.Printf("%d local users and %d directory users in %s, plus the built-in admin %q.\n", n[users.SourceLocal], n[users.SourceDirectory], c.UsersFile(), c.Auth.AdminUser)
	if s := dir.Settings(); s.IsEnabled() {
		from := "the Users page"
		if dir.FromConfig() {
			from = "auth.ldap in this file"
		}
		fmt.Printf("Directory sign-in is on (%s), set up in %s. Test it on the Users page.\n", s.URL, from)
	}
	if p := dir.Problem(); p != "" {
		fmt.Println("Warning:", p)
	}
	if _, err := os.Stat(sharedCachePath(c)); err == nil {
		fmt.Println("This server is a member of a cluster: once its servers share their users, the users, the built-in admin's password " +
			"and directory sign-in are kept in OpenSearch, and the files above are only what was imported from.")
	}
	feeds := newFeeds(c, nil, nil)
	if err := feeds.Load(); err != nil {
		fmt.Println("Warning:", err)
	}
	if list := feeds.Status(); len(list) > 0 {
		on, page := 0, 0
		for _, f := range list {
			if f.Enabled && f.Problem == "" {
				on++
			}
			if f.Source == intel.SourceUI {
				page++
			}
			// Problems of feeds in signalith.yaml are among the warnings
			// below.
			if f.Problem != "" && f.Source == intel.SourceUI {
				fmt.Printf("Warning: threat intel feed %s (added on the Threat intel page): %s\n", f.Name, f.Problem)
			}
		}
		fmt.Printf("%d threat intel feeds (%d in signalith.yaml, %d added on the Threat intel page), %d enabled.\n", len(list), len(list)-page, page, on)
	}
	notes := &notify.Manager{File: c.NotifyFile(), Log: slog.New(slog.DiscardHandler)}
	if s, err := notes.Settings(); err != nil {
		fmt.Println("Warning:", err)
	} else if len(s.Channels) > 0 {
		on := 0
		for _, r := range s.Rules {
			if r.Enabled {
				on++
			}
		}
		fmt.Printf("%d notification channels and %d rules (%d on), set on the Notifications page.\n", len(s.Channels), len(s.Rules), on)
	}
	if list, err := (&playbooks.Manager{File: c.PlaybooksFile()}).List(); err != nil {
		fmt.Println("Warning:", err)
	} else if len(list) > 0 {
		on := 0
		for _, p := range list {
			if p.Enabled {
				on++
			}
		}
		fmt.Printf("%d playbooks (%d on), set on the Playbooks page.\n", len(list), on)
	}
	if s, err := (&ticketing.Manager{File: c.TicketingFile(), Log: slog.New(slog.DiscardHandler)}).Settings(); err != nil {
		fmt.Println("Warning:", err)
	} else if len(s.Connections) > 0 {
		fmt.Printf("%d ticketing connections (Jira or ServiceNow), set on Settings > Ticketing.\n", len(s.Connections))
	}
	if s := syslogSummary(c); s != "" {
		allow := "private, loopback and link-local senders only"
		if len(c.Syslog.Allow) > 0 {
			allow = strings.Join(c.Syslog.Allow, ", ")
		}
		fmt.Printf("Syslog receiver on %s, accepting %s.\n", s, allow)
		if c.Syslog.UDP != "" && len(c.Syslog.Allow) > 0 {
			fmt.Println("Note: over UDP a sender's address can be forged, so syslog.allow cannot fully protect syslog.udp. Use TCP or TLS for trusted senders, and limit the port with a firewall.")
		}
	} else {
		fmt.Println("Syslog receiver is off (set syslog.udp or syslog.tcp to turn it on).")
	}
	if boards, err := dashboards.NewStore(c.DashboardsDir()); err != nil {
		fmt.Printf("Warning: dashboards folder %s: %v\n", c.DashboardsDir(), err)
	} else if list, problems, err := boards.List(); err == nil {
		for _, p := range problems {
			fmt.Printf("Dashboard error: %s: %s\n", p.File, p.Error)
		}
		if len(problems) > 0 {
			return fmt.Errorf("%d dashboard file(s) in %s need fixing", len(problems), c.DashboardsDir())
		}
		fmt.Printf("%d custom dashboards loaded from %s.\n", len(list), c.DashboardsDir())
	}
	for _, w := range c.Warnings() {
		fmt.Println("Warning:", w)
	}
	cl := newStore(c)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if status, err := cl.Health(ctx); err != nil && store.Problem(err) == "" {
		fmt.Printf("Warning: OpenSearch is not reachable yet: %v\n", err)
	} else if err != nil {
		fmt.Println("Warning:", store.Unusable(err))
	} else {
		fmt.Printf("OpenSearch at %s is %s.\n", redact.URL(c.OpenSearch.URL), status)
	}
	return nil
}

func cmdPasswd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	path := configFlag(fs)
	local := fs.Bool("local", false, "keep the new password on this server only, in its state folder: on a member of a cluster that shares its users, "+
		"it works only while the shared settings cannot be used")
	resetMFA := fs.Bool("reset-mfa", false, "also remove the built-in admin's two-step sign-in (authenticator app, passkeys and recovery codes), "+
		"for when they are lost and no other admin can reset it; it is set up again after signing in")
	fs.Parse(args)
	if *resetMFA && *local {
		return errors.New("-reset-mfa changes the built-in admin of every server, so it cannot be used with -local")
	}
	if _, err := os.Stat(*path); err != nil {
		return fmt.Errorf("config file %s: %w", *path, err)
	}
	// The service's state folder, and whether the service is given the
	// admin password, which replaces the one in signalith.yaml: a shell
	// has neither.
	useServiceEnv(*path, os.Stdout)
	svcPassword := serviceGives(*path, "SIGNALITH_ADMIN_PASSWORD_FILE", "SIGNALITH_ADMIN_PASSWORD")
	pw := os.Getenv(newPasswordEnv)
	if pw == "" {
		var err error
		if pw, err = readNewPassword(os.Stdin, os.Stderr); err != nil {
			return err
		}
	}
	if err := config.CheckNewPassword(passwdAdminUser(*path), pw); err != nil {
		return err
	}
	h, err := config.HashPassword(pw)
	if err != nil {
		return err
	}
	// Where the first password was generated and passed in a file (the
	// Docker quick start, whose signalith.yaml is read-only), the new one
	// is kept in the state folder and replaces it. So is every later one,
	// and one for a service given the password in its environment.
	stateDir := config.StateDirFor(*path)
	hashFile := config.AdminHashFileIn(stateDir)
	// A server that was ever a member of a cluster has a copy of its
	// shared settings.
	_, cacheErr := os.Stat(shared.CachePath(stateDir))
	member := cacheErr == nil
	if *local {
		if err := config.RecordStateDir(stateDir); err != nil {
			return err
		}
		if member {
			// Only this file is the break-glass password of a member: an
			// admin-password-hash an earlier passwd wrote is not.
			localFile := config.AdminLocalHashFileIn(stateDir)
			if err := writeAdminHash(localFile, h); err != nil {
				return err
			}
			passwdAudit(stateDir, *path, "the break-glass password of this server, used only while the shared settings cannot be used", false)
			fmt.Printf("Password updated in %s, on this server only.\n", localFile)
			fmt.Println("While this server shares the users of its cluster, it works here only while the shared settings cannot be used " +
				"(OpenSearch down or refusing writes), within a few seconds and with no restart; the cluster's password works too. " +
				"signalith passwd without -local changes the password of every server.")
			fmt.Println("While this server keeps its users in its own files, this password is not used: run signalith passwd without -local.")
			return nil
		}
		if err := writeAdminHash(hashFile, h); err != nil {
			return err
		}
		passwdAudit(stateDir, *path, "kept in the state folder, on this server only", false)
		fmt.Printf("Password updated in %s, on this server only. It replaces the configured password: restart the server to apply it.\n", hashFile)
		firstPasswordReplaced(os.Stdout, *path, stateDir)
		return nil
	}
	// A member of a cluster that shares its users changes the built-in
	// admin of every server, at once.
	if done, err := passwdShared(*path, stateDir, h, *resetMFA); done || err != nil {
		if err == nil {
			firstPasswordReplaced(os.Stdout, *path, stateDir)
		}
		return err
	}
	_, statErr := os.Stat(hashFile)
	if os.Getenv("SIGNALITH_ADMIN_PASSWORD_FILE") != "" || svcPassword != "" || statErr == nil {
		if err := config.RecordStateDir(stateDir); err != nil {
			return err
		}
		if err := writeAdminHash(hashFile, h); err != nil {
			return err
		}
		passwdAudit(stateDir, *path, "kept in the state folder", *resetMFA)
		if svcPassword != "" {
			fmt.Printf("Password updated. It is kept in %s, since the signalith service is given %s; it replaces that password.\n", hashFile, svcPassword)
			fmt.Println("Restart the service to apply it.")
		} else {
			fmt.Printf("Password updated. It is kept in %s and replaces the first password.\n", hashFile)
			fmt.Println("Restart the server to apply it. With the Docker quick start, from the Signalith folder: docker compose -f deploy/docker/docker-compose.yml restart signalith")
		}
		builtinOnInFile(*path)
		if *resetMFA {
			mfaResetInFile(*path)
		}
		if member {
			fmt.Println("This server is a member of a cluster: the password is used only while it keeps its users in its own files. " +
				"While it shares the users of the cluster, the cluster's password applies and this file is not used, not even while OpenSearch is unavailable " +
				"(signalith passwd -local sets the password for that). Run signalith passwd again once OpenSearch answers to change the cluster's password.")
		}
		firstPasswordReplaced(os.Stdout, *path, stateDir)
		return nil
	}
	// Only the hash changes in the file; settings from the environment
	// (such as SIGNALITH_OPENSEARCH_PASSWORD) are not written into it.
	if err := config.SetAdminPasswordHash(*path, h); err != nil {
		return err
	}
	passwdAudit(stateDir, *path, "in signalith.yaml", *resetMFA)
	fmt.Println("Password updated. Restart the server to apply it.")
	builtinOnInFile(*path)
	if *resetMFA {
		mfaResetInFile(*path)
	}
	if member {
		fmt.Println("This server is a member of a cluster: auth.admin_password_hash in signalith.yaml changed, so the next time this server starts " +
			"with OpenSearch available and sharing the users of the cluster, it becomes the password of every server.")
	}
	if os.Getenv("SIGNALITH_ADMIN_PASSWORD") != "" {
		fmt.Println("Note: SIGNALITH_ADMIN_PASSWORD is set in this environment, and wherever it is set for the server it replaces the password in the file.")
	}
	firstPasswordReplaced(os.Stdout, *path, stateDir)
	return nil
}

// passwdAudit leaves the audit line of signalith passwd changing the
// built-in admin's password on this server for the server to log, with
// who ran it (SH-13). A server that shares its users logs the change from
// the shared settings instead.
func passwdAudit(stateDir, path, where string, resetMFA bool) {
	cliAudit(newLogger(io.Discard), stateDir, cliUser(), "password reset", "user", passwdAdminUser(path), "source", users.SourceBuiltin,
		"reason", "signalith passwd set the built-in admin's password ("+where+"); it applies once the server restarts", "reset_mfa", resetMFA)
}

// builtinOnInFile has a built-in admin turned off in the users file of
// the config at path turned on again when the server next starts, with
// the new password: signalith passwd is the way back in when every other
// admin is locked out, and the old password must not work meanwhile.
func builtinOnInFile(path string) {
	c, err := config.Load(path)
	if err != nil {
		return
	}
	if _, err := os.Stat(c.UsersFile()); err != nil {
		return // no users file: nothing was turned off
	}
	off, err := users.SetFileBuiltinOnAtStart(c.UsersFile())
	if err != nil {
		fmt.Printf("Warning: could not check whether the built-in admin is turned off in %s: %v\n", c.UsersFile(), err)
		return
	}
	if off {
		fmt.Println(builtinOnAtRestart)
	}
}

// mfaResetInFile has the built-in admin's two-step sign-in in the users
// file of the config at path removed when the server next starts, with
// the new password (signalith passwd -reset-mfa).
func mfaResetInFile(path string) {
	c, err := config.Load(path)
	if err != nil {
		// The error is not printed: it may quote values of the file.
		fmt.Printf("Warning: the built-in admin's two-step sign-in was not reset: %s could not be read. Run signalith validate to see why.\n", path)
		return
	}
	if _, err := os.Stat(c.UsersFile()); err != nil {
		fmt.Println("The built-in admin has no two-step sign-in to reset.")
		return
	}
	had, err := users.SetFileBuiltinMFAResetAtStart(c.UsersFile())
	switch {
	case err != nil:
		fmt.Printf("Warning: the built-in admin's two-step sign-in was not reset in %s: %v\n", c.UsersFile(), err)
	case had:
		fmt.Println(mfaResetAtRestart)
	default:
		fmt.Println("The built-in admin has no two-step sign-in to reset.")
	}
}

// mfaResetAtRestart tells that the built-in admin's two-step sign-in goes
// when the server restarts with the new password.
const mfaResetAtRestart = "The built-in admin's two-step sign-in is removed when the server restarts with the new password. " +
	"Sign in with the password alone, then set up two-step sign-in again from the account menu."

// builtinOnAtRestart tells that the built-in admin comes back on with the
// new password.
const builtinOnAtRestart = "The built-in admin is turned off; it turns on again when the server restarts with the new password. " +
	"Once you are done, turn it off again on Settings > Users."

// passwdAdminUser returns the built-in admin's name from the config at
// path, for checking that the new password does not contain it, or the
// default name when the config cannot be read here.
func passwdAdminUser(path string) string {
	if c, err := config.Load(path); err == nil && c.Auth.AdminUser != "" {
		return c.Auth.AdminUser
	}
	return config.Default().Auth.AdminUser
}

// readNewPassword asks for the new password twice without showing it.
// When input is not a terminal (a script piping it in), it reads one line.
func readNewPassword(in *os.File, prompt io.Writer) (string, error) {
	return readSecret(in, prompt, "New admin password: ", false)
}

// readSecret asks for a password or key with label, twice, without
// showing it. When input is not a terminal (a script piping it in), it
// reads one line. When orEmpty is set, pressing Enter at the first
// question returns "" (so the caller can make a value); otherwise nothing
// entered is an error.
func readSecret(in *os.File, prompt io.Writer, label string, orEmpty bool) (string, error) {
	fd := int(in.Fd())
	if !term.IsTerminal(fd) {
		line, err := bufio.NewReader(in).ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if err != nil && !errors.Is(err, io.EOF) {
				return "", err
			}
			return "", errors.New("nothing entered; nothing was changed")
		}
		return line, nil
	}
	read := func(label string) (string, error) {
		fmt.Fprint(prompt, label)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(prompt)
		return string(b), err
	}
	v, err := read(label)
	if err != nil {
		return "", err
	}
	if v == "" {
		if orEmpty {
			return "", nil
		}
		return "", errors.New("nothing entered; nothing was changed")
	}
	again, err := read("Type it again: ")
	if err != nil {
		return "", err
	}
	if again != v {
		return "", errors.New("the two entries do not match; nothing was changed")
	}
	return v, nil
}

// openUsers opens the users file and the directory sign-in settings.
func openUsers(c *config.Config) (*users.Store, *users.Directory, error) {
	people, err := users.Open(c.UsersFile())
	if err != nil {
		return nil, nil, err
	}
	people.BuiltinAdmin = c.Auth.AdminUser
	fromFile, err := c.LDAP()
	if err != nil {
		return nil, nil, err
	}
	dir, err := users.OpenDirectory(c.DirectoryFile(), fromFile)
	if err != nil {
		return nil, nil, err
	}
	return people, dir, nil
}

func newStore(c *config.Config) *store.Client {
	return store.New(c.OpenSearchConnection())
}

// newSummaries starts reading which slots eng's summary indexes cover,
// and returns the builder the summaries job runs. Summaries reach back
// no further than ret keeps each data model's events.
func newSummaries(ctx context.Context, c *config.Config, cl *store.Client, eng *search.Engine, ret *retention.Manager, log *slog.Logger, goFn func(func())) *summary.Builder {
	runtime := cluster.RuntimeIndex(c.OpenSearch.IndexPrefix)
	coverage := &summary.Coverage{Client: cl, Runtime: runtime, Log: log}
	eng.Summaries = coverage
	goFn(func() { coverage.Run(ctx) })
	return &summary.Builder{
		Client: cl, Prefix: c.OpenSearch.IndexPrefix, Runtime: runtime, Days: eng.SummaryDays,
		KeepDays: func(model string) (int, bool) {
			s, err := ret.Settings()
			if err != nil {
				return 0, false
			}
			p, _ := s.For(strings.ToLower(model))
			return p.KeepDays, true
		},
		IndexSettings: c.OpenSearch.Replicas.IndexSettings, FieldType: ingest.FieldType, Log: log,
	}
}

// Comparisons with numbers read the fields the template maps. Set once,
// before any engine runs: engines of every tenant read it.
func init() { search.FieldType = ingest.FieldType }

func newEngine(c *config.Config, s store.Searcher) *search.Engine {
	if c.Search.MaxEvents > search.MaxFetchEvents {
		slog.Warn("search.max_events is above what OpenSearch returns for one search; searches use the lower number", "max_events", c.Search.MaxEvents, "used", search.MaxFetchEvents)
	}
	return &search.Engine{Store: s, Opt: search.Options{
		IndexPrefix:     c.OpenSearch.IndexPrefix,
		DefaultEarliest: c.Search.DefaultEarliest,
		MaxEvents:       c.Search.MaxEvents,
		SummaryDays:     c.Search.SummaryDays,
	}}
}

func cmdQuery(args []string) error {
	fs := flag.NewFlagSet("query", flag.ExitOnError)
	path := configFlag(fs)
	explain := fs.Bool("explain", false, "print the OpenSearch request instead of running it")
	fs.Parse(args)
	src := strings.Join(fs.Args(), " ")
	if src == "" {
		return errors.New(`usage: signalith query "datamodel=Authentication | stats count by action"`)
	}
	q, err := query.Parse(src)
	if err != nil {
		return err
	}
	var c *config.Config
	if *explain {
		c, err = config.Load(*path)
		if err != nil {
			c = config.Default() // explaining needs no server
		}
	} else if c, err = config.Load(*path); err != nil {
		return err
	}
	if q.Earliest == "" {
		q.Earliest = c.Search.DefaultEarliest
	}
	eng := newEngine(c, newStore(c))
	if lists, err := assets.NewStore(c.LookupsDir()); err == nil {
		eng.Assets = lists
	}
	if tables, err := lookuptables.Open(lookuptables.Dir(c.LookupsDir())); err == nil {
		eng.Lookups = tables
	}
	eng.GeoIP = geoip.Open(c.GeoIPDir())
	if strings.Contains(src, "intel") || strings.Contains(src, "threatmatch") {
		eng.Intel = intel.NewStore(intel.NewOpenSearch(newStore(c), c.OpenSearch.IndexPrefix))
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		err := eng.Intel.Load(ctx)
		cancel()
		if err != nil && !*explain {
			return fmt.Errorf("could not read threat intel indicators: %w", err)
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if *explain {
		for i, s := range api.Explain(q) {
			fmt.Printf("%d. %s\n", i+1, s)
		}
		plan, err := eng.Compile(q)
		if err != nil {
			return err
		}
		if plan.Body == nil {
			return nil // reads a lookup table, not OpenSearch
		}
		fmt.Printf("\nPOST /%s/_search\n", plan.Index)
		return enc.Encode(plan.Body)
	}
	res, err := eng.Execute(context.Background(), q)
	if err != nil {
		return err
	}
	return enc.Encode(res)
}

func newAssistant(c *config.Config) *assistant.Client {
	return c.AssistantClient()
}

// cmdAsk prints the query for a plain-English question, with how each
// part was understood.
func cmdAsk(args []string) error {
	fs := flag.NewFlagSet("ask", flag.ExitOnError)
	path := configFlag(fs)
	useAI := fs.Bool("ai", false, "ask the configured AI model instead of the built-in translator")
	fs.Parse(args)
	question := strings.Join(fs.Args(), " ")
	if question == "" {
		return errors.New(`usage: signalith ask "failed logins from 203.0.113.9 in the last 24 hours"`)
	}
	c, err := config.Load(*path)
	if err != nil {
		if *useAI {
			return err
		}
		c = config.Default() // the built-in translator needs no server
	}
	var hints nlq.Hints
	if lists, err := assets.NewStore(c.LookupsDir()); err == nil {
		hints = api.AssetHints{A: lists}
	}
	res, err := nlq.Translate(question, hints)
	if err != nil {
		return err
	}
	if *useAI {
		ai := newAssistant(c)
		if ai == nil {
			return errors.New("no AI model is configured; set assistant.provider in the config file")
		}
		q, err := ai.Translate(context.Background(), question, res.Query)
		if err != nil {
			return err
		}
		fmt.Println(q)
		return nil
	}
	fmt.Println(res.Query)
	fmt.Println()
	for _, s := range res.Steps {
		if s.Phrase != "" {
			fmt.Printf("  %-28s %s\n", "\""+s.Phrase+"\"", s.Meaning)
		} else {
			fmt.Printf("  %-28s %s\n", "", s.Meaning)
		}
	}
	if len(res.Unknown) > 0 {
		fmt.Printf("\nNot understood: %s\n", strings.Join(res.Unknown, ", "))
	}
	return nil
}

// cmdServe runs until interrupted (or until the Windows service stops).
func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	path := configFlag(fs)
	fs.Parse(args)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, *path, newLogger(os.Stderr))
}

// newLogger returns the server log. Values in it are cut to a sensible
// length, since some come from whoever connects (such as the user name of
// a failed sign-in).
func newLogger(w io.Writer) *slog.Logger {
	return slog.New(safelog.New(slog.NewTextHandler(w, nil)))
}

// loadConfig loads the config file and makes its master key the one the
// files the server writes are encrypted with; a new master key made later
// is logged.
func loadConfig(path string, log *slog.Logger) (*config.Config, error) {
	c, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	useKeys(c, log)
	return c, nil
}

// logMasterKey says where the master key comes from.
func logMasterKey(c *config.Config, log *slog.Logger) {
	keys := c.Keyring()
	src, err := keys.Source()
	switch {
	case errors.Is(err, secrets.ErrNoKey):
		log.Info("no master key yet; one is made the first time a password or key is stored", "file", keys.DefaultPath())
		return
	case err != nil:
		log.Error("the master key cannot be read, so stored passwords and keys cannot be decrypted or saved", "err", err)
		return
	}
	log.Info("master key for stored passwords and keys", "key", src.String(), "key_id", src.KeyID)
	if src.OldPath != "" {
		log.Info("the previous master key is still kept after a rotation; remove it once nothing needs it: signalith secrets rotate-master -prune", "file", src.OldPath)
	}
	for _, p := range keys.Unused() {
		log.Warn("another master key file is not used; values encrypted with it cannot be read", "file", p)
	}
}

// masterKeyFileProblem refuses to start the server when other accounts on
// this computer can read or replace the master key file, and says how to
// fix it. In an application container (Docker, Podman, Kubernetes) only
// the warning stays: they mount secrets readable by all (mode 0644) by
// default, and no other account runs there. An LXC system container is
// not one (incontainer.AppHere). On Windows the warning is the key file's
// access list allowing broad groups such as Users (CRYPTO-06).
func masterKeyFileProblem(c *config.Config, inContainer bool) error {
	src, err := c.Keyring().Source()
	if err != nil || src.Warning == "" || inContainer {
		return nil
	}
	return fmt.Errorf("%s. The master key opens every stored password and key, so Signalith does not start with a key file "+
		"other accounts can read or replace; fix it and start again", src.Warning)
}

// useKeys makes c's master key the one the files the server writes are
// encrypted with, says where it comes from when that is new (at the first
// start, or after a restart in place that changed it), and encrypts the
// plain values in those files. Each start of the components, a restart in
// place included, goes through here, so a config loaded again brings its
// own master key.
func (r *runner) useKeys(c *config.Config) {
	useKeys(c, r.log)
	if state := keyState(c); state != r.keysLogged {
		r.keysLogged = state
		logMasterKey(c, r.log)
	}
	encryptStores(c, r.log)
}

// keyState sums up where c's master key comes from, to log it only when
// it changes.
func keyState(c *config.Config) string {
	keys := c.Keyring()
	src, err := keys.Source()
	if err != nil {
		return "error: " + err.Error()
	}
	return fmt.Sprint(src.String(), "|", src.KeyID, "|", src.OldPath, "|", src.OldKeyID, "|", keys.Unused())
}

func serve(ctx context.Context, path string, log *slog.Logger) error {
	hardenProcess(log)
	// A crash prints only the goroutine that failed, not every one with
	// the values on its stack. This is Go's default; it cannot lower a
	// GOTRACEBACK set in the environment, and on Linux hardenProcess
	// keeps even GOTRACEBACK=crash from writing a core file.
	debug.SetTraceback("single")
	// A new server started with SIGNALITH_JOIN (Docker) joins its cluster
	// first, which writes the settings and keys loaded next.
	if err := joinFromEnv(path, log); err != nil {
		return err
	}
	c, err := loadConfig(path, log)
	if err != nil {
		return err
	}
	if err := masterKeyFileProblem(c, incontainer.AppHere()); err != nil {
		return err
	}
	// The first start of the Docker quick start with this version decides
	// whether it keeps the plain syslog its older signalith.yaml had,
	// before anything is written in the state folder (see
	// config.DecidePlainSyslog).
	if c, err = decidePlainSyslog(path, c, log); err != nil {
		return err
	}
	// The identity, its lock, the heartbeat and the job lease belong to
	// the process: an in-process restart keeps them.
	node, log, err := openNode(c, log)
	if err != nil {
		return err
	}
	defer node.Close()
	defer node.Stop()
	// The audit spool belongs to the process too, and hears every audit
	// line logged from here on (see sharedaudit.go).
	audits, log := openAudit(c, node, log)
	go audits.sink.Run(ctx)
	go readAuditInbox(ctx, filepath.Join(c.StateDir(), auditSpoolDir), log)
	// The first start of the Docker quick start with this version decides
	// whether it was upgraded from one whose agents send the example
	// ingest token (see config.Config.OldToken).
	if c.OldToken() == config.OldTokenUndecided {
		cl := newStore(c)
		decided := decideDockerUpgradeAtStart(ctx, c, cl, log)
		cl.CloseIdleConnections()
		if decided {
			if c, err = loadConfig(path, log); err != nil {
				return err
			}
		}
	}
	r := newRunner(path, log)
	r.node = node
	r.audit = audits
	// The shared configuration belongs to the process too; each start of
	// the components points it at their OpenSearch client.
	r.shared, r.sharedContent = openShared(c, node, log)
	r.browsers = loadBrowserKey(c, log)
	// The node outlives ctx: stopping gives the job lease up first, which
	// needs it.
	node.Start(context.WithoutCancel(ctx))
	sctx, stopShared := context.WithCancel(ctx)
	r.shared.Start(sctx)
	err = r.run(ctx, c)
	// Wait for the shared settings' loop and the writer of cache.enc, which
	// saves what changed last, before the process may exit.
	stopShared()
	r.shared.Wait()
	return err
}

// instance is every component built from one config: what a restart from
// the Settings page stops and builds again. The web listener, sign-in
// sessions and the user store belong to the runner and carry over.
type instance struct {
	cfg     *config.Config
	srv     *api.Server
	handler http.Handler
	// plain answers plain HTTP on the port that serves HTTPS; handler
	// itself when HTTPS is off.
	plain http.Handler
	// certs is the HTTPS certificate, which syslog over TLS uses too; nil
	// when neither needs one. certKey names the settings it is for.
	certs    *tlsauto.Manager
	certKey  string
	receiver *syslog.Receiver
	// agentHandler serves the agent port, and agentPlain plain HTTP on it;
	// nil when agents send to the web port.
	agentHandler, agentPlain http.Handler
	// retention is the retention manager.
	retention *retention.Manager
	// jobsList are the background jobs, which run only while this server
	// holds the job lease, and node the cluster node that runs them.
	jobsList []cluster.Job
	node     *cluster.Node
	// store is the OpenSearch client, whose idle connections stop says
	// goodbye to.
	store *store.Client
	// downloads are clients made for this instance's downloads (NVD, KEV
	// and EPSS), whose idle connections stop closes too.
	downloads []*http.Client
	cancel    context.CancelFunc
	jobs      sync.WaitGroup // what runs on every server, such as index creation
	log       *slog.Logger
	// tenants runs the tenants' data, when there may be tenants.
	tenants *tenantRuntime
}

// stop ends the background jobs, retention and the syslog receiver, and
// waits for them, so the next instance does not run them twice. The job
// lease is kept: the next instance runs its jobs under the same epoch.
func (in *instance) stop() {
	if in.node != nil {
		in.node.SetJobs(nil)
	}
	if in.tenants != nil {
		in.tenants.stop()
	}
	in.cancel()
	in.jobs.Wait()
	if in.retention != nil {
		in.retention.Wait()
	}
	if in.receiver != nil {
		// Stop receiving and write out what is queued.
		in.receiver.Wait()
		s := in.receiver.Stats()
		in.log.Info("syslog receiver stopped", "received", s.Received, "dropped", s.Dropped, "write_failed", s.WriteFailed, "rejected", s.Rejected,
			"spooled", s.Spooled, "replayed", s.Replayed, "left_in_spool", s.SpoolEvents, "spool_dropped", s.SpoolDropped)
	}
	if in.store != nil {
		in.store.CloseIdleConnections()
	}
	for _, c := range in.downloads {
		c.CloseIdleConnections()
	}
}

// syslogSpoolDir is the syslog spool's folder in the state folder.
const syslogSpoolDir = "syslog-spool"

// start builds every component from c and starts the background jobs.
// On an error, what had started is stopped again.
func (r *runner) start(parent context.Context, c *config.Config) (*instance, error) {
	log := r.log
	tlsauto.SetMinVersion(c.Server.TLS13Only())
	ctx, cancel := context.WithCancel(parent)
	in := &instance{cfg: c, cancel: cancel, log: log}
	started := false
	defer func() {
		if !started {
			in.stop()
		}
	}()
	if r.failStart != nil {
		if err := r.failStart(c); err != nil {
			return nil, err
		}
	}
	if p := c.SettingsProblem(); p != "" {
		log.Error("settings from the Settings page are not in use", "file", c.SettingsFile(), "problem", p)
	}
	for _, w := range c.SettingsWarnings() {
		log.Warn("Settings page: " + w)
	}
	if keys := c.PageKeys(); len(keys) > 0 {
		log.Info("settings changed on the Settings page are in use", "settings", strings.Join(keys, ","), "file", c.SettingsFile())
	}
	for _, w := range c.Warnings() {
		log.Warn(w)
	}
	if f := c.AdminPasswordChanged(); f != "" {
		log.Info("the built-in admin's password was set with signalith passwd and is kept in a file of its own", "file", f)
	}
	logDemo(c, log)
	// The HTTPS certificate, which syslog over TLS uses too. A restart
	// keeps the one in use when its settings did not change, and its own
	// certificate authority in any case.
	certs, certKey, err := r.certificates(c)
	if err != nil {
		return nil, err
	}
	if certs != nil {
		in.certs, in.certKey = certs, certKey
		in.jobs.Go(func() { certs.Run(ctx) })
	}
	// The agent port, before the parts that tell agents where to send:
	// when the default one of a server upgraded from before 0.3 cannot be
	// listened on, they keep sending to the web port.
	if err := r.listenAgents(c, certs); err != nil {
		in.cancel()
		return nil, err
	}
	// The master key, again after a restart: the files saved from now on
	// are encrypted with this config's, and their plain values with it.
	r.useKeys(c)
	cl := newStore(c)
	in.store = cl
	// The shared configuration looks at this OpenSearch first: whether
	// the feeds and retention policies come from it or from this server's
	// files depends on what it finds.
	sharedOn, settingsOn := false, false
	// follow starts following the settings once the server is complete.
	var follow func()
	if r.node != nil {
		sharedOn = useShared(r.shared, r.sharedContent, c, cl)
		// The settings of the Settings page come from the shared settings
		// when c was loaded with them, or would have been but could not
		// start with them (see startWithout).
		settingsOn = r.settingsShared() && (c.SharedSettings() || c.SharedSkipped())
		r.sharedContent.settingsOn.Store(settingsOn)
		if settingsOn {
			r.sharedContent.followDocs(r.shared)
		}
	}
	ret := newRetention(c, cl, log)
	archiveCrypto(ret.Archive, c, r.clusterKey)
	warnUntrustedArchives(log, ret.Archive, c)
	if sharedOn {
		r.sharedContent.sharedRetention(ret)
	} else {
		r.sharedContent.holdRetention(ret)
	}
	r.useAudit(ctx, in, c, cl, ret)
	maxAge := eventAge(c, ret)
	// The ingest slots and the memory for batches arriving are the whole
	// server's: every tenant's pipeline shares them (see ingest.Limits).
	ingestLimits := ingest.NewLimits(c.Ingest.MaxConcurrent, ingest.DefaultMaxReceiving)
	pipeline := &ingest.Pipeline{Store: store.NewBulkGroup(cl, 0), ByQuery: cl, Prefix: c.OpenSearch.IndexPrefix, MaxEventAge: maxAge, Limits: ingestLimits, Log: log,
		Rollover: &ingest.Rollover{Client: cl, Prefix: c.OpenSearch.IndexPrefix, MaxShardBytes: c.OpenSearch.RolloverBytes(), Log: log,
			ByMonth: byMonth(c, ret, r.shared)}}
	pipeline.Rollover.SetReleased(c.Ingest.UnpinnedFields)
	in.jobs.Go(func() { pipeline.Rollover.Run(ctx) })
	pipeline.SetURLQuery(c.URLQueryMode())
	// Each day's new field names are shared out among the servers that
	// stored events in the last 10 minutes, and none are added to an index
	// whose mapping is near OpenSearch's limit. The node lasts across
	// restarts in place; without one (some tests) this server is alone.
	indexingServers := func() int { return r.node.IndexingServers(10 * time.Minute) }
	pipeline.Servers = indexingServers
	pipeline.FieldCount = ingest.MappingFieldCount(cl)
	// Custom parsers admins save on the Add data page read the records
	// agents send under their tags, and syslog from the programs they name.
	parsers := r.parsersRegistry(c, sharedOn)
	pipeline.Custom = parsers
	// Closed once the index template is in place, so syslog does not
	// create the day's first indices with the wrong field types.
	templateReady := make(chan struct{})
	var receiver *syslog.Receiver
	// A public demo takes no events in, so it opens no syslog port.
	if c.Syslog.Enabled() && !c.DemoOn() {
		sc := syslog.Config{
			UDP: c.Syslog.UDP, TCP: c.Syslog.TCP, TLS: c.Syslog.TLS,
			Allow: c.Syslog.AllowList(), Ready: templateReady,
			MaxAge: maxAge, PublicPort: c.Syslog.PublicPort,
			InContainer: incontainer.AppHere(),
			Servers:     indexingServers,
			Proxy:       proxyFor(c, c.Syslog.ProxyProtocol, log),
			// Batches OpenSearch refuses for now wait here, on this
			// server's own disk, until it takes them.
			SpoolDir:      filepath.Join(c.StateDir(), syslogSpoolDir),
			SpoolMaxBytes: c.Syslog.SpoolBytes(),
		}
		if certs != nil {
			sc.GetCertificate = certs.GetCertificate
			sc.OnRefusal = func(addr string) { certs.NoteRefusal(addr, "syslog") }
			// The names senders use, for the Security page's strict
			// certificate authority.
			sc.OnTLSName = certs.NoteName
		}
		receiver = syslog.New(sc, pipeline, log)
		receiver.Custom = parsers.Syslog
		if err := receiver.Start(ctx); err != nil {
			return nil, keyed(err, "syslog.udp", "syslog.tcp", "syslog.tls")
		}
		in.receiver = receiver
		var addrs []any
		for _, l := range receiver.Stats().Listeners {
			addrs = append(addrs, l.Protocol, l.Address)
		}
		allow := "private, loopback and link-local senders only"
		if len(c.Syslog.Allow) > 0 {
			allow = strings.Join(c.Syslog.Allow, ", ")
		}
		log.Info("syslog receiver listening", append(addrs, "allow", allow)...)
	}
	// The retention policies may change while this runs, on the page or,
	// for shared ones, on another server: the event age follows them.
	live := &liveMaxAge{c: c, ret: ret, pipeline: pipeline, last: maxAge}
	if receiver != nil {
		live.receiver = receiver
	}
	ret.OnSettings = func(s retention.Settings) { live.update(&s) }
	if sharedOn {
		r.sharedContent.docs.OnRetention(func() { live.update(nil) })
	}
	eng := newEngine(c, cl)
	// A damaged list must not keep Signalith from starting: it starts with
	// empty lists, and picks the file up once it is fixed.
	lists, err := assets.OpenStore(c.LookupsDir())
	if err != nil {
		log.Error("asset or identity list has errors; using empty lists until it is fixed", "err", err)
	}
	log.Info("asset and identity lists loaded", "assets", len(lists.Assets()), "identities", len(lists.Identities()), "dir", c.LookupsDir())
	eng.Assets = lists
	in.jobs.Go(func() { reloadLookups(ctx, lists, log) })
	// Every server reads which slots summary indexes cover; the server
	// that runs the background jobs keeps them (the summaries job).
	sumBuilder := newSummaries(ctx, c, cl, eng, ret, log, in.jobs.Go)
	// Likewise a damaged lookup table is left out, and the rest load.
	tables, err := lookuptables.Open(lookuptables.Dir(c.LookupsDir()))
	if err != nil {
		log.Error("some lookup tables could not be read and are left out", "err", err)
	}
	eng.Lookups = tables
	eng.GeoIP = geoip.Open(c.GeoIPDir())
	ibackend := intel.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	ibackend.Replicas = c.OpenSearch.Replicas.IndexSettings()
	indicators := intel.NewStore(ibackend)
	eng.Intel = indicators
	feeds := newFeeds(c, indicators, log)
	if sharedOn {
		r.sharedContent.sharedFeeds(ctx, feeds, indicators, cl, c.OpenSearch.IndexPrefix, &in.jobs)
	} else {
		r.sharedContent.holdFeeds(feeds)
	}
	if err := feeds.Load(); err != nil {
		if sharedOn {
			log.Error("the shared threat intel feed list cannot be read from OpenSearch yet; feeds download once it can", "err", err)
		} else {
			log.Error("threat intel feeds added on the Threat intel page cannot be used until the file is fixed", "err", err)
		}
	}
	// A content update installed earlier goes into use before the
	// detections load.
	// The newest signing key revocation list this server has seen, which
	// content checks download and agents are handed (docs/key-management.md).
	revocations := &keytrust.Store{Dir: filepath.Join(c.StateDir(), "keytrust")}
	updater := &content.Updater{Dir: filepath.Join(c.DetectionsDir(), "content"), Log: log, Revocations: revocations}
	updater.Start()
	lib, problems, err := detect.NewLibrary(c.DetectionsDir())
	if err != nil {
		return nil, err
	}
	updater.Library = lib
	for _, p := range problems {
		// One bad file should not stop the SIEM; it is skipped and reported.
		log.Error("detection skipped", "err", p)
	}
	boards, err := dashboards.NewStore(c.DashboardsDir())
	if err != nil {
		return nil, fmt.Errorf("dashboards.dir: %w", err)
	}
	if _, problems, err := boards.List(); err == nil {
		for _, p := range problems {
			log.Error("dashboard file has errors; fix it to show the dashboard", "file", p.File, "err", p.Error)
		}
	}
	if r.sharedContent != nil {
		// Saved in this server's folders until the shared library is in
		// use: held while they move into it (importhold.go).
		lib.Hold = r.sharedContent.holdFile(shared.ImportDetections)
		boards.Hold = r.sharedContent.holdFile(shared.ImportDashboards)
		lists.Hold = r.sharedContent.holdFile(shared.ImportLookups)
		if err := r.sharedContent.library.start(ctx, r.shared, sharedOn && r.shared.SharedLibrary(), c, lib, boards, &in.jobs); err != nil {
			return nil, err
		}
		r.sharedContent.library.startLists(ctx, r.shared, sharedOn && r.shared.SharedLookups(), c, lists, &in.jobs)
	}
	// The users, the directory sign-in settings and the sessions: shared
	// by the servers of the cluster once every one reads them there, else
	// this server's own.
	var parts *usersParts
	if sharedOn && r.shared.SharedUsers() {
		if parts, err = r.sharedContent.users.start(ctx, r.shared, r.node, c, cl, r.limiter, r.browsers, &in.jobs); err != nil {
			return nil, err
		}
	}
	// A change of the first password that reached this server while its
	// users moved is kept, and so is the session that made it. Checked
	// before the shared users are in use, so sign-ins that finish meanwhile
	// stay in the sessions carry moves.
	cc := c
	if parts != nil {
		if h := keepFirstPasswordChange(ctx, parts.sessions.Docs, c, log); h != "" {
			cc = c.WithAdminHashFile(h)
		}
	}
	if r.sharedContent != nil {
		r.sharedContent.users.use(parts)
	}
	var people *users.Store
	var dir *users.Directory
	if parts != nil {
		// The sessions made while this server kept its users in its own
		// files carry over.
		parts.carry(ctx, r.sessions, r.people, cc, log)
		people, dir = parts.store, parts.dir
		n := people.Count()
		log.Info("users loaded from the shared settings", "local", n[users.SourceLocal], "directory", n[users.SourceDirectory])
	} else {
		// The sessions are kept here again.
		r.sessions.Forward(nil)
		// Lockouts other servers reported while the users were shared no
		// longer count.
		r.limiter.External(nil)
		r.limiter.SetLockSecret(nil)
		if people, dir, err = r.openUsers(c); err != nil {
			return nil, err
		}
		if _, clash := people.Get(c.Auth.AdminUser); clash {
			log.Warn("a user on the Users page has the built-in admin's name; that name signs in as the built-in admin", "user", c.Auth.AdminUser)
		}
		n := people.Count()
		log.Info("users loaded", "local", n[users.SourceLocal], "directory", n[users.SourceDirectory], "file", c.UsersFile())
	}
	if (os.Getenv("SIGNALITH_LDAP_BIND_PASSWORD") != "" || os.Getenv("SIGNALITH_LDAP_BIND_PASSWORD_FILE") != "") && c.Auth.LDAP == nil {
		log.Warn("SIGNALITH_LDAP_BIND_PASSWORD is set but signalith.yaml has no auth.ldap, so it is not used; directory sign-in set up on the Users page keeps its own bind password")
	}
	if s := dir.Settings(); s.IsEnabled() {
		log.Info("directory sign-in is on", "server", s.URL, "from_config_file", dir.FromConfig(), "shared", parts != nil)
		for _, w := range s.Warnings() {
			log.Warn("directory sign-in: " + w)
		}
	}
	fstore := findings.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	fstore.Replicas = c.OpenSearch.Replicas.IndexSettings()
	cstore := cases.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	cstore.Replicas = c.OpenSearch.Replicas.IndexSettings()
	cfiles := casefiles.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	cfiles.Replicas = c.OpenSearch.Replicas.IndexSettings()
	// Scheduled snapshots: the server that runs the background jobs keeps
	// OpenSearch's snapshot policy in step with the backup settings; every
	// server reads how they go for the Health page.
	snaps := &snapshots.Manager{Client: cl, Prefix: c.OpenSearch.IndexPrefix, Log: log,
		Docker: incontainer.Here() && config.DockerQuickStart(os.Getenv)}
	chist := compliancehist.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	chist.Replicas = c.OpenSearch.Replicas.IndexSettings()
	nstore := notebooks.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	nstore.Replicas = c.OpenSearch.Replicas.IndexSettings()
	// Hosts running osquery, managed from the Endpoints page. Each server
	// notes the hosts that reach it and writes their last contact in bulk.
	estore := endpoint.NewStore(cl, c.OpenSearch.IndexPrefix)
	in.jobs.Go(func() { estore.Run(ctx, 30*time.Second) })
	// The Suricata rule tuning network sensors fetch (Settings > Network
	// sensors), one document next to the endpoint settings.
	tuning := sensortune.NewStore(cl, c.OpenSearch.IndexPrefix)
	// Network scans for vulnerabilities, set up on the Vulnerabilities
	// page. Every server runs the scans of the networks that name it as
	// their scanner; the server that runs the background jobs runs the
	// rest.
	vstore := vulnscan.NewStore(cl, c.OpenSearch.IndexPrefix)
	// The SSH and Windows logins OpenVAS signs in with, encrypted.
	vstore.Keys = newLoginKeys(c, r.clusterKey, clusteredRuntime(r.shared))
	nvd := vulnscan.NewNVD(c.NVDURL(), c.Vulns.NVDAPIKey)
	// The addresses are set on the Settings page: download them as feeds
	// are, never from this machine, its OpenSearch or a metadata service.
	nvd.HTTP = newDownloadClient(c)
	nvd.HTTP.Timeout = 2 * time.Minute
	in.downloads = append(in.downloads, nvd.HTTP)
	sensorHosts := &sensorDiscovery{cl: cl, prefix: c.OpenSearch.IndexPrefix, log: log}
	in.jobs.Go(func() { feedFoundAssets(ctx, estore, vstore, sensorHosts, lists, log) })
	// Notifications: the channels and rules set on the Notifications
	// page, and the deliveries index that makes each message go out once.
	notes, deliveries, senders := newNotify(c, cl, log)
	if err := notes.Load(); err != nil {
		log.Error("notifications are not sent until the notifications file is fixed", "err", err)
	}
	newSched := func() *detect.Scheduler {
		s := &detect.Scheduler{
			Library: lib, Engine: eng, Findings: fstore, Log: log,
			Risk: &risk.Store{Client: cl, Prefix: c.OpenSearch.IndexPrefix}, Assets: lists,
			MaxFindingsPerRun: c.Detections.MaxFindingsPerRun, Settle: detect.DefaultSettle, LateLimiter: serverLateRuns,
			Runtime: cl, RuntimeIndex: cluster.RuntimeIndex(c.OpenSearch.IndexPrefix),
		}
		s.SetCatchUp(c.DetectionsCatchUp())
		s.SetSpread(c.Detections.SpreadOn())
		s.SetSearchBudget(c.Detections.SearchBudget)
		return s
	}
	sched := newSched()
	// spread runs the detection buckets assigned to this server, when the
	// detections are spread over the servers (see detspread.go).
	var spread *detSpread
	// Behavior baselines: the server that runs the background jobs learns
	// how each user and host usually behaves, and adds risk for what is
	// new or rare (see internal/baselines).
	blStore := baselines.NewStore(cl, c.OpenSearch.IndexPrefix)
	behavior := &baselines.Engine{Store: blStore, Search: eng, Risk: &risk.Store{Client: cl, Prefix: c.OpenSearch.IndexPrefix},
		Assets: lists, HTTP: newDownloadClient(c), FileDir: filepath.Join(c.LookupsDir(), "ipdb"), Log: log}
	if c.DemoOn() {
		// A public demo downloads nothing an admin names: IP database
		// files in the ipdb folder still work.
		behavior.HTTP = nil
	}
	if saved, err := ret.Store.Get(); err != nil {
		if sharedOn {
			log.Error("the shared retention policies cannot be read from OpenSearch yet; retention is paused until they can", "err", err)
		} else {
			log.Error("retention settings file has errors; retention is paused until it is fixed", "err", err)
		}
	} else if !sharedOn && saved.Default != nil && c.Retention.Default == nil && saved.Default.KeepDays != c.Retention.Days {
		log.Info("the default retention policy saved on the Data retention page replaces retention.days",
			"retention.days", c.Retention.Days, "keep_days", saved.Default.KeepDays)
	}
	// The one-click sample data loads a week of made-up activity through
	// the same parsers and its own ingest pipeline, and removes it exactly.
	// An admin may load or remove it on any server: it is not a background
	// job, and its detection backfill reads and marks only its own data, so
	// it does not wait for the job lease. What it wrote is recorded in the
	// runtime index, which every server that shares this OpenSearch reads,
	// so they all show the same sample and only one load happens at a time.
	sampleServer, sampleNode := "", ""
	if r.node != nil {
		sampleServer, sampleNode = r.node.Name(), r.node.ID()
	}
	if sampleServer == "" {
		sampleServer, _ = os.Hostname()
	}
	sampleLoader := &sample.Loader{
		Prefix:   c.OpenSearch.IndexPrefix,
		Bulk:     cl,
		OS:       cl,
		Docs:     cl,
		Intel:    indicators,
		Vulns:    vstore,
		Assets:   lists,
		Library:  lib,
		Engine:   eng,
		Findings: fstore,
		Cases:    cstore,
		Risk:     &risk.Store{Client: cl, Prefix: c.OpenSearch.IndexPrefix},
		Server:   sampleServer,
		NodeID:   sampleNode,
		URLQuery: pipeline.URLQuery,
		Log:      log,
	}
	dispatcher := &notify.Dispatcher{
		Settings: notes, Findings: fstore, Deliveries: deliveries, Sender: senders, Server: sampleServer, Log: log,
		PublicURL: func() string { return c.Server.PublicURL },
		Audit:     r.auditAlertSource(c, cl),
		Tap:       r.auditTap(),
		KnownUser: func(name string) bool {
			if strings.EqualFold(strings.TrimSpace(name), c.Auth.AdminUser) {
				return true
			}
			_, ok := people.Get(name)
			return ok
		},
	}
	// Each server keeps the sample's asset and identity context in its own
	// lookups folder, and its threat intel in memory: follow a load or
	// removal made on another server.
	in.jobs.Go(func() { sampleLoader.WatchLists(ctx, time.Minute) })
	// Every server logs, and shows on its Health page, the alerts about
	// its own audit-log records, whether or not it sends alerts or can
	// reach OpenSearch.
	in.jobs.Go(func() { dispatcher.RunLocal(ctx) })
	// Response actions: analysts run them by hand from a finding or a
	// case, on whichever server they use, so every server can; each run
	// is recorded in the <prefix>_actions index.
	astore := respond.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	astore.Replicas = c.OpenSearch.Replicas.IndexSettings()
	responder := &respond.Runner{
		Actions:    &respond.Actions{File: c.ResponseFile(), Log: log},
		Directory:  dir.Settings,
		ScriptsDir: c.ResponseScriptsDir(),
		Store:      astore,
		Server:     sampleServer,
		Log:        log,
	}
	if p := intel.ProtectedAddr(c.OpenSearch.URL); p != "" {
		responder.Protected = []string{p}
	}
	ensureScriptsDir(c.ResponseScriptsDir(), log)
	// Playbooks: set on the Playbooks page, run by the server that runs
	// the background jobs; each run is claimed in <prefix>_playbook_runs.
	pbooks := &playbooks.Manager{File: c.PlaybooksFile()}
	if err := pbooks.Load(); err != nil {
		log.Error("playbooks do not start until the playbooks file is fixed", "err", err)
	}
	pruns := playbooks.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	pruns.Replicas = c.OpenSearch.Replicas.IndexSettings()
	// The buttons in Slack and Teams messages: linked chat accounts and
	// where Teams app channels post are kept in <prefix>_chat, so a click
	// may reach any server.
	chats := chatops.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	chats.Replicas = c.OpenSearch.Replicas.IndexSettings()
	senders.Conversations = chats
	// Ticketing: Jira and ServiceNow connections set on Settings >
	// Ticketing, kept in step with cases by the server that runs the
	// background jobs; what each ticket last sent and saw is kept in
	// <prefix>_ticket_sync.
	tickets := &ticketing.Manager{File: c.TicketingFile(), Log: log}
	if err := tickets.Load(); err != nil {
		log.Error("tickets are not kept in step until the ticketing file is fixed", "err", err)
	}
	tlinks := ticketing.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	tlinks.Replicas = c.OpenSearch.Replicas.IndexSettings()
	tsync := &ticketing.Service{Settings: tickets, Cases: cstore, Links: tlinks, Server: sampleServer, Log: log,
		PublicURL: func() string { return c.Server.PublicURL }}
	if p := intel.ProtectedAddr(c.OpenSearch.URL); p != "" {
		tsync.Protected = notify.Protected{p}
	}
	// Sessions and the failed sign-in limits carry over a restart (shared
	// sessions are in OpenSearch, with this server's cache of them kept).
	r.sessions.SetIdle(c.SessionIdle())
	r.sessions.SetMaxAge(c.SessionMaxAge())
	// Agent tokens: one per agent or group, kept in the runtime index so
	// every server that shares this OpenSearch accepts the same ones and
	// refuses a revoked one within seconds. Revoking one removes the
	// osquery hosts enrolled with it.
	tokens := &agenttokens.Registry{Client: cl, Prefix: c.OpenSearch.IndexPrefix, Log: log, Node: func() string { return sampleNode }}
	tokens.OnRevoke(estore.RevokeToken)
	// The shared tokens come from the configuration in use, which the
	// server holds once it exists; set before the first load so that load
	// and the server never race to set it.
	var tokenSrv atomic.Pointer[api.Server]
	tokens.Legacy = func() []agenttokens.Legacy {
		if s := tokenSrv.Load(); s != nil {
			return api.LegacyTokens(s.Running())
		}
		return api.LegacyTokens(c)
	}
	{
		lctx, lcancel := context.WithTimeout(ctx, 5*time.Second)
		if err := tokens.Load(lctx); err != nil {
			log.Warn("agent tokens could not be read from OpenSearch yet; agents that send with one are asked to send again until they are", "err", err)
		}
		lcancel()
	}
	in.jobs.Go(func() { tokens.Run(ctx) })
	// OpenVAS, optional, runs the deeper scans of this server's networks
	// that ask for them.
	var openvas *vulnscan.OpenVAS
	if c.Vulns.OpenVASAddress != "" {
		openvas = &vulnscan.OpenVAS{Address: c.Vulns.OpenVASAddress, Username: c.Vulns.OpenVASUsername,
			Password: c.Vulns.OpenVASPassword, CAFile: c.Vulns.OpenVASCAFile, Log: log}
	}
	// CISA's KEV catalog and FIRST's EPSS scores rank what scans find.
	exploits := vulnscan.NewExploitFeeds(vstore, c.Vulns.KEVURL, c.Vulns.EPSSURL)
	exploits.HTTP = newDownloadClient(c)
	exploits.HTTP.Timeout = 5 * time.Minute
	in.downloads = append(in.downloads, exploits.HTTP)
	exploits.Log = log
	// The packages osquery hosts list, matched to their distribution's
	// advisories from OSV.dev, downloaded as feeds are (ASI-19).
	packages := vulnscan.NewPackageCheck(vstore, estore, c.Vulns.OSVURL)
	packages.HTTP = newDownloadClient(c)
	packages.HTTP.Timeout = 10 * time.Minute
	in.downloads = append(in.downloads, packages.HTTP)
	packages.Events, packages.Server, packages.Log = pipeline, sampleServer, log
	scanner := &vulnscan.Scanner{
		Store: vstore, NVD: nvd, Events: pipeline, Server: sampleServer, NodeID: sampleNode, Log: log, OpenVAS: openvas, Exploits: exploits,
		Packages: packages,
		Checker:  &vulnscan.Checker{NVD: nvd, Docker: cluster.InContainer(), OpenVAS: openvas, Exploits: exploits, Packages: packages},
	}
	if r.node != nil {
		scanner.Leader, scanner.Paused = r.node.RunsJobs, r.node.WritesRefused
	}
	// Results the Vigil scanner sends to the HEC intake, with a token
	// made for it, also go on the Vulnerabilities page.
	pipeline.VigilResults = func(ctx context.Context, evs []ingest.Event) {
		if err := vstore.ImportVigil(ctx, evs, exploits.Current()); err != nil {
			log.Warn("not all of Vigil's results were kept for the Vulnerabilities page; they are stored as events", "err", err)
		}
	}
	// The agents that send events, for the Endpoints page: counted here,
	// written once a minute to the runtime index next to the agent
	// tokens' use, and listed across every server.
	agentsInv := &agentinv.Inventory{Client: cl, Prefix: c.OpenSearch.IndexPrefix, Log: log,
		Node: func() string { return sampleNode }, Server: func() string { return sampleServer },
		ServerCA: func() string {
			if certs == nil || !c.Server.HTTPS() {
				return ""
			}
			return agentinv.Pin(certs.Fingerprint())
		},
		Leader: func() bool { return r.node != nil && r.node.RunsJobs() }}
	// The cluster's one certificate authority, once it has one.
	tlsStatus := r.sharedTLS(ctx, in, c, certs, agentsInv)
	// This server's own OpenSearch certificate, once the cluster keeps
	// OpenSearch's certificate authority.
	osIdentity := r.osIdentity(ctx, in, c)
	r.agents.Store(agentsInv)
	in.jobs.Go(func() { agentsInv.Run(ctx) })
	// A network sensor gone silent cannot be searched for: the server
	// that runs the background jobs writes an event for it, which the
	// built-in detection network-sensor-unhealthy reads. A host's
	// Signalith Agent gone silent gets one too, which agent-silent reads,
	// unless its token was revoked or its line has the alert off.
	sensorWatch := &agentinv.SensorWatch{Agents: agentsInv, Events: pipeline, Log: log,
		HostSilentAfter: func(token string) time.Duration {
			if token == "" || !tokens.Active(token) {
				return 0
			}
			return tokens.Collect(token).SilentAfter()
		}}
	if r.node != nil {
		sensorWatch.Leader = r.node.RunsJobs
	}
	in.jobs.Go(func() { sensorWatch.Run(ctx) })
	srv := &api.Server{
		Config:     c,
		Tokens:     tokens,
		Agents:     agentsInv,
		Engine:     eng,
		Pipeline:   pipeline,
		Parsers:    parsers,
		EventAge:   live,
		Syslog:     receiver,
		Backend:    cl,
		Detections: lib,
		Scheduler:  sched,
		Findings:   fstore,
		Assets:     lists,
		Intel:      indicators,
		Feeds:      feeds,
		Notify: &api.Notify{Settings: notes, Deliveries: deliveries, Sender: senders, Server: sampleServer, AuditFrom: r.auditFromFunc(), AuditWarning: dispatcher.AuditWarning,
			LocalAlerts: dispatcher.LocalAlerts},
		Dashboards:        boards,
		Cases:             cstore,
		CaseFiles:         cfiles,
		ComplianceHistory: chist,
		Snapshots:         snaps,
		Notebooks:         nstore,
		Respond:           responder,
		Playbooks:         &api.Playbooks{Manager: pbooks, Runs: pruns},
		Chat:              &api.Chat{Store: chats},
		Ticketing:         &api.Ticketing{Service: tsync},
		Retention:         ret,
		Sample:            sampleLoader,
		SetupGuide:        &setupguide.OpenSearch{Docs: cl, Prefix: c.OpenSearch.IndexPrefix},
		FindingViews:      &findingviews.OpenSearch{Docs: cl, Prefix: c.OpenSearch.IndexPrefix},
		SearchViews:       &findingviews.OpenSearch{Docs: cl, Prefix: c.OpenSearch.IndexPrefix, Kind: findingviews.Searches},
		ExceptionRequests: &exceptionreqs.OpenSearch{Docs: cl, Prefix: c.OpenSearch.IndexPrefix},
		CaseTemplates:     &casetemplates.OpenSearch{Docs: cl, Prefix: c.OpenSearch.IndexPrefix},
		Content:           updater,
		Revocations:       revocations,
		Endpoints:         estore,
		SensorTuning:      tuning,
		Vulns:             &api.Vulns{Store: vstore, Scanner: scanner},
		Baselines:         blStore,
		Background:        r.backgroundContext(parent),
		Assistant:         newAssistant(c),
		Users:             people,
		Directory:         dir,
		TLS:               certs,
		Sessions:          r.sessions,
		Limiter:           r.limiter,
		Restarter:         r,
		Security:          r.security,
		Started:           r.started,
		UI:                web.FS(),
		Log:               log,
		Version:           version,
	}
	followProxyTrust(srv)
	// Likewise a host that stopped sending: the server that runs the
	// background jobs writes an event when a steady source goes quiet, which
	// the built-in detection data-source-stopped reads.
	sourceWatch := &dashboards.SourceWatch{Engine: eng, Events: pipeline, Log: log,
		StaleAfter: func() time.Duration { return srv.Running().StaleAfter() }}
	if r.node != nil {
		sourceWatch.Leader = r.node.RunsJobs
	}
	in.jobs.Go(func() { sourceWatch.Run(ctx) })
	srv.KnownBrowsers = r.browsers
	snaps.Settings = func() snapshots.Settings { return srv.Running().SnapshotSettings() }
	srv.Join = r.sharedJoin(c, certs)
	if r.shared != nil && r.sharedContent != nil {
		srv.ComplianceNotes = r.sharedContent.comp
		srv.ReportSigner, srv.ReportKeys = reportSigning(c, r.shared, r.sharedContent.reportKeys)
	} else {
		srv.ReportSigner, srv.ReportKeys = reportSigning(c, nil, nil)
	}
	wireFeatures(srv, r.shared)
	if parts == nil && r.sharedContent != nil {
		srv.BuiltinSetHere = r.sharedContent.users.builtinSetHere(c)
	}
	if parts != nil {
		srv.SessionStore, srv.KnownBrowsers, srv.SharedUsers = parts.sessions, parts.browsers, parts.api(c)
		if rt := r.shared; rt != nil {
			srv.SharedUsers.APITokens = func() string {
				if rt.APITokens() {
					return ""
				}
				return "API tokens need every server on a version that supports them: upgrade the others first."
			}
			srv.SharedUsers.BuiltinOff = func() string {
				if rt.BuiltinOff() {
					return ""
				}
				return "Turning off the built-in admin needs every server on a version that supports it: upgrade the others first."
			}
		}
	}
	in.jobs.Go(func() { srv.RunContentUpdates(ctx) })
	// Rules that escalate late findings follow the due times set on the
	// Settings page.
	dispatcher.SLA = func() findings.SLA { return srv.Running().FindingSLA() }
	pbRunner := &playbooks.Runner{
		Playbooks: pbooks, Findings: fstore, Runs: pruns, Desk: srv.PlaybookDesk(), Respond: responder,
		Notify: notes, Sender: senders, Deliveries: deliveries, Server: sampleServer, Log: log,
		PublicURL: func() string { return c.Server.PublicURL },
	}
	// Every server makes the indices it uses when they are missing; the
	// indicesReady channel is closed once it has tried, and the flags say
	// which ones are there. Changes to existing indices and the background
	// jobs are for the one server that runs those.
	indicesReady := make(chan struct{})
	var intelOK, casesOK, notebooksOK, findingsOK, notifyOK, playbooksOK, respondOK, vulnsOK, baselinesOK, chatOK, ticketsOK bool
	in.jobs.Go(func() {
		if !ensureTemplate(ctx, cl, c, log) {
			return
		}
		close(templateReady)
		in.jobs.Go(func() { keepTemplate(ctx, cl, c, log) })
		if err := ibackend.EnsureIndex(ctx); err != nil {
			log.Error("could not create the threat intel index; threat intel will not work", "index", ibackend.Index, "err", err)
		} else {
			intelOK = true
			in.jobs.Go(func() { indicators.Watch(ctx, time.Minute, log) })
		}
		if err := cstore.EnsureIndex(ctx); err != nil {
			log.Error("could not create the cases index; investigations will not work", "index", cstore.Index, "err", err)
		} else {
			casesOK = true
		}
		if err := nstore.EnsureIndex(ctx); err != nil {
			log.Error("could not create the hunting notebooks index; notebooks cannot be saved", "index", nstore.Index, "err", err)
		} else {
			notebooksOK = true
		}
		if err := fstore.EnsureIndex(ctx); err != nil {
			log.Error("could not create the findings index; detections will not run", "index", fstore.Index, "err", err)
		} else {
			findingsOK = true
		}
		if err := estore.EnsureIndex(ctx); err != nil {
			log.Error("could not create the endpoints index; osquery hosts cannot enroll", "index", estore.Index, "err", err)
		}
		vulnsOK = true
		if err := vstore.EnsureIndex(ctx); err != nil {
			log.Error("could not create the vulnerabilities index; network scans will not run", "index", vstore.Index, "err", err)
			vulnsOK = false
		}
		if err := deliveries.EnsureIndex(ctx); err != nil {
			log.Error("could not create the notifications index; notifications will not be sent", "index", deliveries.Index, "err", err)
		} else {
			notifyOK = true
		}
		if err := astore.EnsureIndex(ctx); err != nil {
			log.Error("could not create the response actions index; response actions will not run", "index", astore.Index, "err", err)
		} else {
			respondOK = true
		}
		if err := pruns.EnsureIndex(ctx); err != nil {
			log.Error("could not create the playbook runs index; playbooks will not run", "index", pruns.Index, "err", err)
		} else {
			playbooksOK = true
		}
		if err := blStore.EnsureIndex(ctx); err != nil {
			log.Error("could not create the behavior baselines index; behavior baselines will not learn", "index", blStore.Index, "err", err)
		} else {
			baselinesOK = true
		}
		if err := chats.EnsureIndex(ctx); err != nil {
			log.Error("could not create the chat index; buttons in Slack and Teams messages will not work", "index", chats.Index, "err", err)
		} else {
			chatOK = true
		}
		if err := tlinks.EnsureIndex(ctx); err != nil {
			log.Error("could not create the ticket sync index; tickets will not be opened or kept in step", "index", tlinks.Index, "err", err)
		} else {
			ticketsOK = true
		}
		close(indicesReady)
	})
	ready := func(ctx context.Context) bool {
		select {
		case <-indicesReady:
			return true
		case <-ctx.Done():
			return false
		}
	}
	// Vulnerability scans run on every server, not as a background job:
	// each runs those of the networks it scans (see vulnscan.Scanner).
	// Networks can be added on the page at any time, so the scanner runs
	// even with none yet.
	in.jobs.Go(func() {
		// A public demo scans no networks.
		if !ready(ctx) || !vulnsOK || c.DemoOn() {
			return
		}
		scanner.Run(ctx)
	})
	// The background jobs run only while this server holds the job lease:
	// of the servers that share one OpenSearch, one runs them.
	runtimeIndex := cluster.RuntimeIndex(c.OpenSearch.IndexPrefix)
	o365 := &m365.Poller{
		Settings: func() m365.Settings { return m365.FromConfig(srv.Running()) },
		Store:    cl, Index: runtimeIndex, Ingest: pipeline.Ingest, Log: log,
	}
	srv.M365Cursors = func(ctx context.Context, tenant string) ([]m365.Cursor, error) {
		return m365.Cursors(ctx, cl, runtimeIndex, tenant)
	}
	oktaLog := &okta.Poller{
		Settings: func() okta.Settings { return okta.FromConfig(srv.Running()) },
		Store:    cl, Index: runtimeIndex, Ingest: pipeline.Ingest, Log: log,
	}
	srv.OktaCursor = func(ctx context.Context, domain string) (okta.Cursor, bool, error) {
		return okta.CursorOf(ctx, cl, runtimeIndex, domain)
	}
	in.jobsList = []cluster.Job{
		{Name: "index upgrades", Run: func(ctx context.Context) {
			if !ready(ctx) {
				return
			}
			// The field upgrades run once for the whole cluster; the
			// replicas setting stays per takeover, as it is cheap.
			upgradeIndices(ctx, log, func() bool { return r.node == nil || r.node.RunsJobs() }, []indexUpgrade{
				{intelOK, ibackend.Index, clusterUpgrade(r.shared, "intel-fields", ibackend.Upgrade), ibackend.Replicate},
				{casesOK, cstore.Index, clusterUpgrade(r.shared, "cases-fields", cstore.Upgrade), cstore.Replicate},
				{notebooksOK, nstore.Index, clusterUpgrade(r.shared, "notebooks-fields", nstore.Upgrade), nstore.Replicate},
				{findingsOK, fstore.Index, clusterUpgrade(r.shared, "findings-fields", fstore.Upgrade), fstore.Replicate},
				{notifyOK, deliveries.Index, nil, deliveries.Replicate},
				{playbooksOK, pruns.Index, nil, pruns.Replicate}, {respondOK, astore.Index, nil, astore.Replicate},
				{chatOK, chats.Index, nil, chats.Replicate},
				{ticketsOK, tlinks.Index, nil, tlinks.Replicate},
			})
		}},
		// OpenSearch's snapshot policy, written by this server only.
		{Name: "scheduled snapshots", Run: func(ctx context.Context) {
			if !ready(ctx) {
				return
			}
			snaps.Run(ctx)
		}},
		// The compliance evidence is recorded once a month.
		{Name: "compliance history", Run: func(ctx context.Context) {
			if !ready(ctx) {
				return
			}
			srv.RunComplianceHistory(ctx)
		}},
		{Name: "summaries", Run: func(ctx context.Context) {
			if !ready(ctx) {
				return
			}
			sumBuilder.Run(ctx)
		}},
		{Name: "detections", Run: func(ctx context.Context) {
			if !ready(ctx) || !findingsOK {
				return
			}
			log.Info("detection scheduler started", "detections", len(lib.List()))
			sched.Start(ctx)
			log.Info("detection scheduler stopped")
		}},
		{Name: "detection assignment", Run: func(ctx context.Context) {
			if spread == nil || !ready(ctx) || !findingsOK {
				return
			}
			spread.assign(ctx)
		}},
		{Name: "threat intel feeds", Run: func(ctx context.Context) {
			if !ready(ctx) || !intelOK {
				return
			}
			// Feeds can be added on the page at any time, so the
			// downloader runs even with none yet.
			log.Info("threat intel feeds will download on their schedules", "feeds", feeds.Len(), "file", c.IntelFeedsFile())
			feeds.Start(ctx)
		}},
		{Name: "notifications", Run: func(ctx context.Context) {
			if !ready(ctx) || !notifyOK || !findingsOK {
				return
			}
			// Channels and rules can be added on the page at any time, so
			// the dispatcher runs even with none yet.
			log.Info("notifications will be sent for new findings that match a rule", "file", c.NotifyFile())
			dispatcher.Run(ctx)
		}},
		// The AI first pass checks its setting each minute, so it can be
		// turned on in Settings at any time.
		{Name: "AI first pass", Run: func(ctx context.Context) {
			if !ready(ctx) || !findingsOK {
				return
			}
			srv.RunAIFirstPass(ctx)
		}},
		{Name: "playbooks", Run: func(ctx context.Context) {
			if !ready(ctx) || !playbooksOK || !findingsOK {
				return
			}
			// Playbooks can be added on the page at any time, so the
			// runner runs even with none yet.
			log.Info("playbooks will run for new findings that match them", "file", c.PlaybooksFile())
			pbRunner.Run(ctx)
		}},
		{Name: "ticketing", Run: func(ctx context.Context) {
			if !ready(ctx) || !ticketsOK || !casesOK {
				return
			}
			// Connections can be added on the page at any time, so the
			// sync runs even with none yet.
			log.Info("cases with Jira or ServiceNow tickets will be kept in step with them", "file", c.TicketingFile())
			tsync.Run(ctx)
		}},
		// Retention keeps running while OpenSearch refuses writes (its
		// disk is full): its disk guard is what frees space.
		{Name: "retention", Emergency: true, Run: func(ctx context.Context) {
			ret.Start(ctx)
			ret.Wait()
		}},
		// The baselines learn while their settings leave them on; a change
		// there applies at the next round.
		{Name: "behavior baselines", Run: func(ctx context.Context) {
			if !ready(ctx) || !baselinesOK || !findingsOK {
				return
			}
			behavior.Run(ctx)
		}},
		// Microsoft 365's audit log is read while Settings > Microsoft 365
		// names a tenant; a change there applies at the next round.
		{Name: "microsoft 365 audit log", Run: func(ctx context.Context) {
			if !ready(ctx) {
				return
			}
			o365.Run(ctx)
		}},
		// Okta's System Log is read while Settings > Okta names an
		// organization; a change there applies at the next round.
		{Name: "okta system log", Run: func(ctx context.Context) {
			if !ready(ctx) {
				return
			}
			oktaLog.Run(ctx)
		}},
	}
	if r.shared != nil {
		in.jobsList = append(in.jobsList, requestsJob(r.shared, contentHandlers(feeds, ret, r.auditHandlers(ret), r.lifecycleLeaderHandlers())))
		in.jobsList = append(in.jobsList, r.auditJobs(c, cl, ret)...)
		in.jobsList = append(in.jobsList, r.joinJobs()...)
	}
	if parts != nil {
		// Signed-in directory users are checked again by this one server
		// for every server.
		in.jobsList = append(in.jobsList, parts.job())
	}
	if sharedOn {
		// signalith.yaml's shared settings that changed since the last
		// start go to the shared values.
		in.jobs.Go(func() { r.sharedContent.apply(ctx, r.shared, c) })
	}
	in.retention = ret
	srv.Audit = r.auditAPI(c, cl)
	in.jobsList = demoJobs(c, in.jobsList, sampleLoader, log)
	if hook := jobStarting; hook != nil {
		in.jobsList = watchJobs(in.jobsList, c, hook)
	}
	if c.Scanner() {
		log.Info("this server is a scanner (cluster.role), so it never runs detections, threat intel downloads, notifications, playbooks or retention; " +
			"it scans the networks picked for it on the Vulnerabilities page")
	} else if !c.LeaderEligible() && sharedOn {
		log.Warn("detections.scheduler is off, so this server never runs detections, threat intel downloads, notifications, playbooks or retention; " +
			"another server that shares its OpenSearch does")
	} else if !c.LeaderEligible() {
		log.Warn("detections.scheduler is off, so this server never runs detections, threat intel downloads, notifications, playbooks or retention; " +
			"another server that shares its OpenSearch does. The Data retention and feed settings are read-only here")
	}
	if r.node != nil {
		// RunsGuard: while OpenSearch refuses writes, a server may run the
		// disk guard in place of a job holder that is gone.
		ret.Leader = func() (bool, string) { return r.node.RunsGuard(), r.node.JobHolder() }
		ret.Fence, ret.StandIn = r.node.Check, r.node.Lease().Rescuing
		snaps.Allowed, snaps.Fence = r.node.RunsJobs, r.node.Check
		// The scheduler, the feeds and the notifications ask before each
		// run, download or message, so a server that lost the job lease
		// stops at once, even before its jobs' context ends.
		sched.Allowed, feeds.Allowed, dispatcher.Allowed, pbRunner.Allowed = r.node.RunsJobs, r.node.RunsJobs, r.node.RunsJobs, r.node.RunsJobs
		tsync.Allowed = r.node.RunsJobs
		o365.Allowed, o365.Epoch, o365.NodeID = r.node.RunsJobs, r.node.Lease().Epoch, r.node.ID()
		behavior.Allowed, behavior.Epoch, behavior.NodeID, behavior.Now = r.node.RunsJobs, r.node.Lease().Epoch, r.node.ID(), r.node.ClusterNow
		oktaLog.Allowed, oktaLog.Epoch, oktaLog.NodeID = r.node.RunsJobs, r.node.Lease().Epoch, r.node.ID()
		// Detection run state carries the lease epoch, so a server that
		// lost the lease cannot write over a newer one's, and slots are
		// worked out on OpenSearch's clock, which every server shares.
		sched.Epoch, sched.NodeID, sched.ClusterNow = r.node.Lease().Epoch, r.node.ID(), r.node.ClusterNow
		if r.shared != nil {
			sched.Counter = r.shared.DetectionEpochs
			spread = newDetSpread(r.node, r.shared, tenants.Default, c.LeaderEligible(), sched, newSched(), r.detPrints, r.detPool, cl.SearchThreads,
				func() string { return detFilesFingerprint(c, r.shared, sharedOn, true) }, log)
			srv.SpreadScheduler = spread.sched
			spread.views = r.detViews
			srv.DetectionSpread = r.detViews.all
			if c.LeaderEligible() {
				in.jobs.Go(func() {
					if ready(ctx) && findingsOK {
						spread.follow(ctx, &in.jobs)
					}
				})
			}
		}
		sumBuilder.Allowed, sumBuilder.Epoch, sumBuilder.Node, sumBuilder.Now = r.node.RunsJobs, r.node.Lease().Epoch, r.node.ID(), r.node.ClusterNow
		srv.Cluster = r.node
		srv.NodeURLChanged = func(c *config.Config) { r.node.SetNodeURL(nodeURL(c)) }
		wireUpgrade(srv, r.node, r.shared, cl, c.OpenSearch.IndexPrefix)
		if r.shared != nil {
			srv.Cluster = sharedCluster{Node: r.node, rt: r.shared}
			srv.Shared = sharedAPI{rt: r.shared, on: sharedOn}
			srv.ClusterTLS = r.clusterTLSAPI()
			srv.ClusterServers = r.clusterServersAPI()
			srv.ClusterOSIdentity = r.clusterOSIdentityAPI()
			srv.ConfigToken = configToken{rt: r.shared}
			// A start that keeps the settings in settings.yaml has the
			// store too, so a save there holds off the move of this
			// server's own settings into the shared settings, and goes
			// there once they moved (settingsStore.HoldFile).
			srv.Settings = settingsStore{r: r, files: !settingsOn}
			if settingsOn {
				// The shared settings and this server's own are followed
				// while this start runs: what applies at once is applied,
				// and the rest waits for a restart. The settings set aside
				// with signalith settings reset -local are refused there.
				// They start once srv is complete (below): applying a
				// setting reads fields set further down, such as
				// TenantRuntime.
				follow = func() {
					in.jobs.Go(func() { r.followSettings(ctx, srv, ret, c) })
					in.jobs.Go(func() { r.settleSetAside(ctx, c) })
				}
			}
		}
		in.node = r.node
	}
	srv.Install = clusterInstall()
	// The tenants of a multi-tenant install. A list that cannot be read
	// leaves every tenant's users unable to sign in, rather than guess.
	// A public demo has the default tenant only: another tenant's server
	// would take its agents' events in.
	if !c.DemoOn() {
		if reg, err := tenants.Open(c.TenantsFile()); err != nil {
			log.Error("the list of tenants cannot be read; tenants' users cannot sign in until it is fixed", "file", c.TenantsFile(), "err", err)
		} else {
			if parts != nil {
				// Which tenants exist and are on is the same on every server.
				reg.UseShared(r.sharedContent.users.docs.TenantList())
			}
			srv.Tenants = reg
		}
	}
	tokenSrv.Store(srv)
	in.srv, in.handler = srv, srv.Handler()
	if srv.Tenants != nil {
		// Each tenant's data. While the users are shared, on the server
		// that runs the background jobs only, once the cluster keeps
		// tenants (tenantRuntime.Ready).
		tr := newTenantRuntime(ctx, r, c, cl, srv.Tenants, srv, ingestLimits)
		if parts != nil {
			tr.sharedOK = r.shared.Tenants
		}
		srv.TenantRuntime, in.tenants = tr, tr
		in.jobs.Go(tr.startAll)
	}
	r.srv.Store(srv)
	if follow != nil {
		follow()
	}
	if c.Server.AgentAddr() != "" && !c.DemoOn() {
		in.agentHandler = srv.AgentHandler()
		in.agentPlain = srv.AgentPlainHandler(in.agentHandler)
	}
	// The example ingest token of an older Docker quick start: decide
	// whether this one was upgraded if that is still open, and end it for
	// good once agents on plain HTTP are refused.
	in.jobs.Go(func() { settleDockerUpgrade(ctx, c, cl, srv, log) })
	// The security checks: 30 seconds after the process started, a moment
	// after a restart in place, then hourly.
	in.jobs.Go(func() { srv.RunSecurityChecks(ctx, api.SecurityDelay(r.started)) })
	in.plain = in.handler
	if c.Server.HTTPS() {
		in.plain = srv.PlainHandler(in.handler)
	}
	if r.node != nil {
		// Last, once everything started: the node points at this
		// OpenSearch, and runs these jobs while it holds the job lease.
		settings := cluster.Settings{
			Eligible: c.LeaderEligible(), Role: c.Cluster.Role, NodeURL: nodeURL(c), Listen: c.Server.Listen, AgentListen: c.Server.AgentAddr(),
			Syslog: cluster.Syslog{UDP: c.Syslog.UDP, TCP: c.Syslog.TCP, TLS: c.Syslog.TLS},
			Fingerprints: func() cluster.Fingerprints {
				fp := filesFingerprints(c, ret, feeds, notes, pbooks, tickets)
				fp.Users = usersFingerprint(people, dir)
				return sharedFingerprints(fp, r.shared, sharedOn)
			},
			HolderFingerprints: func(holder string, fp cluster.Fingerprints) cluster.Fingerprints {
				return holderFingerprints(fp, holder, r.shared, sharedOn)
			},
			Indexed:     pipeline.LastIndexed,
			TLS:         tlsStatus,
			OSIdentity:  osIdentity,
			Busy:        jobsBusy(ret, r.shared),
			DetTenants:  r.detPrints.all,
			DetReleased: r.detPrints.released,
			// While OpenSearch refuses writes, whether the job holder still
			// runs is told by its node URL.
			Probe:     cluster.HTTPProbe(func() *x509.CertPool { return r.nodeRoots(certs) }),
			GuardHeld: ret.StandInHeld,
		}
		settings.Traffic = trafficOf(agentsInv, receiver)
		if rt := r.shared; rt != nil {
			settings.Shared = func() cluster.SharedStatus { return sharedStatus(rt, r.sharedContent) }
			settings.Problems = r.sharedContent.library.problems
			settings.Restart = r.restartStatus
			settings.Pending = func() (restart, refused []string) {
				restart, refused, _ = r.sharedContent.settingsStatus()
				return restart, refused
			}
			settings.Housekeep = rt.Housekeep
			if parts != nil {
				settings.Housekeep = func(ctx context.Context) {
					rt.Housekeep(ctx)
					parts.housekeep(ctx, log)
				}
			}
		}
		r.node.Use(cl, c.OpenSearch.IndexPrefix, settings)
		// A server with detections.scheduler off never runs the jobs. It
		// may still hold the lease from before a restart in place, which
		// Use gives up in the background: until then it must not start
		// them with settings that say it never runs them.
		if c.LeaderEligible() {
			r.node.SetJobs(in.jobsList)
		} else {
			r.node.SetJobs(nil)
		}
	}
	started = true
	return in, nil
}

// jobStarting, set by tests, hears of each background job as it starts,
// with the settings it starts with.
var jobStarting func(name string, c *config.Config)

// watchJobs tells hook when each job starts.
func watchJobs(jobs []cluster.Job, c *config.Config, hook func(string, *config.Config)) []cluster.Job {
	out := make([]cluster.Job, len(jobs))
	for i, j := range jobs {
		run := j.Run
		j.Run = func(ctx context.Context) {
			hook(j.Name, c)
			run(ctx)
		}
		out[i] = j
	}
	return out
}

// indexUpgrade is an index whose fields and settings the job holder
// brings up to date.
type indexUpgrade struct {
	ok      bool // the index is there
	name    string
	upgrade func(context.Context) error // adds new fields; nil for none
	// replicate gives an index made with no copy on another node the
	// replicas setting new indices get (see store.Replicate); nil for
	// none.
	replicate func(context.Context) error
}

// upgradeIndices adds fields introduced since the indices were made, and
// lets OpenSearch keep a copy of each on another node. Only the server
// that runs the background jobs does, when it starts running them, rather
// than every server at every start. Both changes are the same the second
// time, so doing them at each takeover is harmless.
func upgradeIndices(ctx context.Context, log *slog.Logger, allowed func() bool, list []indexUpgrade) {
	for _, u := range list {
		for _, step := range []func(context.Context) error{u.upgrade, u.replicate} {
			if step == nil || !u.ok || ctx.Err() != nil || !allowed() {
				continue
			}
			if err := step(ctx); err != nil && ctx.Err() == nil {
				log.Warn("could not bring an index up to date; it is tried again when this server next starts running the background jobs", "index", u.name, "err", err)
			}
		}
	}
}

// filesFingerprints hashes this server's own files that the background
// jobs use: retention policies, feeds, custom detections, notification
// channels and rules, playbooks, ticketing connections and, while a policy archives, the
// archives. A server whose files differ from those of the server that
// runs the jobs does not take them over by itself.
func filesFingerprints(c *config.Config, ret *retention.Manager, feeds *intel.Feeds, notes *notify.Manager, pbooks *playbooks.Manager, tickets *ticketing.Manager) cluster.Fingerprints {
	fp := cluster.Fingerprints{Feeds: feeds.Fingerprint(), Detections: detectionsFingerprint(c.DetectionsDir()), Notify: notes.Fingerprint(),
		Playbooks: pbooks.Fingerprint(), Ticketing: tickets.Fingerprint()}
	fp.Retention, fp.Archives = ret.Fingerprint()
	return fp
}

// usersFingerprint hashes this server's users and directory sign-in
// settings as a late import of the users would take them: who they are,
// their roles, states and password hashes, and the directory settings
// without the service account's password. Sign-in times are left out, so
// two servers with the same users agree.
func usersFingerprint(people *users.Store, dir *users.Directory) string {
	type entry struct {
		users.User
		Hash string `json:"hash"`
	}
	list := people.List()
	out := make([]entry, 0, len(list))
	for _, u := range list {
		u.Created, u.Updated, u.LastSignIn, u.SessionEpoch = time.Time{}, time.Time{}, nil, 0
		out = append(out, entry{User: u, Hash: people.PasswordVersion(u.Username)})
	}
	ub, err := json.Marshal(out)
	if err != nil {
		return cluster.Hash([]byte(err.Error()))
	}
	db, err := json.Marshal(dir.Settings())
	if err != nil {
		return cluster.Hash([]byte(err.Error()))
	}
	return cluster.Hash(ub, db)
}

// detectionsFingerprint hashes the names and contents of the custom
// detection files in dir.
func detectionsFingerprint(dir string) string {
	if dir == "" {
		return ""
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return cluster.Hash([]byte(err.Error()))
	}
	// The on and off choices for built-in and pack rules count too.
	states, err := filepath.Glob(filepath.Join(dir, detect.StateDir, "*.yaml"))
	if err != nil {
		return cluster.Hash([]byte(err.Error()))
	}
	sort.Strings(files)
	sort.Strings(states)
	var parts [][]byte
	for _, f := range append(files, states...) {
		b, err := os.ReadFile(f)
		if err != nil {
			b = []byte("unreadable: " + err.Error())
		}
		// The same rules copied to Windows (by Git, WinSCP or Notepad) get
		// CRLF line ends and sometimes a byte order mark: neither changes
		// them.
		b = bytes.TrimPrefix(b, []byte("\ufeff"))
		b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
		name := filepath.Base(f)
		if filepath.Base(filepath.Dir(f)) == detect.StateDir {
			name = detect.StateDir + "/" + name
		}
		parts = append(parts, []byte(name), b)
	}
	return cluster.Hash(parts...)
}

// nodeURL is the address other Signalith servers reach this one at, shown
// on the Servers page: server.node_url, else the web address with this
// computer's name when it listens on every address. A container cannot
// know it.
func nodeURL(c *config.Config) string {
	if c.Server.NodeURL != "" {
		return c.Server.NodeURL
	}
	if cluster.InContainer() {
		return ""
	}
	host, port, err := net.SplitHostPort(c.Server.Listen)
	if err != nil {
		return ""
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		if host, err = os.Hostname(); err != nil || host == "" {
			return ""
		}
	}
	scheme := "http"
	if c.Server.HTTPS() {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// asService is true when Windows runs Signalith as a service.
var asService bool

// deployment says how this server runs, for the Servers page.
func deployment() string {
	switch {
	case cluster.InContainer():
		return "docker"
	case asService:
		return "windows-service"
	case os.Getenv("INVOCATION_ID") != "":
		return "systemd"
	}
	return ""
}

// openNode opens this server's state folder (its identity and lock, next
// to its master key and HTTPS certificate: config.Config.StateDir) and
// returns the cluster node and the log, which names this server on every
// record from then on.
func openNode(c *config.Config, log *slog.Logger) (*cluster.Node, *slog.Logger, error) {
	inContainer := cluster.InContainer()
	dir, why := c.StateDirChoice()
	// A fallback folder is noted as this install's before anything is
	// kept in it.
	if err := config.RecordStateDir(dir); err != nil {
		return nil, nil, err
	}
	local, err := cluster.OpenLocal(dir, cluster.LocalOptions{Name: c.Cluster.NodeName, InContainer: inContainer})
	if err != nil {
		if why != "" {
			log.Warn(why)
		}
		return nil, nil, err
	}
	log = log.With("node", local.Identity.Name)
	if why != "" {
		log.Warn(why)
	}
	for _, w := range local.Warnings {
		log.Warn(w)
	}
	log.Info("this server's identity", "node_id", local.Identity.NodeID, "state_dir", local.Dir)
	node := cluster.New(cluster.Options{Local: local, Version: version, Deployment: deployment(), Log: log, Timing: nodeTiming()})
	return node, log, nil
}

// loadBrowserKey reads the key that signs the known-browser cookie from
// the state folder, making it on first start (see auth.Limiter). Without
// it the server uses a key kept in memory: browsers are then recognized
// only until the process stops.
func loadBrowserKey(c *config.Config, log *slog.Logger) *auth.BrowserKey {
	path := c.SignInKeyFile()
	key, created, err := auth.LoadBrowserKey(path)
	if err != nil {
		log.Warn("could not use the sign-in key, so browsers that signed in before are recognized only until Signalith stops", "path", path, "err", err)
		return auth.NewBrowserKey()
	}
	if created {
		log.Info("made the sign-in key", "path", path)
	}
	return key
}

// openUsers opens the user store once and keeps it across restarts, so
// sign-in sessions stay valid; the directory sign-in settings are read
// again each time.
func (r *runner) openUsers(c *config.Config) (*users.Store, *users.Directory, error) {
	if r.people == nil || r.people.Path() != c.UsersFile() {
		people, err := users.Open(c.UsersFile())
		if err != nil {
			return nil, nil, err
		}
		people.Hold = r.sharedContent.holdFile(shared.ImportUsers)
		r.people = people
	}
	if r.people.BuiltinAdmin != c.Auth.AdminUser {
		r.people.BuiltinAdmin = c.Auth.AdminUser
	}
	// signalith passwd asks for a built-in admin turned off to be on again
	// once the server starts with its new password.
	if on, err := r.people.StartBuiltin(context.Background()); err != nil {
		r.log.Warn("could not turn the built-in admin on again as signalith passwd asked", "user", c.Auth.AdminUser, "err", err)
	} else if on {
		r.log.Info("user enabled", "audit", true, "by", "signalith passwd", "user", c.Auth.AdminUser, "source", users.SourceBuiltin,
			"reason", "a new password was set on the server")
	}
	if reset, err := r.people.StartBuiltinMFA(context.Background()); err != nil {
		r.log.Warn("could not reset the built-in admin's two-step sign-in as signalith passwd -reset-mfa asked", "user", c.Auth.AdminUser, "err", err)
	} else if reset {
		r.log.Info("two-step sign-in reset", "audit", true, "by", "signalith passwd", "user", c.Auth.AdminUser, "source", users.SourceBuiltin,
			"reason", "signalith passwd -reset-mfa set a new password on the server")
	}
	fromFile, err := c.LDAP()
	if err != nil {
		return nil, nil, err
	}
	dir, err := users.OpenDirectory(c.DirectoryFile(), fromFile)
	if err != nil {
		return nil, nil, err
	}
	dir.Hold = r.sharedContent.holdFile(shared.ImportDirectory)
	return r.people, dir, nil
}

// certOptions are the settings of c's HTTPS certificate, which syslog
// over TLS uses too: server.tls_cert and tls_key in mode files, else one
// from Signalith's own CA covering this machine, public_url's host and
// server.tls.names. ok is false when c needs none.
func certOptions(c *config.Config) (o tlsauto.Options, ok bool) {
	if !c.Server.HTTPS() && c.Syslog.TLS == "" {
		return o, false
	}
	if c.Server.TLSMode() == config.TLSFiles {
		o.CertFile, o.KeyFile = c.TLSFiles()
		return o, true
	}
	o.Dir = c.TLSDir()
	// Only for a certificate authority made on first start; certKey leaves
	// it out, since it never changes the one in use (the Security page
	// does that).
	o.Scope = c.Server.CAScope()
	if u, err := url.Parse(c.Server.PublicURL); err == nil && u.Hostname() != "" {
		o.Names = append(o.Names, u.Hostname())
	}
	o.Names = append(o.Names, c.Server.TLSNames()...)
	return o, true
}

// newCertificates loads or makes the HTTPS certificate (see certOptions).
// It logs the CA's fingerprint, so admins can check the CA they install
// elsewhere.
func newCertificates(c *config.Config, log *slog.Logger) (*tlsauto.Manager, error) {
	o, _ := certOptions(c)
	o.Log = log
	m, err := tlsauto.New(o)
	if err != nil {
		return nil, err
	}
	leaf, names := m.Leaf(), m.Names()
	if out := m.Outside(); len(out) > 0 {
		log.Warn("the HTTPS certificate leaves out names that Signalith's own certificate authority may not sign; "+
			"see \"Names the certificate can cover\" in docs/https.md", "names", strings.Join(out, ","))
	}
	if m.LocalCA() {
		log.Info("HTTPS certificate from Signalith's own certificate authority; browsers warn until this CA is trusted (see docs/https.md)",
			"ca_file", m.CAPath(), "ca_sha256", m.Fingerprint(), "names", strings.Join(names, ","), "expires", leaf.NotAfter.Format(time.DateOnly))
	} else {
		log.Info("HTTPS certificate from server.tls_cert; reloaded when the file changes",
			"file", o.CertFile, "names", strings.Join(names, ","), "expires", leaf.NotAfter.Format(time.DateOnly), "ca_sha256", m.Fingerprint())
	}
	return m, nil
}

// newRetention returns the retention manager. Policies saved on the Data
// retention page and the run history live next to the asset and identity
// lists, which every install can write.
func newRetention(c *config.Config, cl *store.Client, log *slog.Logger) *retention.Manager {
	files := casefiles.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	caseIndex := cases.NewOpenSearch(cl, c.OpenSearch.IndexPrefix).Index
	// An archived month of audit records goes back with their own login
	// (auditwriter.go).
	osc := retention.NewOpenSearch(cl)
	osc.ImportClient = newAuditWriter(c).importClient(c.OpenSearch.IndexPrefix, cl)
	return &retention.Manager{
		PruneCaseFiles: func(ctx context.Context) (int64, error) { return files.Prune(ctx, caseIndex, time.Now()) },
		Cluster:        osc,
		Prefix:         c.OpenSearch.IndexPrefix,
		Config:         c.RetentionPolicies(),
		Store:          retention.NewStore(filepath.Join(c.LookupsDir(), "retention.yaml")),
		Archive:        &retention.Archive{Dir: c.ArchiveDir()},
		HistoryFile:    filepath.Join(c.LookupsDir(), "retention_history.json"),
		Interval:       c.RetentionInterval(),
		Log:            log,
		// Retention runs on one of the servers that share an OpenSearch,
		// never on one with detections.scheduler off.
		ReadOnly: !c.Detections.Scheduler,
	}
}

// byMonth is ingest.Rollover.ByMonth: a data model is stored by month
// while opensearch.monthly_indices is on, every server that shares
// OpenSearch reads monthly indices (shared.LevelMonthlyIndices), and its
// category's retention policy allows it (retention.Policy.ByMonth).
func byMonth(c *config.Config, ret *retention.Manager, rt *shared.Runtime) func(string) bool {
	if !c.OpenSearch.MonthlyOn() {
		return nil
	}
	policy := retention.ByMonthFunc(ret.Settings)
	return func(model string) bool {
		return rt != nil && rt.MonthlyIndices() && policy(model)
	}
}

// eventAge is how old an event's own time may be and still be its event
// time, as the retention settings stand when the server starts:
// ingest.max_event_age (or its default for the shortest keep_days), held
// below the days after which any category compacts or moves days to cold
// storage (retention.Settings.CapEventAge).
func eventAge(c *config.Config, ret *retention.Manager) time.Duration {
	s, _ := ret.Settings()
	return s.CapEventAge(c.MaxEventAge(s.ShortestKeepDays()))
}

// intelFeeds converts the feeds in signalith.yaml; the config is already
// validated, so durations parse.
func intelFeeds(c *config.Config) []intel.Feed {
	var out []intel.Feed
	for _, f := range c.Intel.Feeds {
		fd := f.Feed(intel.SourceConfig)
		// A feed whose key cannot be decrypted is not downloaded.
		fd.Problem = c.FeedProblem(f.Name)
		out = append(out, fd)
	}
	return out
}

// newFeeds returns the feed downloader: the feeds in signalith.yaml and
// those added on the Threat intel page.
func newFeeds(c *config.Config, indicators *intel.Store, log *slog.Logger) *intel.Feeds {
	f := &intel.Feeds{Store: indicators, List: intelFeeds(c), Log: log,
		File:          c.IntelFeedsFile(),
		StatusFile:    filepath.Join(c.LookupsDir(), "intel_feeds.json"),
		AllowLoopback: c.Intel.AllowLoopbackFeeds}
	// Feed downloads never reach Signalith's own OpenSearch, which may
	// accept requests without a password on the local network.
	if p := intel.ProtectedAddr(c.OpenSearch.URL); p != "" {
		f.Protected = []string{p}
	}
	return f
}

// newDownloadClient returns the client of the downloads an admin picks
// the address of, such as the behavior baselines' IP database: with the
// rules of feed downloads, so it never reaches Signalith's own OpenSearch,
// this machine (unless feeds may) or a cloud metadata service.
func newDownloadClient(c *config.Config) *http.Client {
	var protected []string
	for _, u := range append([]string{c.OpenSearch.URL}, c.OpenSearch.URLs...) {
		if p := intel.ProtectedAddr(u); p != "" {
			protected = append(protected, p)
		}
	}
	return intel.NewDownloadClient(c.Intel.AllowLoopbackFeeds, protected)
}

// newNotify returns the notification settings, the deliveries index and
// what sends the messages. Channels may never reach Signalith's own
// OpenSearch.
func newNotify(c *config.Config, cl *store.Client, log *slog.Logger) (*notify.Manager, *notify.OpenSearch, *notify.Senders) {
	senders := &notify.Senders{}
	if p := intel.ProtectedAddr(c.OpenSearch.URL); p != "" {
		senders.Protected = notify.Protected{p}
	}
	senders.Hostname, _ = os.Hostname()
	deliveries := notify.NewOpenSearch(cl, c.OpenSearch.IndexPrefix)
	deliveries.Replicas = c.OpenSearch.Replicas.IndexSettings()
	return &notify.Manager{File: c.NotifyFile(), Log: log}, deliveries, senders
}

// ensureScriptsDir makes the response scripts folder, private to the
// server's account, when it does not exist yet, so admins know where
// scripts go. A folder that exists is left as it is.
func ensureScriptsDir(dir string, log *slog.Logger) {
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err := securefile.MkdirPrivate(dir); err != nil {
		log.Warn("could not make the response scripts folder; script actions cannot run until it exists", "dir", dir, "err", err)
	}
}

// reloadLookups picks up edits to the CSV files made outside the UI.
func reloadLookups(ctx context.Context, lists *assets.Store, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if changed, err := lists.Reload(); err != nil {
			log.Error("asset or identity list has errors; keeping the previous version", "err", err)
		} else if changed {
			log.Info("asset and identity lists reloaded", "assets", len(lists.Assets()), "identities", len(lists.Identities()))
		}
	}
}

// feedFoundAssets puts the hosts Signalith finds itself in the asset
// list's found hosts every minute: the osquery hosts on the Endpoints page
// (category endpoint and their platform), the hosts vulnerability scans
// found (category scanned) and the hosts a network sensor saw (category
// discovered), so their names and addresses get asset context until the
// user's own list describes them.
func feedFoundAssets(ctx context.Context, es *endpoint.Store, vs *vulnscan.Store, sd *sensorDiscovery, lists *assets.Store, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	failed, vfailed := false, false
	for {
		var as []assets.Asset
		// Addresses already given to a host, compared in their canonical
		// form (an osquery host may list ::ffff:10.0.0.1).
		known := map[netip.Addr]bool{}
		canon := func(ip string) netip.Addr {
			a, err := netip.ParseAddr(strings.TrimSpace(ip))
			if err != nil {
				return netip.Addr{}
			}
			return a.Unmap().WithZone("")
		}
		nodes, err := es.Nodes(ctx)
		if err == nil {
			for _, n := range nodes {
				a := assets.Asset{Host: []string{n.Hostname}, IP: n.IPs, Category: []string{"endpoint", n.Platform}}
				if short, _, ok := strings.Cut(n.Hostname, "."); ok && short != "" {
					a.Host = append(a.Host, short)
				}
				for _, ip := range n.IPs {
					if a := canon(ip); a.IsValid() {
						known[a] = true
					}
				}
				as = append(as, a)
			}
			failed = false
		} else if !failed && ctx.Err() == nil {
			log.Warn("could not read the osquery hosts for the asset list; trying again every minute", "err", err)
			failed = true
		}
		hosts, verr := vs.Hosts(ctx)
		if verr == nil {
			for _, h := range hosts {
				if h.TargetID == vulnscan.PackagesTarget {
					// An osquery host, listed above.
					continue
				}
				if a := canon(h.Address); a.IsValid() {
					if known[a] {
						continue
					}
					known[a] = true
				}
				as = append(as, scannedAsset(h))
			}
			vfailed = false
		} else if !vfailed && ctx.Err() == nil && !errors.Is(verr, context.Canceled) {
			log.Debug("could not read the scanned hosts for the asset list; trying again every minute", "err", verr)
			vfailed = true
		}
		seen, serr := sd.Hosts(ctx)
		for _, a := range seen {
			ip := canon(a.IP[0])
			if !ip.IsValid() || known[ip] {
				continue
			}
			known[ip] = true
			as = append(as, a)
		}
		if err == nil || verr == nil || serr == nil {
			lists.SetFound(as)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sensorDiscovery reads the hosts a network sensor's Zeek saw (known
// hosts, services and software, DHCP leases) for the asset list, at most
// every discoveryEvery; in between, and when a read fails, it keeps the
// hosts it read last.
type sensorDiscovery struct {
	cl     *store.Client
	prefix string
	log    *slog.Logger

	last   time.Time
	hosts  []assets.Asset
	failed bool
}

// discoveryEvery is how often the sensor's hosts are read again.
const discoveryEvery = 10 * time.Minute

// Hosts returns the hosts the sensor saw in the last
// assets.DiscoveryWindow; the error is the last read's.
func (d *sensorDiscovery) Hosts(ctx context.Context) ([]assets.Asset, error) {
	if d == nil || d.cl == nil {
		return nil, errors.New("no sensor discovery")
	}
	now := time.Now()
	if !d.last.IsZero() && now.Sub(d.last) < discoveryEvery {
		if d.failed {
			return d.hosts, errors.New("the last read failed")
		}
		return d.hosts, nil
	}
	d.last = now
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := d.cl.Search(rctx, assets.DiscoveryIndex(d.prefix), assets.DiscoveryQuery(now.Add(-assets.DiscoveryWindow)))
	if err != nil {
		if !d.failed && ctx.Err() == nil {
			d.log.Debug("could not read the hosts the network sensor saw for the asset list; trying again in 10 minutes", "err", err)
		}
		d.failed = true
		return d.hosts, err
	}
	d.failed = false
	d.hosts = assets.ParseDiscovery(resp)
	return d.hosts, nil
}

// scannedAsset is a host a vulnerability scan found, as an asset.
func scannedAsset(h *vulnscan.Host) assets.Asset {
	a := assets.Asset{IP: []string{h.Address}, Category: []string{"scanned"}}
	if h.Hostname != "" {
		a.Host = []string{h.Hostname}
		if short, _, ok := strings.Cut(h.Hostname, "."); ok && short != "" {
			a.Host = append(a.Host, short)
		}
	}
	return a
}

// keepTemplate checks every five minutes that the index template in
// place is not from an older Signalith, and puts this server's back when
// it is: during an upgrade, an older server that started at the same time
// as this one may have written its template over this one's.
func keepTemplate(ctx context.Context, cl *store.Client, c *config.Config, log *slog.Logger) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		put, err := ingest.RestoreIndexTemplate(ctx, cl, c.OpenSearch.IndexPrefix, c.OpenSearch.EventIndexSettings(), log)
		if put {
			log.Info("the index template from an older Signalith was replaced with this version's", "template", c.OpenSearch.IndexPrefix)
		}
		if err != nil && ctx.Err() == nil {
			log.Debug("could not check the index template; tried again in five minutes", "err", err)
		}
	}
}

// ensureTemplate installs the index template, retrying until OpenSearch is up.
// It reports false if ctx ended first.
func ensureTemplate(ctx context.Context, cl *store.Client, c *config.Config, log *slog.Logger) bool {
	for {
		err := ingest.PutIndexTemplate(ctx, cl, c.OpenSearch.IndexPrefix, c.OpenSearch.EventIndexSettings(), log)
		if err == nil {
			log.Info("opensearch index template ready", "url", redact.URL(c.OpenSearch.URL))
			return true
		}
		if hint := store.Hint(err); hint != "" {
			log.Warn("waiting for opensearch", "url", redact.URL(c.OpenSearch.URL), "err", err, "fix", hint)
		} else {
			log.Warn("waiting for opensearch", "url", redact.URL(c.OpenSearch.URL), "err", err)
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(15 * time.Second):
		}
	}
}
