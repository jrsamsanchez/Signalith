// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Package config loads and validates signalith.yaml. Every setting has a
// working default, so a fresh install needs only the file "signalith init"
// writes, and validation errors say exactly which line to fix.
package config

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jrsamsanchez/signalith/internal/agents"
	"github.com/jrsamsanchez/signalith/internal/assistant"
	"github.com/jrsamsanchez/signalith/internal/detect"
	"github.com/jrsamsanchez/signalith/internal/findings"
	"github.com/jrsamsanchez/signalith/internal/intel"
	"github.com/jrsamsanchez/signalith/internal/redact"
	"github.com/jrsamsanchez/signalith/internal/retention"
	"github.com/jrsamsanchez/signalith/internal/secrets"
	"github.com/jrsamsanchez/signalith/internal/securefile"
	"github.com/jrsamsanchez/signalith/internal/snapshots"
	"github.com/jrsamsanchez/signalith/internal/store"
	"github.com/jrsamsanchez/signalith/internal/tenants"
	"github.com/jrsamsanchez/signalith/internal/users"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

// Config is the whole configuration file.
type Config struct {
	Server     Server     `yaml:"server"`
	OpenSearch OpenSearch `yaml:"opensearch"`
	Search     Search     `yaml:"search"`
	Retention  Retention  `yaml:"retention"`
	Auth       Auth       `yaml:"auth"`
	Ingest     Ingest     `yaml:"ingest"`
	Syslog     Syslog     `yaml:"syslog"`
	Detections Detections `yaml:"detections"`
	Lookups    Lookups    `yaml:"lookups"`
	Dashboards Dashboards `yaml:"dashboards"`
	Assistant  Assistant  `yaml:"assistant"`
	Intel      Intel      `yaml:"intel"`
	Vulns      Vulns      `yaml:"vulns,omitempty"`
	M365       M365       `yaml:"m365,omitempty"`
	Okta       Okta       `yaml:"okta,omitempty"`
	Notify     Notify     `yaml:"notify,omitempty"`
	Response   Response   `yaml:"response,omitempty"`
	Playbooks  Playbooks  `yaml:"playbooks,omitempty"`
	Ticketing  Ticketing  `yaml:"ticketing,omitempty"`
	Cluster    Cluster    `yaml:"cluster,omitempty"`
	Demo       Demo       `yaml:"demo,omitempty"`
	// Metrics is the scrape endpoint GET /metrics (see metrics.go).
	Metrics Metrics `yaml:"metrics,omitempty"`
	Backup  Backup  `yaml:"backup,omitempty"`

	// path is where the file was loaded from.
	path string
	// ldapBindPassword comes from SIGNALITH_LDAP_BIND_PASSWORD. It is kept
	// apart from Auth.LDAP so saving the file never writes it out.
	ldapBindPassword string
	// adminHashFile is AdminHashFile when the built-in admin's password
	// came from it.
	adminHashFile string
	// publicAdminPassword is set when SIGNALITH_ADMIN_PASSWORD is the
	// example from an older docker-compose.yml.
	publicAdminPassword bool
	// shortAdminPassword is set when SIGNALITH_ADMIN_PASSWORD is shorter
	// than users.MinPasswordLength, which earlier versions allowed.
	shortAdminPassword bool
	// envAdminVersion stands for the password in SIGNALITH_ADMIN_PASSWORD
	// (see AdminPasswordVersion), and envAdminHash is the hash made from
	// it for this process.
	envAdminVersion, envAdminHash string
	// firstPassword is what the state folder keeps about the built-in
	// admin's first password (see FirstPassword).
	firstPassword FirstPassword
	// publicURLFromEnv is set when SIGNALITH_PUBLIC_URL set
	// server.public_url.
	publicURLFromEnv bool
	// envTokens are the sources of the ingest tokens that came from the
	// environment, which follow those in the file in Ingest.Tokens:
	// SIGNALITH_INGEST_TOKEN_FILE or SIGNALITH_INGEST_TOKEN.
	envTokens []string
	// sharedTokenFrom says, with a shared layer, where each of
	// Ingest.Tokens came from: the server whose files brought it.
	sharedTokenFrom []string
	// httpPublicURL is the http:// public_url Validate read as https://,
	// for Warnings.
	httpPublicURL string
	// sections are the top-level keys in that file.
	sections map[string]bool
	// file is the config as that file has it: no settings from the
	// environment, and passwords and keys as written. Save writes it.
	file *Config
	// plain lists the passwords and keys stored as plain text in the file,
	// and addressWarnings those written into addresses that cannot be
	// encrypted there.
	plain, addressWarnings []string
	// unreadable lists the encrypted ones that cannot be decrypted, with
	// what to do; locked has their fields, and feedLocked their labels by
	// feed. See openSecrets.
	unreadable []string
	locked     map[string]bool
	feedLocked map[string][]string
	// pageUnreadable lists the passwords and keys saved on the Settings
	// page that cannot be decrypted, with what to do, and pageLocked their
	// settings, with what the page says about each. See applyPage. A copy
	// of a Config shares them: they are replaced, never changed in place
	// (see copyPageProblem).
	pageUnreadable []pageProblem
	pageLocked     map[string]string
	// keys holds the master key; see Keyring.
	keys *secrets.Keyring
	// layers records where each setting's value came from.
	layers *layers
	// agentListenDerived is true when server.agent_listen was empty and
	// was worked out from the listen address (see AgentsOnWebPort).
	agentListenDerived bool
	// publicURLDerived is true when server.public_url was empty and
	// Validate worked it out from the listen address.
	publicURLDerived bool
	// fromFile is set on a config read from signalith.yaml: there an
	// empty auth.mfa_required means admins (see MFARequiredMode).
	fromFile bool
	// quickStart is true in the Docker quick start's container, and
	// dockerUpgrade is whether it was upgraded from a version whose agents
	// send the example ingest token (see OldToken), nil until decided.
	quickStart    bool
	dockerUpgrade *DockerUpgrade
	// plainSyslogKept is true when an upgraded Docker quick start keeps
	// the plain syslog its older signalith.yaml had (see keepPlainSyslog).
	plainSyslogKept bool
}

// PublicURLDerived reports whether server.public_url was worked out from
// the listen address, because it was empty.
func (c *Config) PublicURLDerived() bool { return c.publicURLDerived }

// layers records where the settings of a loaded config came from: the
// environment, the Settings page (see pagefile.go), signalith.yaml or the
// defaults.
type layers struct {
	file     map[string]bool       // keys set in signalith.yaml, such as "server.listen"
	env      map[string]string     // keys set by an environment variable, and its name
	page     map[string]*PageEntry // settings applied from the Settings page
	refused  map[string]*PageEntry // settings from the page a restart set aside
	pageFile string                // the Settings page's file
	// pageFileEnv is true when SIGNALITH_SETTINGS_FILE named it.
	pageFileEnv bool
	// base is the config without the page's settings.
	base     *Config
	mismatch []secretMismatch
	warnings []string
	// problem says why the page's settings are not in use, problemKeys
	// which of them were to blame (when known), and pageFileErr whether
	// it was that their file could not be read.
	problem     string
	problemKeys []string
	pageFileErr bool
	// sharedOn is set when the config was built with a shared layer (see
	// Shared): shared holds the values it took from there, and kept the
	// shared values this server refused, whose kept value it uses.
	sharedOn bool
	shared   map[string]SharedValue
	kept     map[string]SharedRefusal
	// files is the config of signalith.yaml and the environment alone,
	// decrypted, and filesEnv the settings the environment set there:
	// with a shared layer, the environment no longer sets the shared
	// settings in effect (see SourceValues).
	files    *Config
	filesEnv map[string]string
	// sharedSkipped is set by LoadWithoutShared.
	sharedSkipped bool
}

// Server controls the web UI and API listener.
type Server struct {
	// Listen is host:port for the web page and API. The default binds to
	// localhost only; use 0.0.0.0:9000 to accept browsers from other
	// machines.
	Listen string `yaml:"listen"`
	// AgentListen is host:port for agents (ingest, OTLP, osquery and the
	// network sensor), kept apart from the web page. Empty means Listen's
	// host on port 7779; "off" serves agents on the web port, as before
	// 0.3. SIGNALITH_AGENT_LISTEN overrides it. See AgentsOnWebPort.
	AgentListen string `yaml:"agent_listen,omitempty"`
	// PublicURL is the address agents and browsers use to reach this
	// server: scheme, host and optional port, no path. It goes into the
	// agent configs Signalith generates. SIGNALITH_PUBLIC_URL overrides it.
	PublicURL string `yaml:"public_url"`
	// TLSCert and TLSKey are a certificate and key from your own or a
	// public certificate authority, for server.tls.mode files. The
	// certificate file may hold the whole chain.
	TLSCert string `yaml:"tls_cert,omitempty"`
	TLSKey  string `yaml:"tls_key,omitempty"`
	// TLS controls HTTPS. A file without this section (written before
	// HTTPS was the default) gets mode auto with plain-text ingest
	// allowed, so agents set up for http:// keep working until they are
	// updated; see TLSMode and PlaintextIngest.
	TLS *ServerTLS `yaml:"tls,omitempty"`
	// TrustedProxies lists the IP addresses or CIDRs of reverse proxies
	// whose X-Forwarded-Proto header is believed, so a browser that
	// reached the proxy over HTTPS is treated as such (HSTS, secure
	// cookies) and not redirected; and, with ClientHeader, whose
	// X-Forwarded-For or Forwarded header names the client for the
	// sign-in limits and the audit log.
	TrustedProxies []string `yaml:"trusted_proxies,omitempty"`
	// ClientHeader is the header the trusted proxies write the client's
	// address into: x-forwarded-for or forwarded. Empty reads neither,
	// and everyone reaching Signalith through a trusted proxy counts as
	// one shared address. A proxy that passes on a header the client sent
	// instead of writing it would let the client pick its own address,
	// so this is only set for a proxy that writes it (see
	// ClientAddressHeader).
	ClientHeader string `yaml:"client_header,omitempty"`
	// MaxConnections caps open connections to the UI, API and ingest;
	// 0 means 10000. One client (an IPv4 address, or an IPv6 /64 network)
	// may hold a tenth of them; connections from this machine, such as a
	// local reverse proxy, and from SharedAddresses are not limited that
	// way.
	MaxConnections int `yaml:"max_connections,omitempty"`
	// SharedAddresses lists IP addresses or CIDRs that stand for many
	// clients, such as a reverse proxy, load balancer or NAT gateway on
	// another machine. They are not limited to one client's share of
	// connections, requests and ingest memory, only by the totals, and
	// failed sign-ins from them count per account, never locking the
	// address.
	SharedAddresses []string `yaml:"shared_addresses,omitempty"`
	// NodeURL is the address other Signalith servers that share this
	// OpenSearch reach this one at, shown on the Servers page. Empty works
	// it out from the listen address and this computer's name, except in a
	// container, which cannot know it. SIGNALITH_NODE_URL overrides it.
	NodeURL string `yaml:"node_url,omitempty"`
	// ProxyProtocol accepts a PROXY protocol (v1 or v2) header on the web
	// port from TrustedProxies, such as a load balancer that passes TCP
	// connections on, so the client's own address is seen. Peers that are
	// not trusted proxies may not send one. SIGNALITH_PROXY_PROTOCOL
	// overrides it.
	ProxyProtocol bool `yaml:"proxy_protocol,omitempty"`

	// proxied is set by Validate for a config written before HTTPS was the
	// default whose public_url is https:// although Signalith had no
	// certificate: a reverse proxy in front adds HTTPS, so mode is off.
	proxied bool
	// legacyFile is set when signalith.yaml was written before HTTPS was
	// the default but a server.tls setting was filled in as it was in
	// effect, because the Settings page changed one (see materializeTLS):
	// what LegacyProxy allows still holds.
	legacyFile bool
	// oldAgents is set on a Docker quick start upgraded from a version
	// whose agents send over plain HTTP with the example token, until
	// agents on plain HTTP are refused (see Config.OldToken).
	oldAgents bool
}

// materializeTLS fills in the server.tls section with the HTTPS settings
// in effect, when the file has none (it was written before HTTPS was the
// default, and the rules for such files decide them). A setting changed
// on the Settings page then changes only itself: for example, an https://
// public address saved on the page does not make such a file's HTTPS
// mode off, as an https:// public_url in the file itself would. eff is
// the config whose settings are in effect (validated); s is changed.
func (s *Server) materializeTLS(eff Server) {
	if s.TLS != nil {
		return
	}
	ingest := "deny"
	if eff.PlaintextIngest() {
		ingest = "allow"
	}
	s.TLS = &ServerTLS{Mode: eff.TLSMode(), PlaintextIngest: ingest}
	s.legacyFile = s.legacyFile || eff.legacyHTTP()
}

// SharedList returns server.shared_addresses as prefixes; single addresses
// become /32 or /128. Invalid entries are skipped (Validate reports them).
func (s Server) SharedList() []netip.Prefix {
	var out []netip.Prefix
	for _, a := range s.SharedAddresses {
		if p, err := parseAllow(a); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// HTTPS modes (server.tls.mode).
const (
	// TLSAuto serves HTTPS with a certificate from Signalith's own small
	// certificate authority, made on first start and renewed by itself.
	TLSAuto = "auto"
	// TLSFiles serves HTTPS with server.tls_cert and server.tls_key.
	TLSFiles = "files"
	// TLSOff serves plain HTTP, for a reverse proxy in front that adds
	// HTTPS.
	TLSOff = "off"
)

// ServerTLS is the server.tls section.
type ServerTLS struct {
	// Mode is auto (the default), files or off.
	Mode string `yaml:"mode,omitempty"`
	// Names are extra DNS names or IP addresses for the auto certificate,
	// such as a DNS alias or the address a NAT or Docker publishes.
	// This machine's own name and addresses are always in it.
	Names []string `yaml:"names,omitempty"`
	// PlaintextIngest is allow or deny: whether agents may still send
	// events over plain HTTP to the HTTPS port.
	PlaintextIngest string `yaml:"plaintext_ingest,omitempty"`
	// CAScope is how far a certificate authority Signalith makes for
	// itself reaches: standard (empty) also lets it vouch for private
	// network names and addresses; strict only for this server's own
	// names and addresses as they are when it is made. It applies to the
	// CA made on first start and to one made on the Security page, never
	// to the one in use.
	CAScope string `yaml:"ca_scope,omitempty"`
	// MinVersion is the oldest TLS version Signalith's listeners (the web
	// page and API, the agent port and syslog over TLS) accept: 1.2 (the
	// default, empty) or 1.3. Only TLS 1.3 carries the hybrid
	// post-quantum key exchange.
	MinVersion string `yaml:"min_version,omitempty"`
}

// TLS minimum versions (server.tls.min_version).
const (
	TLSMin12 = "1.2"
	TLSMin13 = "1.3"
)

// TLS13Only reports whether server.tls.min_version is 1.3.
func (s Server) TLS13Only() bool {
	return s.TLS != nil && strings.TrimSpace(s.TLS.MinVersion) == TLSMin13
}

// CA scopes (server.tls.ca_scope).
const (
	CAScopeStandard = "standard"
	CAScopeStrict   = "strict"
)

// CAScope returns server.tls.ca_scope: CAScopeStrict, or CAScopeStandard
// for an empty one.
func (s Server) CAScope() string {
	if s.TLS != nil && strings.EqualFold(strings.TrimSpace(s.TLS.CAScope), CAScopeStrict) {
		return CAScopeStrict
	}
	return CAScopeStandard
}

// TLSMode returns the HTTPS mode in effect: server.tls.mode, or for a
// config from before the mode existed, files when server.tls_cert is set
// and off when public_url is https:// without one (a reverse proxy adds
// HTTPS), else auto.
func (s Server) TLSMode() string {
	if s.TLS != nil && s.TLS.Mode != "" {
		return strings.ToLower(strings.TrimSpace(s.TLS.Mode))
	}
	if s.TLSCert != "" {
		return TLSFiles
	}
	if s.proxied {
		return TLSOff
	}
	return TLSAuto
}

// HTTPS reports whether Signalith serves HTTPS itself.
func (s Server) HTTPS() bool { return s.TLSMode() != TLSOff }

// PlaintextIngest reports whether agents may send events over plain HTTP
// to the HTTPS port: server.tls.plaintext_ingest, else allowed only where
// agents were set up for http://: for a config written before HTTPS was
// the default (no server.tls section and no tls_cert), and on a Docker
// quick start upgraded from one that served plain HTTP, until agents on
// plain HTTP are first refused (see Config.OldToken).
func (s Server) PlaintextIngest() bool {
	if s.TLS != nil && s.TLS.PlaintextIngest != "" {
		return strings.EqualFold(strings.TrimSpace(s.TLS.PlaintextIngest), "allow")
	}
	return s.legacyHTTP() || s.oldAgents
}

// legacyHTTP reports whether the config was written when Signalith served
// plain HTTP by default: no server.tls section and no certificate.
func (s Server) legacyHTTP() bool { return s.TLS == nil && s.TLSCert == "" }

// TLSNames returns server.tls.names.
func (s Server) TLSNames() []string {
	if s.TLS == nil {
		return nil
	}
	return s.TLS.Names
}

// TrustedProxyList returns server.trusted_proxies as prefixes. Invalid
// entries are skipped (Validate reports them).
func (s Server) TrustedProxyList() []netip.Prefix {
	var out []netip.Prefix
	for _, a := range s.TrustedProxies {
		if p, err := parseAllow(a); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// LegacyProxy reports whether X-Forwarded-Proto from a is believed only
// because the config was written before HTTPS was the default and lists
// no server.trusted_proxies. Such a config may sit behind a reverse proxy
// set up the way older versions described (send X-Forwarded-Proto, keep
// public_url http://), so the header is believed from this machine and
// private networks, where that proxy would be; the Health page then asks
// for server.trusted_proxies.
func (s Server) LegacyProxy(a netip.Addr) bool {
	if !(s.legacyHTTP() || s.legacyFile) || len(s.TrustedProxies) > 0 {
		return false
	}
	a = a.Unmap().WithZone("")
	return a.IsLoopback() || a.IsPrivate()
}

// LegacyProxied reports whether HTTPS is left to a reverse proxy that
// Signalith believes only because the config was written before HTTPS
// was the default (see LegacyProxy): HTTPS is off, and no
// server.trusted_proxies are listed.
func (s Server) LegacyProxied() bool {
	return s.TLSMode() == TLSOff && (s.legacyHTTP() || s.legacyFile) && len(s.TrustedProxies) == 0
}

// Values of server.client_header.
const (
	ClientHeaderXFF       = "x-forwarded-for"
	ClientHeaderForwarded = "forwarded"
)

// ClientAddressHeader returns the header named by server.client_header,
// as it is written in a request ("X-Forwarded-For" or "Forwarded"), or
// "" when the trusted proxies' client addresses are not read.
func (s Server) ClientAddressHeader() string {
	switch strings.ToLower(strings.TrimSpace(s.ClientHeader)) {
	case ClientHeaderXFF:
		return "X-Forwarded-For"
	case ClientHeaderForwarded:
		return "Forwarded"
	}
	return ""
}

// TrustsProxy reports whether a is in server.trusted_proxies.
func (s Server) TrustsProxy(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range s.TrustedProxyList() {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// tlsProblems checks the HTTPS settings. resolve makes file paths
// relative to the config file.
func (s *Server) tlsProblems(resolve func(string) string) []string {
	var p []string
	mode := s.TLSMode()
	switch mode {
	case TLSAuto, TLSFiles, TLSOff:
	default:
		return []string{fmt.Sprintf("server.tls.mode %q must be auto (Signalith makes its own certificate), files (server.tls_cert and tls_key) or off (plain HTTP behind a reverse proxy that adds HTTPS)", s.TLS.Mode)}
	}
	if (s.TLSCert == "") != (s.TLSKey == "") {
		p = append(p, "server.tls_cert and server.tls_key must be set together")
	}
	switch {
	case mode == TLSFiles && s.TLSCert == "" && s.TLSKey == "":
		p = append(p, "server.tls.mode is files, so set server.tls_cert and server.tls_key to your certificate and key files (or use mode auto and Signalith makes its own)")
	case mode == TLSAuto && (s.TLSCert != "" || s.TLSKey != ""):
		p = append(p, "server.tls_cert and server.tls_key are set, but server.tls.mode is auto, which makes its own certificate. Set server.tls.mode: files to use them, or remove them")
	case mode == TLSOff && (s.TLSCert != "" || s.TLSKey != ""):
		// They would be used for nothing but syslog over TLS, which is
		// easy to miss: they belong to mode files.
		p = append(p, "server.tls_cert and server.tls_key are set, but server.tls.mode is off, so Signalith serves plain HTTP and does not use them. Set server.tls.mode: files to use them, or remove them")
	case s.TLSCert != "" && s.TLSKey != "":
		if _, err := tls.LoadX509KeyPair(resolve(s.TLSCert), resolve(s.TLSKey)); err != nil {
			p = append(p, fmt.Sprintf("server.tls_cert and tls_key: %v", err))
		}
	}
	if s.TLS != nil {
		switch strings.ToLower(strings.TrimSpace(s.TLS.PlaintextIngest)) {
		case "", "allow", "deny":
		default:
			p = append(p, fmt.Sprintf("server.tls.plaintext_ingest %q must be allow or deny", s.TLS.PlaintextIngest))
		}
		switch strings.ToLower(strings.TrimSpace(s.TLS.CAScope)) {
		case "", CAScopeStandard, CAScopeStrict:
		default:
			p = append(p, fmt.Sprintf("server.tls.ca_scope %q must be standard (this server and private network names) or strict (only this server's own names and addresses)", s.TLS.CAScope))
		}
		switch strings.TrimSpace(s.TLS.MinVersion) {
		case "", TLSMin12, TLSMin13:
		default:
			p = append(p, fmt.Sprintf("server.tls.min_version %q must be 1.2 or 1.3", s.TLS.MinVersion))
		}
		for i, n := range s.TLS.Names {
			if !validCertName(n) {
				p = append(p, fmt.Sprintf("server.tls.names[%d] %q must be a host name or IP address, such as siem.example.com or 192.168.1.20", i, n))
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(s.ClientHeader)) {
	case "", ClientHeaderXFF, ClientHeaderForwarded:
	default:
		p = append(p, fmt.Sprintf("server.client_header %q must be x-forwarded-for, forwarded, or empty to read neither", s.ClientHeader))
	}
	for i, a := range s.TrustedProxies {
		if _, err := parseAllow(a); err != nil {
			p = append(p, fmt.Sprintf("server.trusted_proxies[%d] %q must be an IP address or a CIDR such as 10.0.0.5 or 10.0.0.0/24", i, a))
		}
	}
	return p
}

// validCertName reports whether n can go in a certificate as a host name
// or IP address: the same rules as the addresses agents send to.
func validCertName(n string) bool {
	n = strings.TrimSpace(n)
	if a, err := netip.ParseAddr(n); err == nil {
		return a.Zone() == ""
	}
	_, err := agents.ParseServerURL("https://" + n)
	return err == nil && !strings.ContainsAny(n, ":/")
}

// OpenSearch is the event store connection.
type OpenSearch struct {
	// URL is http(s)://host:port. A user name and password written into it
	// are moved to Username and Password when the file is loaded, so they
	// are never shown or logged with the URL.
	URL string `yaml:"url"`
	// URLs are more addresses of the same OpenSearch cluster, such as its
	// other nodes, with the same scheme and no user name or password.
	// Requests are spread over URL and these, skipping one that is down.
	URLs     []string `yaml:"urls,omitempty"`
	Username string   `yaml:"username,omitempty"`
	Password string   `yaml:"password,omitempty"`
	// CAFile is a PEM file with the certificate authority that signed
	// OpenSearch's certificate, for an https url with a private CA (the
	// usual case). The system's trusted authorities are trusted too.
	CAFile string `yaml:"ca_file,omitempty"`
	// CertFile and KeyFile are a client certificate and key Signalith
	// presents to OpenSearch, for certificate sign-in.
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`
	// AuditCertFile and AuditKeyFile are a client certificate and key
	// whose OpenSearch user may only add audit records (the
	// signalith_audit_writer role): Signalith writes its audit records
	// with them, so its own login needs no right to change or delete
	// one. Unset, a server whose cluster keeps OpenSearch's certificate
	// authority gets one from the cluster (internal/clusterpki), and
	// others write their records with their own login.
	AuditCertFile string `yaml:"audit_cert_file,omitempty"`
	AuditKeyFile  string `yaml:"audit_key_file,omitempty"`
	// AuditUsername and AuditPassword are the same for an OpenSearch
	// that signs in with passwords (Amazon OpenSearch Service, say): a
	// user with only the signalith_audit_writer role, other than
	// Username. The password is a secret like Password.
	AuditUsername string `yaml:"audit_username,omitempty"`
	AuditPassword string `yaml:"audit_password,omitempty"`
	// CRLFile is the revocation list OpenSearch checks client
	// certificates against (plugins.security.ssl.http.crl.file_path),
	// which Signalith keeps when the cluster keeps OpenSearch's
	// certificate authority (internal/clusterpki), so a removed server's
	// certificate stops working at once.
	CRLFile string `yaml:"crl_file,omitempty"`
	// TLSSkipVerify turns off OpenSearch certificate checks, so anyone on
	// the network path could read and change events. For a lab only; use
	// CAFile instead.
	TLSSkipVerify bool `yaml:"tls_skip_verify,omitempty"`
	// Proxy is a proxy for OpenSearch traffic, such as
	// http://proxy:3128 (SIGNALITH_OPENSEARCH_PROXY overrides it). Empty
	// connects directly: HTTP_PROXY and HTTPS_PROXY are not used for
	// OpenSearch, since a proxy would see every event and the OpenSearch
	// password.
	Proxy string `yaml:"proxy,omitempty"`
	// AllowInsecureHTTP lets the username and password go to OpenSearch
	// over plain http on another machine, where anyone on the network
	// could read them. Off, that is refused; use https instead.
	AllowInsecureHTTP bool   `yaml:"allow_insecure_http,omitempty"`
	IndexPrefix       string `yaml:"index_prefix"`
	// Replicas is how many extra copies of each new index OpenSearch keeps
	// on other nodes: "auto" (the default) or a whole number.
	Replicas Replicas `yaml:"replicas"`
	// Shards is how many primary shards each new day's event indices
	// get. 0, the default, is automatic: one per OpenSearch data node, up
	// to ingest.MaxAutoShards, so a day's events are written and merged
	// on every node. A number fixes it; at most one per data node is
	// used. Days already stored keep theirs; a day restored from an
	// archive gets the current setting.
	Shards int `yaml:"shards,omitempty"`
	// RolloverGB is how large, in GB per primary shard, a day's index of
	// a data model may grow before that day's events continue in a new
	// index (signalith-network-2026.10.17-2, and so on). 0 is
	// DefaultRolloverGB.
	RolloverGB int `yaml:"rollover_gb,omitempty"`
	// MonthlyIndices stores a quiet data model kept more than
	// MonthlyMinKeepDays in one index a month instead of one a day (see
	// ingest.Rollover.IndexFor), so a node holds about 30 times fewer of
	// its shards. Unset is on.
	MonthlyIndices *bool `yaml:"monthly_indices,omitempty"`
}

// MonthlyOn reports whether opensearch.monthly_indices is on (unset is).
func (o *OpenSearch) MonthlyOn() bool { return o.MonthlyIndices == nil || *o.MonthlyIndices }

// DefaultRolloverGB is opensearch.rollover_gb when it is not set: shards
// of 30 to 50 GB are what OpenSearch recommends for logs, big enough not
// to waste the per-shard cost and small enough to merge, move and
// recover quickly.
const DefaultRolloverGB = 40

// MinRolloverGB and MaxRolloverGB bound opensearch.rollover_gb. Below
// 10 GB a busy day would make enough indices to crowd the cluster's shard
// limit; above 200 GB a shard takes hours to move to another node.
const (
	MinRolloverGB = 10
	MaxRolloverGB = 200
)

// RolloverBytes returns opensearch.rollover_gb in bytes, or the default.
func (o *OpenSearch) RolloverBytes() int64 {
	gb := o.RolloverGB
	if gb <= 0 {
		gb = DefaultRolloverGB
	}
	return int64(gb) << 30
}

// Replicas is opensearch.replicas: "auto", or a whole number of extra
// copies, such as "0". Empty means auto, so a configuration from before
// it could be auto, which leaves the setting out, gets auto too.
type Replicas string

// ReplicasAuto keeps one copy on another node once OpenSearch has more
// than one, and none on a single node.
const ReplicasAuto Replicas = "auto"

// count returns the number of copies, or ok false for auto. A value that
// is neither auto nor a whole number of 0 or more is not ok either.
func (r Replicas) count() (n int, auto, ok bool) {
	s := strings.TrimSpace(string(r))
	if s == "" || strings.EqualFold(s, string(ReplicasAuto)) {
		return 0, true, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || strings.HasPrefix(s, "+") {
		return 0, false, false
	}
	return n, false, true
}

// Valid reports whether r is auto or a whole number of 0 or more.
func (r Replicas) Valid() bool {
	_, _, ok := r.count()
	return ok
}

// IndexSettings returns the index settings for r: auto_expand_replicas
// "0-1" for auto, else number_of_replicas. A value that is not valid
// (Validate refuses it) is taken as auto.
func (r Replicas) IndexSettings() map[string]any {
	n, auto, ok := r.count()
	if auto || !ok {
		return map[string]any{"auto_expand_replicas": "0-1"}
	}
	return map[string]any{"number_of_replicas": n}
}

// MaxShards bounds opensearch.shards. Each day adds an index per data
// model, and OpenSearch refuses new indices once a node holds 1,000
// shards, so a large value would stop ingestion within days. When
// installing the template, Signalith also caps it at the number of
// OpenSearch data nodes (see ingest.PutIndexTemplate).
const MaxShards = 64

// EventIndexSettings returns the index settings each new day's event
// indices get: the replicas settings (see Replicas.IndexSettings) and
// number_of_shards: store.AutoShards when opensearch.shards is 0, which
// ingest.PutIndexTemplate sizes from the data nodes, or the number when
// it asks for more than one.
func (o *OpenSearch) EventIndexSettings() map[string]any {
	s := o.Replicas.IndexSettings()
	switch {
	case o.Shards == 0:
		s["number_of_shards"] = store.AutoShards
	case o.Shards > 1:
		s["number_of_shards"] = o.Shards
	}
	return s
}

// problems checks the connection settings. resolve makes file paths
// relative to the config file.
func (o *OpenSearch) problems(resolve func(string) string) []string {
	var p []string
	u, err := url.Parse(o.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return []string{fmt.Sprintf("opensearch.url %q must be http(s)://host:port", redact.URL(o.URL))}
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		// Only the scheme and host are repeated: the rest may hold a key.
		p = append(p, fmt.Sprintf("opensearch.url %s://%s must not have a query string (?...) or fragment (#...); "+
			"put credentials in opensearch.username and password instead", u.Scheme, u.Host))
	}
	if u.Scheme == "http" && (o.Username != "" || o.Password != "") && !isLoopback(u.Hostname()) && !o.AllowInsecureHTTP {
		p = append(p, fmt.Sprintf("opensearch.url is plain http to %s, so the OpenSearch username and password would cross the network unencrypted. "+
			"Use https:// (with opensearch.ca_file set to OpenSearch's CA certificate if it is not publicly trusted), "+
			"or, to accept the risk, set opensearch.allow_insecure_http: true (signalith init: -opensearch-allow-insecure-http)", u.Host))
	}
	if u.Scheme == "http" && (o.CAFile != "" || o.CertFile != "") {
		p = append(p, "opensearch.ca_file, cert_file and key_file only apply to an https:// opensearch.url")
	}
	if o.CAFile != "" {
		if pem, err := os.ReadFile(resolve(o.CAFile)); err != nil {
			p = append(p, fmt.Sprintf("opensearch.ca_file: %v", err))
		} else if !x509.NewCertPool().AppendCertsFromPEM(pem) {
			p = append(p, fmt.Sprintf("opensearch.ca_file %s holds no PEM certificates (it should contain -----BEGIN CERTIFICATE-----)", o.CAFile))
		}
	}
	switch {
	case (o.CertFile == "") != (o.KeyFile == ""):
		p = append(p, "opensearch.cert_file and opensearch.key_file must be set together")
	case o.CertFile != "":
		if _, err := tls.LoadX509KeyPair(resolve(o.CertFile), resolve(o.KeyFile)); err != nil {
			p = append(p, fmt.Sprintf("opensearch.cert_file and key_file: %v", err))
		}
	}
	switch {
	case (o.AuditCertFile == "") != (o.AuditKeyFile == ""):
		p = append(p, "opensearch.audit_cert_file and opensearch.audit_key_file must be set together")
	case o.AuditCertFile != "" && u.Scheme == "http":
		p = append(p, "opensearch.audit_cert_file and audit_key_file only apply to an https:// opensearch.url")
	case o.AuditCertFile != "":
		if _, err := tls.LoadX509KeyPair(resolve(o.AuditCertFile), resolve(o.AuditKeyFile)); err != nil {
			p = append(p, fmt.Sprintf("opensearch.audit_cert_file and audit_key_file: %v", err))
		}
	}
	switch {
	case (o.AuditUsername == "") != (o.AuditPassword == ""):
		p = append(p, "opensearch.audit_username and opensearch.audit_password must be set together")
	case o.AuditUsername != "" && o.AuditCertFile != "":
		p = append(p, "set either opensearch.audit_cert_file or opensearch.audit_username, not both")
	case o.AuditUsername != "" && o.AuditUsername == o.Username:
		p = append(p, "opensearch.audit_username must be another user than opensearch.username: a user with only the signalith_audit_writer role")
	}
	if o.Proxy != "" {
		if pu, err := url.Parse(o.Proxy); err != nil || !slices.Contains([]string{"http", "https", "socks5"}, pu.Scheme) || pu.Host == "" {
			p = append(p, fmt.Sprintf("opensearch.proxy %q must be http://host:port, https://host:port or socks5://host:port", redact.URL(o.Proxy)))
		}
	}
	p = append(p, o.urlsProblems(u)...)
	return p
}

// urlsProblems lists what is wrong with opensearch.urls, given the parsed
// opensearch.url: each must be an address like it, with the same scheme
// and no user name, password or query, and the plain-http password rule
// applies to each.
func (o *OpenSearch) urlsProblems(first *url.URL) []string {
	var p []string
	for i, raw := range o.URLs {
		if _, _, _, ok := redact.Strip(raw); ok {
			p = append(p, fmt.Sprintf("opensearch.urls[%d] %s must not have a user name or password in it; set them in opensearch.username and opensearch.password", i, redact.URL(raw)))
			continue
		}
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			p = append(p, fmt.Sprintf("opensearch.urls[%d] %q must be http(s)://host:port", i, redact.URL(raw)))
			continue
		}
		if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			p = append(p, fmt.Sprintf("opensearch.urls[%d] %s://%s must not have a query string (?...) or fragment (#...)", i, u.Scheme, u.Host))
		}
		if u.Scheme != first.Scheme {
			p = append(p, fmt.Sprintf("opensearch.urls[%d] %s://%s must use %s, as opensearch.url does: they are nodes of one OpenSearch cluster", i, u.Scheme, u.Host, first.Scheme))
		} else if u.Scheme == "http" && (o.Username != "" || o.Password != "") && !isLoopback(u.Hostname()) && !o.AllowInsecureHTTP {
			p = append(p, fmt.Sprintf("opensearch.urls[%d] is plain http to %s, so the OpenSearch username and password would cross the network unencrypted. "+
				"Use https://, or, to accept the risk, set opensearch.allow_insecure_http: true", i, u.Host))
		}
	}
	return p
}

// moveURLCredentials takes a user name and password out of the URL and
// into Username and Password, unless those are set already.
func (o *OpenSearch) moveURLCredentials() {
	stripped, user, pw, ok := redact.Strip(o.URL)
	if !ok {
		return
	}
	o.URL = stripped
	if o.Username == "" && o.Password == "" {
		o.Username, o.Password = user, pw
	}
}

// isLoopback reports whether host is this machine.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

// MaxSummaryDays is the most search.summary_days takes.
const MaxSummaryDays = 400

// Search tunes the query engine.
type Search struct {
	DefaultEarliest string `yaml:"default_earliest"`
	MaxEvents       int    `yaml:"max_events"`
	// SummaryDays is how far back summary indexes start: the server
	// that runs the background jobs keeps per-data-model counts in
	// 5-minute slots, which stats, timechart and tstats read instead of
	// every event (see docs/summaries.md). 0 turns summaries off.
	SummaryDays int `yaml:"summary_days"`
}

// Retention controls how long data is kept; see docs/retention.md. Most
// installs set policies on the Data retention page instead. Anything set
// here is shown there as "From signalith.yaml" and cannot be changed in
// the page.
type Retention struct {
	// Days keeps event categories without their own policy searchable for
	// this many days (0 keeps them forever), until a default policy is
	// saved on the page.
	Days int `yaml:"days"`
	// Interval is how often policies are enforced. Default 1h.
	Interval string `yaml:"interval,omitempty"`
	// ArchiveDir holds archived days. A relative path is relative to the
	// folder this config file is in. Default: an "archive" folder next to
	// lookups.dir. SIGNALITH_ARCHIVE_DIR overrides it.
	ArchiveDir string `yaml:"archive_dir,omitempty"`
	// Default is the policy for event categories without their own.
	Default *retention.Policy `yaml:"default,omitempty"`
	// Policies sets a policy per category: a data model (authentication,
	// endpoint, network_traffic, change), other, risk, findings or cases.
	Policies map[string]retention.Policy `yaml:"policies,omitempty"`
	// Guard deletes the oldest days when OpenSearch's disk gets too full.
	Guard *retention.Guard `yaml:"guard,omitempty"`
	// EncryptArchives encrypts archive files with the master key (and
	// the cluster key, on servers that share their settings). Default
	// true; false writes plain gzip files, for tools that read them
	// directly. Archives already written stay as they are.
	EncryptArchives *bool `yaml:"encrypt_archives,omitempty"`
	// AllowUnauthenticatedArchives restores archives whose manifest no
	// key of this server authenticates: plain ones written before
	// encryption was turned on, and ones written before manifests were
	// authenticated that an admin has not trusted. Off by default,
	// since a forged archive could otherwise be restored; turn it on only
	// for as long as such archives are restored.
	AllowUnauthenticatedArchives bool `yaml:"allow_unauthenticated_archives,omitempty"`
}

// RetentionInterval returns retention.interval as a duration (1h if unset
// or invalid; Validate reports invalid values).
func (c *Config) RetentionInterval() time.Duration {
	if d, err := detect.ParseDuration(c.Retention.Interval); err == nil && d > 0 {
		return d
	}
	return retention.DefaultInterval
}

// ArchiveDir returns the absolute archive folder.
func (c *Config) ArchiveDir() string {
	if c.Retention.ArchiveDir != "" {
		return c.resolve(c.Retention.ArchiveDir)
	}
	return filepath.Join(filepath.Dir(filepath.Clean(c.LookupsDir())), "archive")
}

// ArchiveEncryption reports whether new archive files are encrypted
// (retention.encrypt_archives, true unless set false).
func (c *Config) ArchiveEncryption() bool {
	return c.Retention.EncryptArchives == nil || *c.Retention.EncryptArchives
}

// RetentionPolicies returns the retention settings for the retention
// package.
func (c *Config) RetentionPolicies() retention.Config {
	return retention.Config{Days: c.Retention.Days, Default: c.Retention.Default,
		Policies: c.Retention.Policies, Guard: c.Retention.Guard}
}

// Auth protects the UI and API.
type Auth struct {
	// AdminUser and AdminPasswordHash are the built-in admin: a break-glass
	// account that always works, whatever happens to other users.
	AdminUser         string `yaml:"admin_user"`
	AdminPasswordHash string `yaml:"admin_password_hash"`
	// SessionTimeout signs the web UI out after this long without use,
	// unless "keep me signed in" was ticked. Default 1h, the NIST SP
	// 800-63B limit for AAL2.
	SessionTimeout string `yaml:"session_timeout,omitempty"`
	// SessionMaxAge ends every session this long after sign-in, kept
	// signed in or not: from 1h to 30d, default 24h (NIST SP 800-63B asks
	// for a new sign-in at least every 24 hours at AAL2).
	SessionMaxAge string `yaml:"session_max_age,omitempty"`
	// TempSignInMaxAge is how long a temporary password an admin set
	// (a new user's, or a reset) works before the user must have chosen
	// their own: from 1h to 30d, default 24h. Past it, an admin resets the
	// password again.
	TempSignInMaxAge string `yaml:"temp_password_max_age,omitempty"`
	// KeepSignedIn offers "Keep me signed in" on the sign-in page, which
	// keeps a session through idle periods (still ending it at
	// SessionMaxAge). It never keeps an admin's session. Unset means off
	// (see KeepSignedInOn).
	KeepSignedIn *bool `yaml:"keep_signed_in,omitempty"`
	// UsersFile holds the users added on the Users page. Default
	// users.json in lookups.dir; directory.json (directory sign-in
	// settings from the Users page) goes in the same folder.
	UsersFile string `yaml:"users_file,omitempty"`
	// LDAP sets up directory sign-in here instead of on the Users page,
	// which then shows it read-only.
	LDAP *users.LDAPSettings `yaml:"ldap,omitempty"`
	// OIDC is single sign-on with an OpenID Connect identity provider,
	// usually set on the Single sign-on tab of Settings.
	OIDC OIDC `yaml:"oidc,omitempty"`
	// SAML is single sign-on with a SAML 2.0 identity provider, usually
	// set on the Single sign-on tab of Settings.
	SAML SAML `yaml:"saml,omitempty"`
	// SCIM lets the identity provider of single sign-on provision users.
	SCIM SCIM `yaml:"scim,omitempty"`
	// MFARequired says who must use two-step sign-in (a code from an
	// authenticator app after the password): off, admins or everyone.
	// Left empty in signalith.yaml it means admins; only off turns it
	// off. See MFARequiredMode.
	MFARequired string `yaml:"mfa_required,omitempty"`
	// Notice is the sign-in notice, set on the Sign-in notice tab of
	// Settings.
	Notice Notice `yaml:"notice,omitempty"`
}

// KeepSignedInOn reports whether a sign-in may ask to be kept through
// idle periods (auth.keep_signed_in, off unless set true). It is off by
// default since 0.4.3: NIST SP 800-63B-4 and OWASP ASVS 5.0 (V7.3) ask
// for a new sign-in after an hour without use at AAL2, which a password
// with two-step sign-in reaches, so the longer idle time is an admin's
// choice.
func (c *Config) KeepSignedInOn() bool {
	return c.Auth.KeepSignedIn != nil && *c.Auth.KeepSignedIn
}

// MFARequiredMode returns auth.mfa_required: off, admins or everyone.
// In a config read from signalith.yaml, empty (as in files written before
// it was a setting, or by hand) is admins: only an explicit off turns it
// off (SH-05). An admin who has not set two-step sign-in up still signs
// in with the password, and is asked to set it up before anything else.
// A Config made in code (tests) keeps empty as off.
func (c *Config) MFARequiredMode() string {
	switch m := strings.ToLower(strings.TrimSpace(c.Auth.MFARequired)); m {
	case "admins", "everyone":
		return m
	case "":
		if c.fromFile {
			return "admins"
		}
	}
	return "off"
}

// SSOMFAUnchecked names the single sign-on settings to turn on so that
// admins who sign in that way can (everyone, while two-step sign-in is
// required of everyone): Signalith gives the admin role at a single
// sign-on, or with everyone any role, only when it checks the provider's
// second factor (auth.oidc.require_mfa, auth.saml.mfa_context). Empty when single sign-on is off, checked, or
// two-step sign-in is not required (SH-16 follow-up).
func (c *Config) SSOMFAUnchecked() []string {
	if c.MFARequiredMode() == "off" {
		return nil
	}
	var out []string
	if c.OIDCOn() && !c.OIDCSettings().RequireMFA {
		out = append(out, "Check two-step sign-in (OpenID Connect)")
	}
	if c.SAMLOn() && strings.TrimSpace(c.Auth.SAML.MFAContext) == "" {
		out = append(out, "Two-step sign-in context (SAML)")
	}
	return out
}

// UsersFile returns the absolute path of the users file.
func (c *Config) UsersFile() string {
	if c.Auth.UsersFile != "" {
		return c.resolve(c.Auth.UsersFile)
	}
	return filepath.Join(c.LookupsDir(), "users.json")
}

// DirectoryFile returns where directory sign-in settings from the Users
// page are kept: directory.json next to the users file.
func (c *Config) DirectoryFile() string {
	return filepath.Join(filepath.Dir(c.UsersFile()), "directory.json")
}

// LDAP returns the directory sign-in settings from auth.ldap, with
// defaults filled in and the bind password from the environment if set
// there, or nil when the file has no auth.ldap.
func (c *Config) LDAP() (*users.LDAPSettings, error) {
	return c.ldap(true)
}

// LDAPFromFile is LDAP with the bind password signalith.yaml itself
// gives, whatever SIGNALITH_LDAP_BIND_PASSWORD says: the servers of a
// cluster apply each source when it changes.
func (c *Config) LDAPFromFile() (*users.LDAPSettings, error) {
	return c.ldap(false)
}

// LDAPBindPasswordFromEnv returns the bind password that
// SIGNALITH_LDAP_BIND_PASSWORD(_FILE) gives, or "".
func (c *Config) LDAPBindPasswordFromEnv() string { return c.ldapBindPassword }

func (c *Config) ldap(env bool) (*users.LDAPSettings, error) {
	if c.Auth.LDAP == nil {
		return nil, nil
	}
	s := c.Auth.LDAP.Clone()
	if s.Enabled == nil {
		on := true
		s.Enabled = &on
	}
	if env && c.ldapBindPassword != "" {
		s.BindPassword = c.ldapBindPassword
	}
	if s.CACertFile != "" {
		if strings.TrimSpace(s.CACert) != "" {
			return nil, errors.New("auth.ldap: set ca_cert or ca_cert_file, not both")
		}
		b, err := os.ReadFile(c.resolve(s.CACertFile))
		if err != nil {
			return nil, fmt.Errorf("auth.ldap.ca_cert_file: %w", err)
		}
		s.CACert = string(b)
	}
	s.Normalize()
	return &s, nil
}

// DefaultSessionIdle and DefaultSessionMaxAge are how long a session
// lasts without a request, and at most, when auth.session_timeout and
// auth.session_max_age are not set: the NIST SP 800-63B limits for AAL2.
const (
	DefaultSessionIdle   = time.Hour
	DefaultSessionMaxAge = 24 * time.Hour
)

// The shortest and longest auth.session_max_age.
const (
	MinSessionMaxAge = time.Hour
	MaxSessionMaxAge = 30 * 24 * time.Hour
)

// DefaultTempSignInMaxAge is how long a temporary password works when
// auth.temp_password_max_age is not set; MinTempSignInMaxAge and
// MaxTempSignInMaxAge bound the setting.
const (
	DefaultTempSignInMaxAge = 24 * time.Hour
	MinTempSignInMaxAge     = time.Hour
	MaxTempSignInMaxAge     = 30 * 24 * time.Hour
)

// TempSignInMaxAge returns auth.temp_password_max_age as a duration.
func (c *Config) TempSignInMaxAge() time.Duration {
	if d, err := detect.ParseDuration(c.Auth.TempSignInMaxAge); err == nil && d > 0 {
		return d
	}
	return DefaultTempSignInMaxAge
}

// SessionIdle returns auth.session_timeout as a duration.
func (c *Config) SessionIdle() time.Duration {
	if d, err := detect.ParseDuration(c.Auth.SessionTimeout); err == nil && d > 0 {
		return d
	}
	return DefaultSessionIdle
}

// SessionMaxAge returns auth.session_max_age as a duration.
func (c *Config) SessionMaxAge() time.Duration {
	if d, err := detect.ParseDuration(c.Auth.SessionMaxAge); err == nil && d > 0 {
		return d
	}
	return DefaultSessionMaxAge
}

// Ingest controls agent access.
type Ingest struct {
	// Tokens are shared agent tokens, from older setups and the Docker
	// quick start, that agents present in the Authorization header. They
	// stay accepted; new agents get a token of their own on the Add data
	// page (signalith tokens create), kept in OpenSearch.
	Tokens []string `yaml:"tokens"`
	// MaxEventAge is how old an event's own time (from an agent or syslog)
	// may be and still be its event time, such as 7d. Older events, and
	// ones more than an hour ahead, are filed under the time they arrived,
	// with their own time kept in device_time. Empty means 7 days, or the
	// shortest retention period when that is shorter. Raise it to load old
	// logs. Either way it is held below the shortest compact_after_days and
	// cold_after_days (retention.Settings.CapEventAge).
	MaxEventAge string `yaml:"max_event_age,omitempty"`
	// URLQuery is what happens to the query strings of web addresses
	// (the part after ?, which can carry tokens and passwords) as
	// events are stored: keep (the default), redact (keep the parameter
	// names, hide their values) or drop. See URLQueryMode.
	URLQuery string `yaml:"url_query,omitempty"`
	// MaxConcurrent is how many agent batches this server decodes and
	// writes to OpenSearch at once; more wait their turn. 0 means 32.
	// Lower it on a server with little memory.
	MaxConcurrent int `yaml:"max_concurrent,omitempty"`
	// HEC turns on the intake for senders built for Splunk's HTTP Event
	// Collector (/services/collector/event and /raw on the agent port),
	// which take an agent token. Off by default. See docs/hec.md.
	HEC bool `yaml:"hec,omitempty"`
	// UnpinnedFields are fields senders add whose type is never pinned
	// in the next day's indices (see ingest.Rollover.carryTypes): each
	// new index takes the type of their first value, as before.
	UnpinnedFields []string `yaml:"unpinned_fields,omitempty"`
}

// URLQueryMode returns ingest.url_query: keep, redact or drop, keep when
// unset.
func (c *Config) URLQueryMode() string {
	switch m := strings.ToLower(strings.TrimSpace(c.Ingest.URLQuery)); m {
	case "redact", "drop":
		return m
	}
	return "keep"
}

// MaxEventAge returns ingest.max_event_age as a duration: the setting, or
// a week (keepDays, the shortest retention period, when that is shorter,
// since older events would land in indices about to be deleted). Each day
// in this window can get its own daily indices, so it bounds how many a
// sender can create.
func (c *Config) MaxEventAge(keepDays int) time.Duration {
	if d, err := detect.ParseDuration(c.Ingest.MaxEventAge); err == nil && d > 0 {
		return d
	}
	week := 7 * 24 * time.Hour
	if d := time.Duration(keepDays) * 24 * time.Hour; d > 0 && d < week {
		return d
	}
	return week
}

// Syslog receives syslog from systems that cannot run an agent: firewalls,
// switches, routers, appliances and servers. Off unless an address is set.
type Syslog struct {
	// UDP and TCP are host:port addresses to listen on for plain syslog,
	// such as 0.0.0.0:514. Empty turns that listener off, as on a new
	// install: plain syslog is unencrypted and anyone who can reach the
	// port can send fake events, so TLS is preferred.
	UDP string `yaml:"udp"`
	TCP string `yaml:"tcp"`
	// TLS is a host:port for syslog over TLS (RFC 5425), such as
	// 0.0.0.0:6514. It uses the web UI's certificate: server.tls_cert and
	// tls_key when set, else the one Signalith makes itself.
	TLS string `yaml:"tls"`
	// Allow lists the sender IP addresses or CIDRs that may send syslog.
	// Empty allows only private, loopback and link-local senders
	// (syslog.LocalSender); 0.0.0.0/0 and ::/0 allow every sender.
	Allow []string `yaml:"allow"`
	// PublicPort is the port devices send UDP and TCP syslog to, when it
	// is not the one Signalith listens on: Docker or a firewall forwards
	// 514 to 5514, say. The Add data page puts it in the setup it shows.
	// Zero means the listen port.
	PublicPort int `yaml:"public_port,omitempty"`
	// ProxyProtocol accepts a PROXY protocol (v1 or v2) header on the TCP
	// and TLS listeners from server.trusted_proxies, so a load balancer in
	// front still lets Signalith see each device's address.
	// SIGNALITH_SYSLOG_PROXY_PROTOCOL overrides it.
	ProxyProtocol bool `yaml:"proxy_protocol,omitempty"`
	// SpoolMB bounds, in megabytes, the spool on disk (in the state
	// folder) that keeps syslog events while OpenSearch refuses them for
	// now; when it is full, the oldest are dropped. Zero means
	// DefaultSyslogSpoolMB.
	SpoolMB int `yaml:"spool_mb,omitempty"`
}

// DefaultSyslogSpoolMB is syslog.spool_mb when it is not set (1 GB), and
// MaxSyslogSpoolMB the most it may be (1 TB).
const (
	DefaultSyslogSpoolMB = 1024
	MaxSyslogSpoolMB     = 1 << 20
)

// SpoolBytes returns syslog.spool_mb in bytes, the default when unset.
func (s Syslog) SpoolBytes() int64 {
	if s.SpoolMB <= 0 {
		return DefaultSyslogSpoolMB << 20
	}
	return int64(s.SpoolMB) << 20
}

// Enabled reports whether any syslog listener is set.
func (s Syslog) Enabled() bool { return s.UDP != "" || s.TCP != "" || s.TLS != "" }

// AllowList returns syslog.allow as prefixes; single addresses become /32
// or /128. Invalid entries are skipped (Validate reports them).
func (s Syslog) AllowList() []netip.Prefix {
	var out []netip.Prefix
	for _, a := range s.Allow {
		if p, err := parseAllow(a); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func parseAllow(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func (s *Syslog) problems(server Server) []string {
	var p []string
	for _, l := range []struct{ setting, addr string }{{"syslog.udp", s.UDP}, {"syslog.tcp", s.TCP}, {"syslog.tls", s.TLS}} {
		if l.addr == "" {
			continue
		}
		host, port, err := net.SplitHostPort(l.addr)
		if err != nil {
			p = append(p, fmt.Sprintf("%s %q must be host:port, for example 0.0.0.0:514 (or empty to turn it off)", l.setting, l.addr))
			continue
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			p = append(p, fmt.Sprintf("%s port %q must be 1-65535", l.setting, port))
		}
		if _, err := netip.ParseAddr(host); err != nil && host != "" && host != "localhost" {
			p = append(p, fmt.Sprintf("%s host %q must be an IP address of this server, or 0.0.0.0 for all of them", l.setting, host))
		}
	}
	// TCP listeners cannot share a port with each other or the web server.
	tcp := []struct{ setting, addr string }{{"server.listen", server.Listen}, {"server.agent_listen", server.AgentAddr()}, {"syslog.tcp", s.TCP}, {"syslog.tls", s.TLS}}
	for i := range tcp {
		for j := i + 1; j < len(tcp); j++ {
			if sameListener(tcp[i].addr, tcp[j].addr) {
				p = append(p, fmt.Sprintf("%s and %s both use %s; give them different ports", tcp[i].setting, tcp[j].setting, tcp[j].addr))
			}
		}
	}
	if s.PublicPort < 0 || s.PublicPort > 65535 {
		p = append(p, fmt.Sprintf("syslog.public_port %d must be 1-65535 (or 0 for the port syslog.udp and syslog.tcp listen on)", s.PublicPort))
	}
	for i, a := range s.Allow {
		if _, err := parseAllow(a); err != nil {
			p = append(p, fmt.Sprintf("syslog.allow[%d] %q must be an IP address or a CIDR such as 10.0.0.0/8", i, a))
		}
	}
	if s.SpoolMB < 0 || s.SpoolMB > MaxSyslogSpoolMB {
		p = append(p, fmt.Sprintf("syslog.spool_mb %d must be 1-%d (or 0 for the default, %d)", s.SpoolMB, MaxSyslogSpoolMB, DefaultSyslogSpoolMB))
	}
	return p
}

// sameListener reports whether two listen addresses would take the same
// port: same port, and the same host or either on all interfaces.
func sameListener(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ha, pa, err1 := net.SplitHostPort(a)
	hb, pb, err2 := net.SplitHostPort(b)
	if err1 != nil || err2 != nil || pa != pb {
		return false
	}
	wildcard := func(h string) bool { return h == "" || h == "0.0.0.0" || h == "::" }
	return ha == hb || wildcard(ha) || wildcard(hb)
}

// Detections controls scheduled detections and findings.
type Detections struct {
	// Dir holds custom and edited detections as YAML files. A relative
	// path is relative to the folder this config file is in.
	Dir string `yaml:"dir"`
	// Scheduler runs enabled detections on their schedules. Turn it off on
	// extra servers that share one OpenSearch so rules run once.
	Scheduler bool `yaml:"scheduler"`
	// MaxFindingsPerRun caps findings one run can raise.
	MaxFindingsPerRun int `yaml:"max_findings_per_run"`
	// CatchUp is how far back detection runs missed while no server ran
	// them are made up, such as 6h; "0" turns that off. Empty means 6h.
	CatchUp string `yaml:"catch_up,omitempty"`
	// SLA is how soon findings of each urgency should be picked up and
	// resolved; see FindingSLA.
	SLA FindingSLA `yaml:"sla,omitempty"`
	// RequireDisposition asks analysts for a disposition (true positive,
	// false positive...) when they resolve or close a finding from the
	// queue. Unset means on (see RequireDispositionOn).
	RequireDisposition *bool `yaml:"require_disposition,omitempty"`
	// Spread runs each tenant's detections on every server that may run
	// background work, each rule on one of them, instead of all on the
	// server running the background jobs. Unset means on (see SpreadOn).
	Spread *bool `yaml:"spread,omitempty"`
	// SearchBudget is how many detection searches every server together
	// runs at once while detections are spread; 0 means half the searches
	// OpenSearch's data nodes run at once.
	SearchBudget int `yaml:"search_budget,omitempty"`
	// ContentUpdates is how newer content pack rules arrive: manual (an
	// admin checks or uploads on the Detections page) or daily (checked
	// and installed every day). Empty means manual.
	ContentUpdates string `yaml:"content_updates,omitempty"`
	// ContentURL is where the signed content bundle is downloaded from;
	// its signature is at the same address plus .sig. Empty means
	// DefaultContentURL.
	ContentURL string `yaml:"content_url,omitempty"`
	// Sync is what the detections and dashboards folders are once the
	// servers of a cluster share them: inbox (a file added or changed
	// there is shared; one removed changes nothing) or mirror (one removed
	// also removes the shared detection or dashboard). Empty means inbox.
	Sync string `yaml:"sync,omitempty"`
}

// SpreadOn reports whether detections.spread is on: unless turned off,
// detections spread once two or more servers can run them.
func (d Detections) SpreadOn() bool { return d.Spread == nil || *d.Spread }

// Folder modes of a shared library (detections.sync).
const (
	SyncInbox  = "inbox"
	SyncMirror = "mirror"
)

// Content update modes.
const (
	ContentManual = "manual"
	ContentDaily  = "daily"
)

// DefaultContentURL is where Signalith's own content bundle is published.
const DefaultContentURL = "https://github.com/jrsamsanchez/Signalith/releases/download/content/signalith-content.tar.gz"

// ContentUpdateURL is the content bundle's address.
func (d Detections) ContentUpdateURL() string {
	if u := strings.TrimSpace(d.ContentURL); u != "" {
		return u
	}
	return DefaultContentURL
}

// Cluster is about this server among the Signalith servers that share
// one OpenSearch.
type Cluster struct {
	// NodeName is this server's name on the Servers page and in the log.
	// Empty uses the name kept in the state folder, else this computer's
	// name. SIGNALITH_NODE_NAME overrides it.
	NodeName string `yaml:"node_name,omitempty"`
	// LeaderEligible says whether this server may run the background jobs
	// (detections, threat intel downloads, notifications, playbooks and
	// retention); nil uses detections.scheduler, its old name, which is
	// on by default. SIGNALITH_LEADER_ELIGIBLE overrides both. See
	// Config.LeaderEligible.
	LeaderEligible *bool `yaml:"leader_eligible,omitempty"`
	// Role is what this server is for: "" (RoleServer) shares the work of
	// the cluster; RoleScanner only scans the networks picked for it on
	// the Vulnerabilities page, and never runs the background jobs. Add a
	// server sets it when the server joins. See Config.LeaderEligible.
	Role string `yaml:"role,omitempty"`
	// Name is the name of the servers that share one OpenSearch. They keep
	// it in OpenSearch; this is only the value the Settings page saves
	// there.
	Name string `yaml:"name,omitempty"`
	// OpenSearchURL is the OpenSearch address a server added to the
	// cluster is given, when it differs from this server's own
	// opensearch.url (which may be 127.0.0.1, say). Empty uses that one.
	OpenSearchURL string `yaml:"opensearch_url,omitempty"`
}

// Server roles (cluster.role).
const (
	RoleServer  = ""
	RoleScanner = "scanner"
)

// ValidRole reports whether r is a server role.
func ValidRole(r string) bool { return r == RoleServer || r == RoleScanner }

// Scanner reports whether this server is a scanner (cluster.role).
func (c *Config) Scanner() bool { return c.Cluster.Role == RoleScanner }

// LeaderEligible reports whether this server may run the background jobs:
// never on a scanner; otherwise cluster.leader_eligible, or
// detections.scheduler, its old name, when only that is set.
func (c *Config) LeaderEligible() bool {
	if c.Scanner() {
		return false
	}
	if c.Cluster.LeaderEligible != nil {
		return *c.Cluster.LeaderEligible
	}
	return c.Detections.Scheduler
}

// syncEligible makes cluster.leader_eligible and detections.scheduler,
// its old name, say the same, so code that reads either sees the value in
// effect. An environment variable sets both; a change made on the
// Settings page under the old name (as servers that keep their settings
// to themselves show it) wins over cluster.leader_eligible in
// signalith.yaml, as a page change does; otherwise cluster.leader_eligible
// wins.
func (c *Config) syncEligible() {
	if l := c.layers; l != nil && l.env["cluster.leader_eligible"] == "" {
		if _, ok := l.page["detections.scheduler"]; ok {
			v := c.Detections.Scheduler
			c.Cluster.LeaderEligible = &v
		}
	}
	c.Detections.Scheduler = c.LeaderEligible()
}

// Lookups holds the asset and identity lists.
type Lookups struct {
	// Dir holds assets.csv and identities.csv. A relative path is relative
	// to the folder this config file is in.
	Dir string `yaml:"dir"`
}

// Dashboards controls the posture and custom dashboards.
type Dashboards struct {
	// Dir holds custom dashboards as YAML files, one per dashboard. A
	// relative path is relative to the folder this config file is in.
	Dir string `yaml:"dir"`
	// StaleAfter is how long a host and source type can go quiet before
	// the posture dashboard lists it as a data source that stopped sending.
	StaleAfter string `yaml:"stale_after"`
}

// Assistant is an optional AI model for questions the built-in
// plain-English translator cannot fully understand. Off when Provider is
// empty. Only the question and the field list are sent, never events.
type Assistant struct {
	// Provider is "anthropic" or "openai" (any OpenAI-compatible API,
	// including Ollama and LM Studio on your own hardware).
	Provider string `yaml:"provider,omitempty"`
	// URL overrides the endpoint, for example http://localhost:11434/v1.
	URL    string `yaml:"url,omitempty"`
	Model  string `yaml:"model,omitempty"`
	APIKey string `yaml:"api_key,omitempty"`
	// AllowInsecureHTTP lets URL be plain http beyond the local network
	// (a public address or a dotted name). Off, such an address turns the
	// AI features off (see AssistantInsecure). Plain http to this computer,
	// a private address or a single-label name needs nothing.
	AllowInsecureHTTP bool `yaml:"allow_insecure_http,omitempty"`
	// Investigate lets analysts use Investigate with AI on a finding,
	// which sends the finding's events and the results of read-only
	// searches to the model. Off unless an admin turns it on.
	Investigate bool `yaml:"investigate,omitempty"`
	// MaskFields are fields whose values are replaced with stand-ins such
	// as masked-user-1 before Investigate with AI and the AI first pass
	// send anything, wherever the value appears; _raw leaves out the
	// original event text. Wildcards * work. Unset, DefaultMaskFields are
	// masked; "none" masks only what is always masked. See
	// AssistantMaskFields.
	MaskFields []string `yaml:"mask_fields,omitempty"`
	// RequestTimeout is how long one answer from the model may take, such
	// as 3m (the default). A model on a CPU without a GPU may need 15m.
	RequestTimeout string `yaml:"request_timeout,omitempty"`
	// InvestigateTimeout is how long one Investigate with AI may take,
	// every model turn and search included, such as 6m (the default).
	InvestigateTimeout string `yaml:"investigate_timeout,omitempty"`
	// FirstPass has the model look at each new finding of at least
	// FirstPassUrgency on its own and note whether it looks real or like
	// noise, as a suggestion on the finding. It never changes a finding's
	// status, owner or anything else. At most FirstPassDaily findings a
	// day (UTC) are looked at, so the model's cost has a ceiling. Off
	// unless an admin turns it on.
	FirstPass        bool   `yaml:"first_pass,omitempty"`
	FirstPassUrgency string `yaml:"first_pass_urgency,omitempty"`
	FirstPassDaily   int    `yaml:"first_pass_daily,omitempty"`
}

// The AI first pass's defaults and its most findings a day.
const (
	DefaultFirstPassUrgency = "medium"
	DefaultFirstPassDaily   = 50
	MaxFirstPassDaily       = 2000
)

// DefaultMaskFields are masked when assistant.mask_fields is unset: the
// account names and email addresses in events, which are personal data.
// The model still tells them apart by their stand-ins.
var DefaultMaskFields = []string{"user", "src_user", "dest_user", "parent_user", "*email*"}

// NoMaskFields, alone in assistant.mask_fields, masks only what is always
// masked (passwords, tokens, keys and the like).
const NoMaskFields = "none"

// AssistantMaskFields returns the fields Investigate with AI and the AI
// first pass mask: assistant.mask_fields, DefaultMaskFields when it is
// unset, and none beyond those always masked when it is "none".
func (c *Config) AssistantMaskFields() []string {
	var out []string
	set := false
	for _, f := range c.Assistant.MaskFields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		set = true
		if !strings.EqualFold(f, NoMaskFields) {
			out = append(out, f)
		}
	}
	if !set {
		return slices.Clone(DefaultMaskFields)
	}
	return out
}

// FirstPassUrgency returns assistant.first_pass_urgency: the least
// urgency the AI first pass looks at (medium when unset or unknown).
func (c *Config) FirstPassUrgency() string {
	switch u := strings.TrimSpace(c.Assistant.FirstPassUrgency); u {
	case "critical", "high", "medium", "low":
		return u
	}
	return DefaultFirstPassUrgency
}

// FirstPassDaily returns assistant.first_pass_daily: the most findings
// the AI first pass looks at in a day (50 when unset).
func (c *Config) FirstPassDaily() int {
	if n := c.Assistant.FirstPassDaily; n > 0 {
		return min(n, MaxFirstPassDaily)
	}
	return DefaultFirstPassDaily
}

// The AI model's time limits: their defaults and the range allowed.
const (
	DefaultAssistantRequestTimeout     = 3 * time.Minute
	DefaultAssistantInvestigateTimeout = 6 * time.Minute
	MinAssistantTimeout                = 30 * time.Second
	MaxAssistantRequestTimeout         = time.Hour
	MaxAssistantInvestigateTimeout     = 2 * time.Hour
)

// assistantTimeout reads one of the AI model's time limits: def when it
// is unset or invalid (Validate reports invalid values).
func assistantTimeout(v string, def, max time.Duration) time.Duration {
	if d, err := detect.ParseDuration(strings.TrimSpace(v)); err == nil && d >= MinAssistantTimeout && d <= max {
		return d
	}
	return def
}

// AssistantRequestTimeout returns assistant.request_timeout as a duration.
func (c *Config) AssistantRequestTimeout() time.Duration {
	return assistantTimeout(c.Assistant.RequestTimeout, DefaultAssistantRequestTimeout, MaxAssistantRequestTimeout)
}

// AssistantInvestigateTimeout returns assistant.investigate_timeout as a
// duration.
func (c *Config) AssistantInvestigateTimeout() time.Duration {
	return assistantTimeout(c.Assistant.InvestigateTimeout, DefaultAssistantInvestigateTimeout, MaxAssistantInvestigateTimeout)
}

// AssistantClient returns the AI model client the settings describe, with
// its time limit for one answer, or nil when no provider is set or the
// server is a public demo.
func (c *Config) AssistantClient() *assistant.Client {
	if c.DemoOn() {
		// A public demo never sends anything to an AI model.
		return nil
	}
	if c.AssistantInsecure() || assistant.CheckURL(c.Assistant.URL) != nil {
		// Warnings and Validate say why.
		return nil
	}
	a := c.Assistant
	cl := assistant.New(a.Provider, a.URL, a.Model, a.APIKey)
	if cl != nil {
		cl.HTTP.Timeout = c.AssistantRequestTimeout()
		if a.AllowInsecureHTTP {
			cl.AllowPlainHTTP()
		}
	}
	return cl
}

// AssistantInsecure reports whether the AI model's address is plain http
// to a public IP address (assistant.Insecure) without
// assistant.allow_insecure_http: questions,
// events and the model's answers would cross the network unencrypted, and
// answers changed on the way would become verdicts and queries, so the AI
// features stay off.
func (c *Config) AssistantInsecure() bool {
	return c.Assistant.Provider != "" && !c.Assistant.AllowInsecureHTTP && assistant.Insecure(c.AssistantURL())
}

// Backup turns on OpenSearch snapshots of Signalith's indices on a
// schedule: the server that runs the background jobs keeps an OpenSearch
// Snapshot Management policy for them (internal/snapshots, and Scheduled
// snapshots in docs/backup.md). Every server shares these settings.
type Backup struct {
	// Snapshots turns the scheduled snapshots on.
	Snapshots bool `yaml:"snapshots,omitempty"`
	// SnapshotRepository is the snapshot repository registered in
	// OpenSearch that they go to; empty is "signalith", the Docker quick
	// start's.
	SnapshotRepository string `yaml:"snapshot_repository,omitempty"`
	// SnapshotEvery is how often: 1h, 6h, 12h or 1d (the default).
	SnapshotEvery string `yaml:"snapshot_every,omitempty"`
	// SnapshotAt is the time of day (HH:MM) of the first snapshot of each
	// day; empty is 02:30.
	SnapshotAt string `yaml:"snapshot_at,omitempty"`
	// SnapshotTimeZone is the IANA time zone of SnapshotAt; empty is UTC.
	SnapshotTimeZone string `yaml:"snapshot_timezone,omitempty"`
	// SnapshotKeep is how many snapshots OpenSearch keeps before it deletes
	// the oldest; 0 is 14.
	SnapshotKeep int `yaml:"snapshot_keep,omitempty"`
}

// SnapshotSettings returns the backup.* settings for internal/snapshots.
func (c *Config) SnapshotSettings() snapshots.Settings {
	b := c.Backup
	return snapshots.Settings{On: b.Snapshots, Repository: b.SnapshotRepository, Every: b.SnapshotEvery,
		At: b.SnapshotAt, TimeZone: b.SnapshotTimeZone, Keep: b.SnapshotKeep}
}

// M365 reads Microsoft 365's audit log from the Office 365 Management
// Activity API, as an Entra ID app registration with the API's
// ActivityFeed.Read permission (internal/m365). It is on when the tenant,
// the app and its secret are set.
type M365 struct {
	TenantID     string `yaml:"tenant_id,omitempty"`
	ClientID     string `yaml:"client_id,omitempty"`
	ClientSecret string `yaml:"client_secret,omitempty"`
	// Cloud is the Microsoft cloud the tenant is in: commercial (the
	// default), gcc, gcc_high or dod.
	Cloud string `yaml:"cloud,omitempty"`
}

// Okta reads an Okta organization's System Log from Okta's System Log
// API (internal/okta), as an API service app granted the okta.logs.read
// scope that signs in with its private key, or with an admin's API token.
// It is on when the domain and either the app and its key or the token
// are set.
type Okta struct {
	// Domain is the organization's Okta domain, such as
	// example.okta.com.
	Domain string `yaml:"domain,omitempty"`
	// ClientID is the service app's client ID, and PrivateKey its private
	// key (PEM, or a JWK as Okta's admin console shows it). KeyID is the
	// key's ID (kid), needed when the app has more than one key.
	ClientID   string `yaml:"client_id,omitempty"`
	PrivateKey string `yaml:"private_key,omitempty"`
	KeyID      string `yaml:"key_id,omitempty"`
	// APIToken is an admin's API token, used when no app is set.
	APIToken string `yaml:"api_token,omitempty"`
}

// Vulns configures the CVE lookups of vulnerability scans (the
// Vulnerabilities page keeps its networks in OpenSearch).
type Vulns struct {
	// NVDURL is a mirror of the NVD's CVE API 2.0, in place of
	// https://services.nvd.nist.gov/rest/json/cves/2.0.
	NVDURL string `yaml:"nvd_url,omitempty"`
	// NVDAPIKey is a free NVD API key, which allows faster lookups.
	NVDAPIKey string `yaml:"nvd_api_key,omitempty"`
	// OpenVAS, optional, runs deeper scans on this server for the networks
	// that ask for them: OpenVASAddress is gvmd's Unix socket (such as
	// /run/gvmd/gvmd.sock) or host:port of its TLS port, with a gvmd user
	// and password. OpenVASCAFile verifies a TLS port's certificate.
	OpenVASAddress  string `yaml:"openvas_address,omitempty"`
	OpenVASUsername string `yaml:"openvas_username,omitempty"`
	OpenVASPassword string `yaml:"openvas_password,omitempty"`
	OpenVASCAFile   string `yaml:"openvas_ca_file,omitempty"`
	// KEVURL and EPSSURL are copies of CISA's Known Exploited
	// Vulnerabilities catalog and FIRST's EPSS scores, in place of the
	// public ones: an http(s) address, or for a network with no internet a
	// file on the server that runs the background jobs.
	KEVURL  string `yaml:"kev_url,omitempty"`
	EPSSURL string `yaml:"epss_url,omitempty"`
	// OSVURL is a copy of OSV.dev's bulk downloads (<release>/all.zip), in
	// place of https://osv-vulnerabilities.storage.googleapis.com, which
	// osquery hosts' installed packages are checked against: an http(s)
	// address, a folder on the server that runs the background jobs, or
	// off.
	OSVURL string `yaml:"osv_url,omitempty"`
}

// Intel configures threat intel feeds. Nothing is downloaded until a
// feed is listed here or added on the Threat intel page.
type Intel struct {
	Feeds []IntelFeed `yaml:"feeds"`
	// FeedsFile keeps the feeds added on the Threat intel page. Default:
	// intel_feeds.yaml in lookups.dir. A relative path is relative to the
	// folder this config file is in.
	FeedsFile string `yaml:"feeds_file,omitempty"`
	// AllowLoopbackFeeds lets feeds download from this machine (127.0.0.1
	// or ::1), for a feed server on the same host. Off by default.
	AllowLoopbackFeeds bool `yaml:"allow_loopback_feeds,omitempty"`
}

// IntelFeed is one feed the server downloads on a schedule. Feeds added on
// the Threat intel page use the same settings and rules.
type IntelFeed = intel.FeedSpec

// ParseFeedDuration parses 30m, 12h, 7d or 2w.
func ParseFeedDuration(s string) (time.Duration, error) { return intel.ParseDuration(s) }

func (in *Intel) problems() []string {
	var p []string
	seen := map[string]bool{}
	for i := range in.Feeds {
		f := &in.Feeds[i]
		f.Defaults()
		at := fmt.Sprintf("intel.feeds[%d]", i)
		if f.Name != "" {
			at = fmt.Sprintf("intel.feeds[%d] (%s)", i, f.Name)
		}
		if seen[f.Name] && f.Name != "" {
			p = append(p, at+": name is used by another feed")
		}
		seen[f.Name] = true
		for _, pr := range f.Problems(true) {
			p = append(p, at+": "+pr.Msg)
		}
	}
	return p
}

// IntelFeedsFile returns the file that keeps the feeds added on the
// Threat intel page.
func (c *Config) IntelFeedsFile() string {
	if c.Intel.FeedsFile != "" {
		return c.resolve(c.Intel.FeedsFile)
	}
	return filepath.Join(c.LookupsDir(), "intel_feeds.yaml")
}

// Notify configures notifications. The channels and rules are set on the
// Notifications page, which keeps them in File.
type Notify struct {
	// File keeps the channels and rules set on the Notifications page,
	// with their webhook addresses, keys and passwords encrypted. Default:
	// notifications.yaml in lookups.dir. A relative path is relative to
	// the folder this config file is in.
	File string `yaml:"file,omitempty"`
}

// NotifyFile returns the file that keeps the notification channels and
// rules set on the Notifications page.
func (c *Config) NotifyFile() string {
	if c.Notify.File != "" {
		return c.resolve(c.Notify.File)
	}
	return filepath.Join(c.LookupsDir(), "notifications.yaml")
}

// Response sets where response actions are kept and which programs they
// may run (see docs/response-actions.md).
type Response struct {
	// File keeps the actions set up on the Response actions page.
	// Default: response.yaml in lookups.dir. A relative path is relative
	// to the folder this config file is in.
	File string `yaml:"file,omitempty"`
	// ScriptsDir is the only folder script actions may run programs from.
	// Default: scripts in the state folder. Only this file or
	// SIGNALITH_RESPONSE_SCRIPTS_DIR can set it, never a page: it decides
	// which programs Signalith may run.
	ScriptsDir string `yaml:"scripts_dir,omitempty"`
}

// ResponseFile returns the file that keeps the actions set up on the
// Response actions page.
func (c *Config) ResponseFile() string {
	if c.Response.File != "" {
		return c.resolve(c.Response.File)
	}
	return filepath.Join(c.LookupsDir(), "response.yaml")
}

// Playbooks sets where the playbooks set on the Playbooks page are kept
// (see docs/playbooks.md).
type Playbooks struct {
	// File keeps the playbooks. Default: playbooks.yaml in lookups.dir. A
	// relative path is relative to the folder this config file is in.
	File string `yaml:"file,omitempty"`
}

// PlaybooksFile returns the file that keeps the playbooks set on the
// Playbooks page.
func (c *Config) PlaybooksFile() string {
	if c.Playbooks.File != "" {
		return c.resolve(c.Playbooks.File)
	}
	return filepath.Join(c.LookupsDir(), "playbooks.yaml")
}

// Ticketing sets where the Jira and ServiceNow connections set on the
// Ticketing page are kept (see docs/ticketing.md).
type Ticketing struct {
	// File keeps the connections, with their tokens and passwords
	// encrypted. Default: tickets.yaml in lookups.dir. A relative path is
	// relative to the folder this config file is in.
	File string `yaml:"file,omitempty"`
}

// TicketingFile returns the file that keeps the ticketing connections
// set on the Ticketing page.
func (c *Config) TicketingFile() string {
	if c.Ticketing.File != "" {
		return c.resolve(c.Ticketing.File)
	}
	return filepath.Join(c.LookupsDir(), "tickets.yaml")
}

// ResponseScriptsDir returns the folder script actions run programs from.
func (c *Config) ResponseScriptsDir() string {
	if c.Response.ScriptsDir != "" {
		return c.resolve(c.Response.ScriptsDir)
	}
	return filepath.Join(c.StateDir(), "scripts")
}

// LookupsDir returns the absolute lookups folder.
func (c *Config) LookupsDir() string { return c.resolve(c.Lookups.Dir) }

// GeoIPDir is where the search command iplocation finds its GeoIP
// database, a .mmdb file an admin puts there.
func (c *Config) GeoIPDir() string { return filepath.Join(c.LookupsDir(), "geoip") }

// TLSDir is where Signalith keeps its own certificate authority and HTTPS
// certificate (server.tls.mode auto).
func (c *Config) TLSDir() string { return filepath.Join(c.StateDir(), "tls") }

// TLSFiles returns server.tls_cert and tls_key, with relative paths made
// relative to the folder this config file is in.
func (c *Config) TLSFiles() (cert, key string) {
	return c.resolve(c.Server.TLSCert), c.resolve(c.Server.TLSKey)
}

func (c *Config) resolve(d string) string {
	if d == "" || filepath.IsAbs(d) || c.path == "" {
		return d
	}
	return filepath.Join(filepath.Dir(c.path), d)
}

// DetectionsDir returns the absolute detections folder.
func (c *Config) DetectionsDir() string { return c.resolve(c.Detections.Dir) }

// DashboardsDir returns the absolute dashboards folder.
func (c *Config) DashboardsDir() string { return c.resolve(c.Dashboards.Dir) }

// StaleAfter returns dashboards.stale_after as a duration (2h if unset or
// invalid; Validate reports invalid values).
func (c *Config) StaleAfter() time.Duration {
	if d, err := detect.ParseDuration(c.Dashboards.StaleAfter); err == nil && d > 0 {
		return d
	}
	return 2 * time.Hour
}

// RequireDispositionOn reports whether resolving a finding from the
// queue needs a disposition: on unless turned off.
func (d Detections) RequireDispositionOn() bool {
	return d.RequireDisposition == nil || *d.RequireDisposition
}

// FindingSLA is the targets for findings: per urgency, how soon a person
// should first pick one up and how soon it should be resolved, such as
// 15m and 4h. Empty means the default; "0" means no target.
type FindingSLA struct {
	CriticalRespond string `yaml:"critical_respond,omitempty"`
	CriticalResolve string `yaml:"critical_resolve,omitempty"`
	HighRespond     string `yaml:"high_respond,omitempty"`
	HighResolve     string `yaml:"high_resolve,omitempty"`
	MediumRespond   string `yaml:"medium_respond,omitempty"`
	MediumResolve   string `yaml:"medium_resolve,omitempty"`
	LowRespond      string `yaml:"low_respond,omitempty"`
	LowResolve      string `yaml:"low_resolve,omitempty"`
}

// MaxSLATarget is the longest due time a finding can have.
const MaxSLATarget = 90 * 24 * time.Hour

// slaTargets lists the targets with their keys, urgency and kind.
func (s *FindingSLA) slaTargets() []struct {
	key, urgency string
	resolve      bool
	v            string
} {
	return []struct {
		key, urgency string
		resolve      bool
		v            string
	}{
		{"critical_respond", "critical", false, s.CriticalRespond}, {"critical_resolve", "critical", true, s.CriticalResolve},
		{"high_respond", "high", false, s.HighRespond}, {"high_resolve", "high", true, s.HighResolve},
		{"medium_respond", "medium", false, s.MediumRespond}, {"medium_resolve", "medium", true, s.MediumResolve},
		{"low_respond", "low", false, s.LowRespond}, {"low_resolve", "low", true, s.LowResolve},
	}
}

// FindingSLA returns the targets in use: each one set, or the default.
func (c *Config) FindingSLA() findings.SLA {
	def := findings.DefaultSLA()
	out := findings.SLA{Respond: map[string]time.Duration{}, Resolve: map[string]time.Duration{}}
	for _, t := range c.Detections.SLA.slaTargets() {
		m, dm := out.Respond, def.Respond
		if t.resolve {
			m, dm = out.Resolve, def.Resolve
		}
		d := dm[t.urgency]
		if v := strings.TrimSpace(t.v); v == "0" {
			d = 0
		} else if v != "" {
			if p, err := detect.ParseDuration(v); err == nil && p > 0 && p <= MaxSLATarget {
				d = p
			}
		}
		if d > 0 {
			m[t.urgency] = d
		}
	}
	return out
}

// DetectionsCatchUp returns detections.catch_up as a duration: 6h when it
// is unset or invalid (Validate reports invalid values), 0 when off.
func (c *Config) DetectionsCatchUp() time.Duration {
	v := strings.TrimSpace(c.Detections.CatchUp)
	if v == "0" {
		return 0
	}
	if d, err := detect.ParseDuration(v); err == nil && d >= 0 && d <= detect.MaxCatchUp {
		return d
	}
	return detect.DefaultCatchUp
}

// DefaultAdminUser is the built-in admin's name on a new install, one
// that is not the first name a password-guessing attack tries.
const DefaultAdminUser = "signalithadmin"

// LegacyAdminUser is the built-in admin's name in a config file that
// names none: installs from before 0.3.1 were made with it, and keep it,
// so an upgrade never changes the name anyone signs in with.
const LegacyAdminUser = "admin"

// KeptLegacyAdmin reports whether a cluster's built-in admin, named
// builtin, kept the name from before 0.3.1 while auth.admin_user is
// configured: a Docker or Kubernetes install that was upgraded, whose
// config now names DefaultAdminUser. The cluster's name is used, as for
// any other difference, but that is expected, not a mistake to warn of.
func KeptLegacyAdmin(builtin, configured string) bool {
	return strings.EqualFold(builtin, LegacyAdminUser) && strings.EqualFold(configured, DefaultAdminUser)
}

// Default returns a config with every default filled in. A new install
// sets auth.admin_user to DefaultAdminUser (signalith init writes it).
func Default() *Config {
	return &Config{
		Server:     Server{Listen: "127.0.0.1:9000"},
		OpenSearch: OpenSearch{URL: "http://127.0.0.1:9200", IndexPrefix: "signalith", Replicas: ReplicasAuto},
		Search:     Search{DefaultEarliest: "-24h", MaxEvents: 10000, SummaryDays: 30},
		Retention:  Retention{Days: 90},
		Auth:       Auth{AdminUser: LegacyAdminUser},
		Detections: Detections{Dir: "detections", Scheduler: true, MaxFindingsPerRun: 100, CatchUp: "6h"},
		Lookups:    Lookups{Dir: "lookups"},
		Dashboards: Dashboards{Dir: "dashboards", StaleAfter: "2h"},
	}
}

// DefaultFor returns Default for a config file at path that is not there
// yet: its folders resolve next to path, as they will once it is written.
func DefaultFor(path string) *Config {
	c := Default()
	c.path = path
	return c
}

// Path returns the file the config was loaded from.
func (c *Config) Path() string { return c.path }

// HasSection reports whether the file the config was loaded from has the
// top-level section, such as "syslog". Settings for one that is missing
// are added at the end of the file; a second "syslog:" would not load.
func (c *Config) HasSection(name string) bool { return c.sections[name] }

// Load reads a config file, applies the settings changed on the Settings
// page, defaults and environment overrides, decrypts the passwords and keys
// stored encrypted, and validates the result. Settings from the page that
// cannot be used never stop Signalith: it starts with signalith.yaml
// alone, and SettingsProblem says why. A password or key that cannot be
// decrypted is left out and reported by Warnings rather than failing (see
// Unreadable and PageUnreadable).
func Load(path string) (*Config, error) {
	return loadWith(path, nil, nil)
}

// LoadSetAside is Load with the settings keys, changed on the Settings
// page, set aside for reason: they are not used, as after MarkRefused,
// whether or not that could be saved.
func LoadSetAside(path string, keys []string, reason string) (*Config, error) {
	now := time.Now()
	return loadWith(path, func(p *PageSettings) { p.refuse(keys, reason, now) }, nil)
}

// SetAsideAlong returns keys and the other settings changed on the
// Settings page that cannot be used once keys are set aside. Setting a
// change aside must not leave the page's settings in a combination that
// does not validate, or the next start would use none of them: setting
// server.tls.mode aside, for one, takes along the certificate files saved
// with it, which the mode in signalith.yaml refuses.
func SetAsideAlong(path string, keys []string) []string {
	return setAsideAlong(path, keys, nil)
}

// SetAsideAlongShared is SetAsideAlong with the shared layer sh: the
// settings taken along may be this server's own, or shared ones.
func SetAsideAlongShared(path string, sh *Shared, keys []string) []string {
	return setAsideAlong(path, keys, sh)
}

func setAsideAlong(path string, keys []string, sh *Shared) []string {
	out := slices.Clone(keys)
	now := time.Now()
	for range len(Registry) {
		layer := sh
		if sh != nil {
			layer = sh.Clone()
			for _, k := range out {
				if e := layer.Server[k]; e != nil && e.Refused == "" {
					e.Refused, e.RefusedAt = "set aside", now.UTC()
				}
				if v, ok := layer.Cluster[k]; ok {
					if _, done := layer.Refused[k]; !done {
						layer.Refused[k] = SharedRefusal{Hash: layer.hash(k, v), Reason: "set aside", At: now.UTC()}
					}
				}
			}
		}
		s, err := loadSaved(path, func(p *PageSettings) { p.refuse(out, "set aside", now) }, layer)
		if err != nil || s.PageErr != nil || s.Problems == nil {
			return out
		}
		more := false
		for _, p := range s.Problems {
			for _, k := range ProblemKeys(p) {
				if kind := s.Config.Source(k).Kind; (kind == FromPage || kind == FromShared) && !slices.Contains(out, k) {
					out, more = append(out, k), true
				}
			}
		}
		if !more {
			return out
		}
	}
	return out
}

func loadWith(path string, adjust func(*PageSettings), sh *Shared) (*Config, error) {
	s, err := loadSaved(path, adjust, sh)
	if err != nil {
		return nil, err
	}
	if s.PageErr == nil && s.Problems == nil {
		return s.Config, nil
	}
	if s.PageErr == nil && len(s.Config.PageKeys()) == 0 {
		// Nothing came from the page: the problems are the file's own.
		return nil, fmt.Errorf("%s: %w", path, &ValidationError{Problems: s.Problems})
	}
	alone := "signalith.yaml alone"
	var c *Config
	if sh == nil {
		c, err = LoadFile(path)
	} else {
		alone = "signalith.yaml and the settings the servers share"
		c, err = loadFileShared(path, sh)
	}
	if err != nil {
		return nil, err
	}
	c.layers.pageFileErr = s.PageErr != nil
	if s.PageErr != nil {
		c.layers.problem = fmt.Sprintf("The settings saved on the Settings page were not used, because %v. Signalith started with %s. Fix the file, or remove it with: signalith settings reset", s.PageErr, alone)
	} else {
		c.layers.problem = "The settings saved on the Settings page were not used, because with them: " + strings.Join(s.Problems, "; ") +
			". Signalith started with " + alone + ". Fix these settings on the Settings page, or remove them with: signalith settings reset"
		for _, p := range s.Problems {
			for _, k := range ProblemKeys(p) {
				if s.Config.Source(k).Kind == FromPage && !slices.Contains(c.layers.problemKeys, k) {
					c.layers.problemKeys = append(c.layers.problemKeys, k)
				}
			}
		}
	}
	return c, nil
}

// LoadWithoutPage is LoadFile for a server that could not start with the
// settings saved on the Settings page; reason says why, and SettingsProblem
// reports it. keys are the settings to blame, when known.
func LoadWithoutPage(path, reason string, keys []string) (*Config, error) {
	c, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	c.layers.problem = "The settings saved on the Settings page were not used, because " + reason +
		". Signalith started with signalith.yaml alone. Fix these settings on the Settings page, or remove them with: signalith settings reset"
	c.layers.problemKeys = keys
	return c, nil
}

// SettingsProblemKeys lists the settings from the Settings page that kept
// Signalith from starting with them, when SettingsProblem is set and it
// is known which.
func (c *Config) SettingsProblemKeys() []string {
	if c.layers == nil || c.layers.problemKeys == nil {
		return []string{}
	}
	return c.layers.problemKeys
}

// SettingsFileProblem reports whether SettingsProblem is that the
// Settings page's file could not be read.
func (c *Config) SettingsFileProblem() bool {
	return c.layers != nil && c.layers.pageFileErr
}

// LoadFile is Load without the settings changed on the Settings page:
// signalith.yaml, defaults and the environment. Commands that write
// signalith.yaml back load it this way, so the page's settings stay in
// their own file.
func LoadFile(path string) (*Config, error) {
	c, err := build(path, nil)
	if err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// LoadUnchecked reads a config file with defaults and environment
// overrides, but neither decrypts nor checks it, and leaves out the
// settings changed on the Settings page: for commands that look at, or
// repair, a file that may not load.
func LoadUnchecked(path string) (*Config, error) {
	return readAndEnv(path)
}

// LoadFileOnly reads signalith.yaml with defaults and the environment,
// like LoadUnchecked, but nothing from the state folder: no password the
// page saved there, and no first-password note. It is for root, which
// should not read files the service owns.
func LoadFileOnly(path string) (*Config, error) {
	return readFileEnv(path, false)
}

// Saved is the configuration as saved, whether or not it is valid:
// signalith.yaml, the settings changed on the Settings page, and the
// environment. The Settings page shows it.
type Saved struct {
	*Config
	// Page is the Settings page's file as read; nil when it cannot be.
	Page *PageSettings
	// Problems lists what is wrong, as Validate words it; nil when valid.
	Problems []string
	// PageErr is set when the page's file cannot be read or used; Config
	// is then without it.
	PageErr error
}

// LoadSaved reads the configuration as saved, valid or not.
func LoadSaved(path string) (*Saved, error) {
	return loadSaved(path, nil, nil)
}

func loadSaved(path string, adjust func(*PageSettings), sh *Shared) (*Saved, error) {
	c, err := readAndEnv(path)
	if err != nil {
		return nil, err
	}
	s := &Saved{}
	page, perr := ReadPageSettings(c.SettingsFile())
	if perr == nil {
		if adjust != nil {
			page = page.Clone()
			adjust(page)
		}
		s.Page = page
	}
	cfg, err := buildWith(path, page, sh)
	var pe *PageFileError
	if errors.As(err, &pe) {
		perr = pe
		cfg, err = buildWith(path, nil, sh)
	}
	if err != nil {
		return nil, err
	}
	s.Config, s.PageErr = cfg, perr
	s.Problems = problemsOf(cfg)
	return s, nil
}

// problemsOf validates c and returns its problems, or nil.
func problemsOf(c *Config) []string {
	err := c.Validate()
	if err == nil {
		return nil
	}
	var ve *ValidationError
	if errors.As(err, &ve) {
		return ve.Problems
	}
	return []string{err.Error()}
}

// build reads signalith.yaml and applies the environment, then the
// settings changed on the page, without validating. A page setting that
// cannot be used is a *PageFileError.
func build(path string, page *PageSettings) (*Config, error) {
	return buildWith(path, page, nil)
}

// buildWith is build with the shared layer sh, when it is not nil (see
// Shared): the shared settings take their values from it and nowhere
// else, this server's own from it in place of the page's file, which then
// holds only the settings needed before OpenSearch can be reached.
func buildWith(path string, page *PageSettings, sh *Shared) (*Config, error) {
	c, err := readAndEnv(path)
	if err != nil {
		return nil, err
	}
	files, err := c.readFiles(path)
	if err != nil {
		return nil, err
	}
	base := files
	if sh != nil {
		// What a file from before HTTPS was the default leaves to its
		// other settings is fixed first, so the shared public address
		// changes only itself, as one saved on the page does.
		if c.Server.TLS == nil {
			c.Server.materializeTLS(files.Server)
		}
		if base, err = c.readFiles(path); err != nil {
			return nil, err
		}
		if base.Server.TLS == nil {
			base.Server.materializeTLS(files.Server)
		}
		base.resetShared()
		base.openSecrets()
		_ = base.Validate()
		c.resetShared()
		c.applyShared(sh)
		page = sh.pageFor(c, page)
	}
	c.layers.base, c.layers.files = base, files
	if !page.Empty() || sh != nil {
		if err := c.applyPage(page, base); err != nil {
			return nil, &PageFileError{Path: c.layers.pageFile, Err: err}
		}
	}
	c.syncEligible()
	// The passwords and keys in signalith.yaml are decrypted once the
	// page's settings are in: one the page replaces is not needed, as one
	// an environment variable replaces is not.
	c.openSecrets()
	return c, nil
}

// readFiles reads signalith.yaml with the environment, decrypted and
// validated, with the master key of c.
func (c *Config) readFiles(path string) (*Config, error) {
	f, err := readAndEnv(path)
	if err != nil {
		return nil, err
	}
	f.keys = c.Keyring()
	f.openSecrets()
	// Validating fills in worked-out values, such as the public address.
	_ = f.Validate()
	return f, nil
}

// readAndEnv reads signalith.yaml with defaults and the environment,
// without decrypting it.
func readAndEnv(path string) (*Config, error) { return readFileEnv(path, true) }

// readFileEnv is readAndEnv, reading the state folder's files only when
// state is true.
func readFileEnv(path string, state bool) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("config file %s not found; create one with: signalith init", path)
		}
		return nil, err
	}
	c, err := decodeFile(path, data)
	if err != nil {
		return nil, err
	}
	c.path = path
	c.fromFile = true
	c.layers = &layers{file: map[string]bool{}, env: map[string]string{}, page: map[string]*PageEntry{}, refused: map[string]*PageEntry{}}
	var top map[string]any
	if yaml.Unmarshal(data, &top) == nil {
		c.sections = make(map[string]bool, len(top))
		for k := range top {
			c.sections[k] = true
		}
		fileKeys(top, "", c.layers.file)
	}
	// Keep the file's own view, before the environment changes anything.
	if c.file, err = decodeFile(path, data); err != nil {
		return nil, err
	}
	c.plain = plainLabels(c.file.secretRefs())
	inURL, warnings := addressPlain(c.file.addressSecrets())
	c.plain, c.addressWarnings = append(c.plain, inURL...), warnings
	if err := c.applyEnv(); err != nil {
		return nil, err
	}
	if state {
		if err := c.applyAdminHashFile(); err != nil {
			return nil, err
		}
	}
	c.syncEligible()
	if state {
		c.readDockerUpgrade()
		c.readFirstPassword()
		c.keepPlainSyslog()
	}
	c.layers.pageFileEnv = strings.TrimSpace(os.Getenv("SIGNALITH_SETTINGS_FILE")) != ""
	c.layers.pageFile = c.SettingsFile()
	if f := fileRead.Load(); f != nil {
		(*f)(c)
	}
	return c, nil
}

var fileRead atomic.Pointer[func(*Config)]

// OnFileRead sets the function told of every config file read, after the
// environment is applied; nil stops it. The command line uses it to leave
// a command's audit line in the state folder of the config the command
// really uses.
func OnFileRead(f func(*Config)) {
	if f == nil {
		fileRead.Store(nil)
		return
	}
	fileRead.Store(&f)
}

// decodeFile decodes signalith.yaml over the defaults.
func decodeFile(path string, data []byte) (*Config, error) {
	c := Default()
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && err.Error() != "EOF" {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// fileKeys records every key set in the file, nested ones as "a.b".
func fileKeys(m map[string]any, prefix string, out map[string]bool) {
	for k, v := range m {
		out[prefix+k] = true
		if sub, ok := v.(map[string]any); ok {
			fileKeys(sub, prefix+k+".", out)
		}
	}
}

// fromEnv notes that an environment variable set a setting.
func (c *Config) fromEnv(key, name string) {
	if c.layers != nil {
		c.layers.env[key] = name
	}
}

// envSecret returns the secret in the environment variable name, or in
// the file named by name_FILE (how Docker and Kubernetes pass secrets),
// without its trailing newline, and which of the two it came from (both,
// joined by " and ", when both are set). An unreadable or empty file is
// an error, and so is setting both, except for SIGNALITH_INGEST_TOKEN,
// where each adds a token.
func envSecret(name string) ([]string, string, error) {
	var out []string
	var from []string
	if v := os.Getenv(name); v != "" {
		out = append(out, v)
		from = append(from, name)
	}
	file := os.Getenv(name + "_FILE")
	if file == "" {
		return out, strings.Join(from, " and "), nil
	}
	if len(out) > 0 && name != "SIGNALITH_INGEST_TOKEN" {
		return nil, "", fmt.Errorf("%s and %s_FILE are both set; set only one of them", name, name)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, "", fmt.Errorf("%s_FILE is set to %s, which cannot be read: %v", name, file, err)
	}
	v := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if strings.TrimSpace(v) == "" {
		return nil, "", fmt.Errorf("%s_FILE is set to %s, which is empty", name, file)
	}
	return append(out, v), strings.Join(append(from, name+"_FILE"), " and "), nil
}

// AdminHashFile is where signalith passwd keeps the built-in admin's
// password hash when signalith.yaml cannot hold it: the password comes
// from SIGNALITH_ADMIN_PASSWORD or SIGNALITH_ADMIN_PASSWORD_FILE (as in
// Docker, where the first password is generated and signalith.yaml is
// read-only). While the file exists it replaces both.
func (c *Config) AdminHashFile() string { return AdminHashFileIn(c.StateDir()) }

// AdminHashFileIn is AdminHashFile for the state folder dir.
func AdminHashFileIn(dir string) string { return filepath.Join(dir, "admin-password-hash") }

// AdminLocalHashFileIn is where signalith passwd -local keeps, in the
// state folder dir of a member of a cluster, the built-in admin's
// password for this server only: while the users are shared, it works
// only while the shared settings cannot be used (OpenSearch down or
// refusing writes), so an admin can always sign in to fix that.
func AdminLocalHashFileIn(dir string) string { return filepath.Join(dir, "admin-password-local") }

// ReadAdminLocalHash returns the password hash in AdminLocalHashFileIn(dir),
// or "" when there is none.
func ReadAdminLocalHash(dir string) (string, error) {
	path := AdminLocalHashFileIn(dir)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	h := strings.TrimSpace(string(b))
	if _, err := bcrypt.Cost([]byte(h)); err != nil {
		return "", fmt.Errorf("%s does not hold a password hash; set it again with signalith passwd -local", path)
	}
	return h, nil
}

// SignInKeyFile is the key that signs the cookie marking a browser as one
// that signed in to an account before, so that guesses at the account's
// password from elsewhere do not keep it out (see auth.Limiter). The
// server makes it on first start.
func (c *Config) SignInKeyFile() string { return filepath.Join(c.StateDir(), "signin.key") }

// AdminPasswordChanged returns AdminHashFile when the built-in admin's
// password comes from it, else "".
func (c *Config) AdminPasswordChanged() string { return c.adminHashFile }

// AdminHashFromFile returns the password hash in AdminHashFile when the
// built-in admin's password comes from it, else "".
func (c *Config) AdminHashFromFile() string {
	if c.adminHashFile == "" {
		return ""
	}
	return c.Auth.AdminPasswordHash
}

// SeenPassword is the built-in admin's password as one source gives it,
// for the servers of a cluster, which apply it when it changes: Seen is
// what is compared (stable across restarts), Hash the hash to apply.
type SeenPassword struct {
	// Source is "yaml" (auth.admin_password_hash in signalith.yaml) or
	// "env" (SIGNALITH_ADMIN_PASSWORD or SIGNALITH_ADMIN_PASSWORD_FILE).
	Source string
	Seen   string
	Hash   string
}

// SeenAdminPassword returns the built-in admin's password as
// signalith.yaml and the environment give it, each that sets it. The
// file signalith passwd writes is not a source: it is only used while
// the shared settings cannot be.
func (c *Config) SeenAdminPassword() []SeenPassword {
	var out []SeenPassword
	if c.layers != nil && c.layers.file["auth.admin_password_hash"] && c.file != nil && c.file.Auth.AdminPasswordHash != "" {
		h := c.file.Auth.AdminPasswordHash
		out = append(out, SeenPassword{Source: "yaml", Seen: "hash:" + h, Hash: h})
	}
	if c.envAdminVersion != "" {
		out = append(out, SeenPassword{Source: "env", Seen: "env:" + c.envAdminVersion, Hash: c.envAdminHash})
	}
	return out
}

// PublicAdminPassword reports whether the built-in admin's password in
// use is change-me-please, the example in an older docker-compose.yml,
// which anyone can look up.
func (c *Config) PublicAdminPassword() bool { return c.publicAdminPassword && c.adminHashFile == "" }

// StateDirFor returns StateDir for the config file at path, reading only
// lookups.dir from it, so it works when the rest of the file does not
// load without the server's environment.
func StateDirFor(path string) string {
	c := Default()
	c.path = path
	if data, err := os.ReadFile(path); err == nil {
		var f struct {
			Lookups Lookups `yaml:"lookups"`
		}
		if yaml.Unmarshal(data, &f) == nil && f.Lookups.Dir != "" {
			c.Lookups.Dir = f.Lookups.Dir
		}
	}
	if v := os.Getenv("SIGNALITH_LOOKUPS_DIR"); v != "" {
		c.Lookups.Dir = v
	}
	return c.StateDir()
}

// applyAdminHashFile uses the password hash in AdminHashFile when there
// is one.
func (c *Config) applyAdminHashFile() error {
	path := c.AdminHashFile()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("the built-in admin's password, as changed with signalith passwd: %w", err)
	}
	h := strings.TrimSpace(string(b))
	if _, err := bcrypt.Cost([]byte(h)); err != nil {
		return fmt.Errorf("%s does not hold a password hash. Set the password again with signalith passwd, "+
			"or delete the file to go back to the password in signalith.yaml or SIGNALITH_ADMIN_PASSWORD(_FILE)", path)
	}
	c.Auth.AdminPasswordHash = h
	c.adminHashFile = path
	return nil
}

// envList splits a comma-separated list from an environment variable,
// leaving out empty entries.
func envList(v string) []string {
	var out []string
	for _, e := range strings.Split(v, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// applyEnv lets secrets come from the environment instead of the file,
// either in the variable itself or in a file it names (the variable's name
// with _FILE added).
func (c *Config) applyEnv() error {
	if v := os.Getenv("SIGNALITH_OPENSEARCH_URL"); v != "" {
		c.OpenSearch.URL = v
		c.fromEnv("opensearch.url", "SIGNALITH_OPENSEARCH_URL")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_OPENSEARCH_URLS")); v != "" {
		c.OpenSearch.URLs = envList(v)
		c.fromEnv("opensearch.urls", "SIGNALITH_OPENSEARCH_URLS")
	}
	if v := os.Getenv("SIGNALITH_OPENSEARCH_USERNAME"); v != "" {
		c.OpenSearch.Username = v
		c.fromEnv("opensearch.username", "SIGNALITH_OPENSEARCH_USERNAME")
	}
	if v, from, err := envSecret("SIGNALITH_OPENSEARCH_PASSWORD"); err != nil {
		return err
	} else if len(v) > 0 {
		c.OpenSearch.Password = v[0]
		c.fromEnv("opensearch.password", from)
	}
	if v := os.Getenv("SIGNALITH_OPENSEARCH_AUDIT_USERNAME"); v != "" {
		c.OpenSearch.AuditUsername = v
		c.fromEnv("opensearch.audit_username", "SIGNALITH_OPENSEARCH_AUDIT_USERNAME")
	}
	if v, from, err := envSecret("SIGNALITH_OPENSEARCH_AUDIT_PASSWORD"); err != nil {
		return err
	} else if len(v) > 0 {
		c.OpenSearch.AuditPassword = v[0]
		c.fromEnv("opensearch.audit_password", from)
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_OPENSEARCH_CRL_FILE")); v != "" {
		c.OpenSearch.CRLFile = v
		c.fromEnv("opensearch.crl_file", "SIGNALITH_OPENSEARCH_CRL_FILE")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_OPENSEARCH_PROXY")); v != "" {
		c.OpenSearch.Proxy = v
		c.fromEnv("opensearch.proxy", "SIGNALITH_OPENSEARCH_PROXY")
	}
	if v := os.Getenv("SIGNALITH_LISTEN"); v != "" {
		c.Server.Listen = v
		c.fromEnv("server.listen", "SIGNALITH_LISTEN")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_AGENT_LISTEN")); v != "" {
		c.Server.AgentListen = v
		c.fromEnv("server.agent_listen", "SIGNALITH_AGENT_LISTEN")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_PUBLIC_URL")); v != "" {
		if _, err := agents.ParseServerURL(v); err != nil {
			return fmt.Errorf("SIGNALITH_PUBLIC_URL %q: %v", v, err)
		}
		c.Server.PublicURL = v
		c.publicURLFromEnv = true
		c.fromEnv("server.public_url", "SIGNALITH_PUBLIC_URL")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_NODE_URL")); v != "" {
		if _, err := agents.ParseServerURL(v); err != nil {
			return fmt.Errorf("SIGNALITH_NODE_URL %q: %v", v, err)
		}
		c.Server.NodeURL = v
		c.fromEnv("server.node_url", "SIGNALITH_NODE_URL")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_LEADER_ELIGIBLE")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("SIGNALITH_LEADER_ELIGIBLE %q must be true or false", v)
		}
		c.Cluster.LeaderEligible, c.Detections.Scheduler = &b, b
		c.fromEnv("cluster.leader_eligible", "SIGNALITH_LEADER_ELIGIBLE")
		c.fromEnv("detections.scheduler", "SIGNALITH_LEADER_ELIGIBLE")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_NODE_NAME")); v != "" {
		c.Cluster.NodeName = v
		c.fromEnv("cluster.node_name", "SIGNALITH_NODE_NAME")
	}
	if v, from, err := envSecret("SIGNALITH_ADMIN_PASSWORD"); err != nil {
		return err
	} else if len(v) > 0 {
		h, err := envPasswordHash(v[0])
		if err != nil {
			return fmt.Errorf("SIGNALITH_ADMIN_PASSWORD: %w", err)
		}
		c.Auth.AdminPasswordHash = h
		c.envAdminHash, c.envAdminVersion = h, envPasswordVersion(v[0])
		c.publicAdminPassword = v[0] == publicAdminPassword
		c.shortAdminPassword = len([]rune(users.NormalizePassword(v[0]))) < users.MinPasswordLength
		c.fromEnv("auth.admin_password_hash", from)
	}
	if v := os.Getenv("SIGNALITH_USERS_FILE"); v != "" {
		c.Auth.UsersFile = v
		c.fromEnv("auth.users_file", "SIGNALITH_USERS_FILE")
	}
	if v, _, err := envSecret("SIGNALITH_LDAP_BIND_PASSWORD"); err != nil {
		return err
	} else if len(v) > 0 {
		c.ldapBindPassword = v[0]
	}
	if v := os.Getenv("SIGNALITH_DETECTIONS_DIR"); v != "" {
		c.Detections.Dir = v
		c.fromEnv("detections.dir", "SIGNALITH_DETECTIONS_DIR")
	}
	if v := os.Getenv("SIGNALITH_LOOKUPS_DIR"); v != "" {
		c.Lookups.Dir = v
		c.fromEnv("lookups.dir", "SIGNALITH_LOOKUPS_DIR")
	}
	if v := os.Getenv("SIGNALITH_DASHBOARDS_DIR"); v != "" {
		c.Dashboards.Dir = v
		c.fromEnv("dashboards.dir", "SIGNALITH_DASHBOARDS_DIR")
	}
	if v := os.Getenv("SIGNALITH_INTEL_FEEDS_FILE"); v != "" {
		c.Intel.FeedsFile = v
		c.fromEnv("intel.feeds_file", "SIGNALITH_INTEL_FEEDS_FILE")
	}
	if v := os.Getenv("SIGNALITH_NOTIFY_FILE"); v != "" {
		c.Notify.File = v
		c.fromEnv("notify.file", "SIGNALITH_NOTIFY_FILE")
	}
	if v := os.Getenv("SIGNALITH_RESPONSE_FILE"); v != "" {
		c.Response.File = v
		c.fromEnv("response.file", "SIGNALITH_RESPONSE_FILE")
	}
	if v := os.Getenv("SIGNALITH_PLAYBOOKS_FILE"); v != "" {
		c.Playbooks.File = v
		c.fromEnv("playbooks.file", "SIGNALITH_PLAYBOOKS_FILE")
	}
	if v := os.Getenv("SIGNALITH_TICKETING_FILE"); v != "" {
		c.Ticketing.File = v
		c.fromEnv("ticketing.file", "SIGNALITH_TICKETING_FILE")
	}
	if v := os.Getenv("SIGNALITH_RESPONSE_SCRIPTS_DIR"); v != "" {
		c.Response.ScriptsDir = v
		c.fromEnv("response.scripts_dir", "SIGNALITH_RESPONSE_SCRIPTS_DIR")
	}
	if v := os.Getenv("SIGNALITH_ARCHIVE_DIR"); v != "" {
		c.Retention.ArchiveDir = v
		c.fromEnv("retention.archive_dir", "SIGNALITH_ARCHIVE_DIR")
	}
	if v, from, err := envSecret("SIGNALITH_ASSISTANT_API_KEY"); err != nil {
		return err
	} else if len(v) > 0 {
		c.Assistant.APIKey = v[0]
		c.fromEnv("assistant.api_key", from)
	}
	if v, from, err := envSecret("SIGNALITH_OIDC_CLIENT_SECRET"); err != nil {
		return err
	} else if len(v) > 0 {
		c.Auth.OIDC.ClientSecret = strings.TrimSpace(v[0])
		c.fromEnv("auth.oidc.client_secret", from)
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_NVD_URL")); v != "" {
		c.Vulns.NVDURL = v
		c.fromEnv("vulns.nvd_url", "SIGNALITH_NVD_URL")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_KEV_URL")); v != "" {
		c.Vulns.KEVURL = v
		c.fromEnv("vulns.kev_url", "SIGNALITH_KEV_URL")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_EPSS_URL")); v != "" {
		c.Vulns.EPSSURL = v
		c.fromEnv("vulns.epss_url", "SIGNALITH_EPSS_URL")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_OSV_URL")); v != "" {
		c.Vulns.OSVURL = v
		c.fromEnv("vulns.osv_url", "SIGNALITH_OSV_URL")
	}
	if v, from, err := envSecret("SIGNALITH_M365_CLIENT_SECRET"); err != nil {
		return err
	} else if len(v) > 0 {
		c.M365.ClientSecret = strings.TrimSpace(v[0])
		c.fromEnv("m365.client_secret", from)
	}
	if v, from, err := envSecret("SIGNALITH_OKTA_PRIVATE_KEY"); err != nil {
		return err
	} else if len(v) > 0 {
		c.Okta.PrivateKey = strings.TrimSpace(v[0])
		c.fromEnv("okta.private_key", from)
	}
	if v, from, err := envSecret("SIGNALITH_OKTA_API_TOKEN"); err != nil {
		return err
	} else if len(v) > 0 {
		c.Okta.APIToken = strings.TrimSpace(v[0])
		c.fromEnv("okta.api_token", from)
	}
	if v, from, err := envSecret("SIGNALITH_NVD_API_KEY"); err != nil {
		return err
	} else if len(v) > 0 {
		c.Vulns.NVDAPIKey = strings.TrimSpace(v[0])
		c.fromEnv("vulns.nvd_api_key", from)
	}
	for _, e := range []struct {
		env, key string
		p        *string
	}{
		{"SIGNALITH_OPENVAS_ADDRESS", "vulns.openvas_address", &c.Vulns.OpenVASAddress},
		{"SIGNALITH_OPENVAS_USERNAME", "vulns.openvas_username", &c.Vulns.OpenVASUsername},
		{"SIGNALITH_OPENVAS_CA_FILE", "vulns.openvas_ca_file", &c.Vulns.OpenVASCAFile},
	} {
		if v := strings.TrimSpace(os.Getenv(e.env)); v != "" {
			*e.p = v
			c.fromEnv(e.key, e.env)
		}
	}
	if v, from, err := envSecret("SIGNALITH_OPENVAS_PASSWORD"); err != nil {
		return err
	} else if len(v) > 0 {
		c.Vulns.OpenVASPassword = v[0]
		c.fromEnv("vulns.openvas_password", from)
	}
	if v, from, err := envSecret("SIGNALITH_INGEST_TOKEN"); err != nil {
		return err
	} else if len(v) > 0 {
		// The file's token comes first, so it is the one the Add data
		// page gives new agents: the variable is how an older token is
		// kept for agents that still use it.
		slices.Reverse(v)
		c.Ingest.Tokens = append(c.Ingest.Tokens, v...)
		c.fromEnv("ingest.tokens", from)
		c.envTokens = nil
		if os.Getenv("SIGNALITH_INGEST_TOKEN_FILE") != "" {
			c.envTokens = append(c.envTokens, "SIGNALITH_INGEST_TOKEN_FILE")
		}
		if os.Getenv("SIGNALITH_INGEST_TOKEN") != "" {
			c.envTokens = append(c.envTokens, "SIGNALITH_INGEST_TOKEN")
		}
	}
	// "off" turns a syslog listener off, since an empty variable is
	// indistinguishable from an unset one.
	if v := os.Getenv("SIGNALITH_SYSLOG_UDP"); v != "" {
		c.Syslog.UDP = offToEmpty(v)
		c.fromEnv("syslog.udp", "SIGNALITH_SYSLOG_UDP")
	}
	if v := os.Getenv("SIGNALITH_SYSLOG_TCP"); v != "" {
		c.Syslog.TCP = offToEmpty(v)
		c.fromEnv("syslog.tcp", "SIGNALITH_SYSLOG_TCP")
	}
	if v := strings.TrimSpace(os.Getenv("SIGNALITH_DEMO_ADMIN_NETWORKS")); v != "" {
		c.Demo.AdminNetworks = envList(v)
		c.fromEnv("demo.admin_networks", "SIGNALITH_DEMO_ADMIN_NETWORKS")
	}
	for _, e := range []struct {
		env, key string
		to       *bool
	}{{"SIGNALITH_PROXY_PROTOCOL", "server.proxy_protocol", &c.Server.ProxyProtocol}, {"SIGNALITH_SYSLOG_PROXY_PROTOCOL", "syslog.proxy_protocol", &c.Syslog.ProxyProtocol},
		{"SIGNALITH_DEMO", "demo.enabled", &c.Demo.Enabled}} {
		if v := strings.TrimSpace(os.Getenv(e.env)); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("%s %q must be true or false", e.env, v)
			}
			*e.to = b
			c.fromEnv(e.key, e.env)
		}
	}
	return nil
}

// AdminPasswordVersion changes when the built-in admin's password does,
// and stays the same while it does not, across restarts too. It is the
// password hash, except for a password from SIGNALITH_ADMIN_PASSWORD(_FILE):
// that is hashed again with a new salt by each process, so its version is
// worked out from the password itself instead. It is never written
// anywhere or shown.
func (c *Config) AdminPasswordVersion() string {
	if c.envAdminVersion != "" && c.Auth.AdminPasswordHash == c.envAdminHash {
		return "env:" + c.envAdminVersion
	}
	return "hash:" + c.Auth.AdminPasswordHash
}

// envPasswordVersion is AdminPasswordVersion for a password from the
// environment: a hash of it made only for this purpose.
func envPasswordVersion(pw string) string {
	sum := sha256.Sum256([]byte("signalith admin password version\x00" + pw))
	return hex.EncodeToString(sum[:])
}

// ConfiguredAdminPassword reports whether hash, a built-in admin password
// hash, is that of the password this config gives: signalith.yaml's hash,
// or the SIGNALITH_ADMIN_PASSWORD(_FILE) this process loaded, which each
// start hashes again with a new salt and so is compared as a password.
// known is false when that cannot be told, as for a signalith.yaml hash
// that differs, or a config this process did not hash.
func (c *Config) ConfiguredAdminPassword(hash string) (match, known bool) {
	if hash != "" && hash == c.Auth.AdminPasswordHash {
		return true, true
	}
	if c.envAdminHash == "" || c.Auth.AdminPasswordHash != c.envAdminHash {
		return false, false
	}
	envHash.Lock()
	pw, h := envHash.password, envHash.hash
	envHash.Unlock()
	if h != c.envAdminHash || pw == "" {
		return false, false
	}
	return users.ComparePassword(hash, pw), true
}

// envHash remembers the hash of SIGNALITH_ADMIN_PASSWORD, which every
// load of the config needs and which is slow to compute on purpose.
var envHash struct {
	sync.Mutex
	password, hash string
}

func envPasswordHash(pw string) (string, error) {
	envHash.Lock()
	defer envHash.Unlock()
	if envHash.hash != "" && envHash.password == pw {
		return envHash.hash, nil
	}
	h, err := HashPassword(pw)
	if err != nil {
		return "", err
	}
	envHash.password, envHash.hash = pw, h
	return h, nil
}

func offToEmpty(v string) string {
	if strings.EqualFold(strings.TrimSpace(v), "off") {
		return ""
	}
	return strings.TrimSpace(v)
}

// ValidationError lists every problem found, not just the first.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "invalid configuration:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// JoinedCluster reports whether this server is a member of a cluster: it
// has a cluster key in its state folder (keys/cluster-*.key), as
// signalith join, an approval and signalith cluster init write it.
func (c *Config) JoinedCluster() bool {
	m, _ := filepath.Glob(filepath.Join(c.StateDir(), "keys", "cluster-*.key"))
	return len(m) > 0
}

// Validate checks the config and fills derived defaults.
func (c *Config) Validate() error {
	var p []string
	if _, port, err := net.SplitHostPort(c.Server.Listen); err != nil {
		p = append(p, fmt.Sprintf("server.listen %q must be host:port, for example 0.0.0.0:9000", c.Server.Listen))
	} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		p = append(p, fmt.Sprintf("server.listen port %q must be 1-65535", port))
	}
	p = append(p, c.agentListenProblems()...)
	p = append(p, c.Demo.problems()...)
	if c.Server.MaxConnections < 0 {
		p = append(p, "server.max_connections cannot be negative (0 uses the default, 10000)")
	}
	if c.Ingest.MaxConcurrent < 0 || c.Ingest.MaxConcurrent > 1024 {
		p = append(p, "ingest.max_concurrent must be 0-1024 (0 uses the default, 32)")
	}
	for i, a := range c.Server.SharedAddresses {
		if _, err := parseAllow(a); err != nil {
			p = append(p, fmt.Sprintf("server.shared_addresses[%d] %q must be an IP address or a CIDR such as 10.0.0.0/24", i, a))
		}
	}
	// Validating again starts from public_url as it was set: empty when
	// it was worked out from the listen address, or the http:// address
	// read as https:// below.
	if c.publicURLDerived {
		c.Server.PublicURL = ""
	} else if c.httpPublicURL != "" && c.Server.PublicURL == httpsForHTTP(c.httpPublicURL) {
		c.Server.PublicURL = c.httpPublicURL
	}
	c.publicURLDerived, c.httpPublicURL = false, ""
	c.Server.proxied = c.Server.legacyHTTP() && strings.HasPrefix(strings.ToLower(c.Server.PublicURL), "https://")
	p = append(p, c.Server.tlsProblems(c.resolve)...)
	if c.Server.PublicURL == "" {
		c.Server.PublicURL, c.publicURLDerived = defaultPublicURL(c.Server), true
	} else if u, err := agents.ParseServerURL(c.Server.PublicURL); err != nil {
		p = append(p, fmt.Sprintf("server.public_url %q: %v", c.Server.PublicURL, err))
	} else if u.Scheme == "http" && c.Server.HTTPS() {
		// Most likely written when Signalith served plain HTTP (in the
		// file, or in SIGNALITH_PUBLIC_URL as older Docker examples show
		// it). The same port serves HTTPS now, so that is the address;
		// Warnings asks for the setting to be changed. With no port it
		// was port 80, which https:// alone would not mean.
		c.httpPublicURL = c.Server.PublicURL
		c.Server.PublicURL = httpsForHTTP(c.Server.PublicURL)
	}
	if c.Server.NodeURL != "" {
		if _, err := agents.ParseServerURL(c.Server.NodeURL); err != nil {
			p = append(p, fmt.Sprintf("server.node_url %q: %v", c.Server.NodeURL, err))
		}
	}
	if n := c.Cluster.Name; utf8.RuneCountInString(n) > 100 || strings.IndexFunc(n, unicode.IsControl) >= 0 {
		p = append(p, "cluster.name must be at most 100 characters, on one line")
	}
	if u := c.Cluster.OpenSearchURL; u != "" {
		if pu, err := url.Parse(u); err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" || pu.User != nil {
			p = append(p, fmt.Sprintf("cluster.opensearch_url %q must be http(s)://host:port, without a username or password", redact.URL(u)))
		}
	}
	if !ValidRole(c.Cluster.Role) {
		p = append(p, fmt.Sprintf("cluster.role %q must be empty (a cluster server) or scanner", c.Cluster.Role))
	}
	if n := c.Cluster.NodeName; n != "" && !ValidNodeName(n) {
		p = append(p, fmt.Sprintf("cluster.node_name %q must be 1 to 63 letters, digits, dots, dashes or underscores, starting with a letter or digit", n))
	}
	c.OpenSearch.moveURLCredentials()
	p = append(p, c.OpenSearch.problems(c.resolve)...)
	if c.OpenSearch.IndexPrefix == "" || strings.ToLower(c.OpenSearch.IndexPrefix) != c.OpenSearch.IndexPrefix || strings.ContainsAny(c.OpenSearch.IndexPrefix, `*?"<>|, /\#`) {
		p = append(p, "opensearch.index_prefix must be lowercase with no spaces or wildcards")
	}
	if err := tenants.ValidConfiguredPrefix(c.OpenSearch.IndexPrefix); err != nil {
		p = append(p, err.Error())
	}
	p = append(p, c.tenantFolderProblems()...)
	if !c.OpenSearch.Replicas.Valid() {
		p = append(p, "opensearch.replicas must be auto or a whole number of 0 or more")
	}
	if c.OpenSearch.Shards < 0 || c.OpenSearch.Shards > MaxShards {
		p = append(p, fmt.Sprintf("opensearch.shards: enter a number from 0 (automatic) to %d", MaxShards))
	}
	if g := c.OpenSearch.RolloverGB; g != 0 && (g < MinRolloverGB || g > MaxRolloverGB) {
		p = append(p, fmt.Sprintf("opensearch.rollover_gb: enter a number of GB from %d to %d, or leave it empty for %d", MinRolloverGB, MaxRolloverGB, DefaultRolloverGB))
	}
	// Up to 100000 is accepted, as before, but searches use at most 10000.
	if c.Search.MaxEvents < 1 || c.Search.MaxEvents > 100000 {
		p = append(p, "search.max_events must be between 1 and 100000")
	}
	if c.Search.SummaryDays < 0 || c.Search.SummaryDays > MaxSummaryDays {
		p = append(p, fmt.Sprintf("search.summary_days must be between 0 (off) and %d", MaxSummaryDays))
	}
	if c.Retention.Days < 0 {
		p = append(p, "retention.days cannot be negative (0 keeps data forever)")
	} else if c.Retention.Days > retention.MaxKeepDays {
		p = append(p, fmt.Sprintf("retention.days must be at most %d (0 keeps data forever)", retention.MaxKeepDays))
	}
	if c.Retention.Interval != "" {
		if d, err := detect.ParseDuration(c.Retention.Interval); err != nil || d < 5*time.Minute || d > 24*time.Hour {
			p = append(p, fmt.Sprintf("retention.interval %q must be a duration from 5m to 24h, for example 1h", c.Retention.Interval))
		}
	}
	p = append(p, c.RetentionPolicies().Problems()...)
	if c.Auth.AdminUser == "" {
		p = append(p, "auth.admin_user is required")
	}
	if c.Auth.AdminPasswordHash == "" {
		// A server that joined a cluster has no built-in admin password
		// of its own: the cluster's users sign in (signalith passwd
		// -local adds a break-glass one).
		if !c.JoinedCluster() {
			p = append(p, "auth.admin_password_hash is empty; run signalith passwd, or set SIGNALITH_ADMIN_PASSWORD")
		}
	} else if _, err := bcrypt.Cost([]byte(c.Auth.AdminPasswordHash)); err != nil {
		p = append(p, "auth.admin_password_hash is not a bcrypt hash; generate one with signalith passwd")
	}
	if c.Auth.SessionTimeout != "" {
		if d, err := detect.ParseDuration(c.Auth.SessionTimeout); err != nil || d < 5*time.Minute {
			p = append(p, fmt.Sprintf("auth.session_timeout %q must be a duration of at least 5m, for example 1h or 30m", c.Auth.SessionTimeout))
		}
	}
	if c.Auth.SessionMaxAge != "" {
		if d, err := detect.ParseDuration(c.Auth.SessionMaxAge); err != nil || d < MinSessionMaxAge || d > MaxSessionMaxAge {
			p = append(p, fmt.Sprintf("auth.session_max_age %q must be a duration from 1h to 30d, for example 24h", c.Auth.SessionMaxAge))
		}
	}
	if c.Auth.TempSignInMaxAge != "" {
		if d, err := detect.ParseDuration(c.Auth.TempSignInMaxAge); err != nil || d < MinTempSignInMaxAge || d > MaxTempSignInMaxAge {
			p = append(p, fmt.Sprintf("auth.temp_password_max_age %q must be a duration from 1h to 30d, for example 24h", c.Auth.TempSignInMaxAge))
		}
	}
	if c.Auth.LDAP != nil {
		if s, err := c.LDAP(); err != nil {
			p = append(p, err.Error())
		} else {
			for _, pr := range s.Problems() {
				msg := pr.Message
				if pr.Field == "bind_password" {
					if c.locked["auth.ldap.bind_password"] {
						// Reported by Warnings; directory sign-in fails
						// without trying an empty password.
						continue
					}
					msg = "set auth.ldap.bind_password, or the SIGNALITH_LDAP_BIND_PASSWORD environment variable"
				}
				p = append(p, "auth.ldap."+pr.Field+": "+msg)
			}
		}
	}
	p = append(p, c.oidcProblems()...)
	p = append(p, c.samlProblems()...)
	p = append(p, c.scimProblems()...)
	p = append(p, c.metricsProblems()...)
	p = append(p, c.noticeProblems()...)
	if c.Detections.Dir == "" {
		p = append(p, "detections.dir is required, for example: detections")
	}
	if c.Lookups.Dir == "" {
		p = append(p, "lookups.dir is required, for example: lookups")
	}
	if c.Dashboards.Dir == "" {
		p = append(p, "dashboards.dir is required, for example: dashboards")
	}
	if c.Dashboards.StaleAfter == "" {
		c.Dashboards.StaleAfter = "2h"
	} else if d, err := detect.ParseDuration(c.Dashboards.StaleAfter); err != nil || d < 5*time.Minute {
		p = append(p, fmt.Sprintf("dashboards.stale_after %q must be a duration of at least 5m, for example 2h or 1d", c.Dashboards.StaleAfter))
	}
	switch c.Assistant.Provider {
	case "":
	case "anthropic":
		// A key that cannot be decrypted is reported by Warnings instead.
		if c.Assistant.APIKey == "" && !c.locked["assistant.api_key"] && c.pageLocked["assistant.api_key"] == "" {
			p = append(p, "assistant.api_key is required for anthropic; set it or SIGNALITH_ASSISTANT_API_KEY")
		}
	case "openai":
		if c.Assistant.Model == "" {
			p = append(p, "assistant.model is required for openai, for example gpt-4.1 or, with Ollama, llama3.1")
		}
	default:
		p = append(p, fmt.Sprintf("assistant.provider %q must be anthropic, openai or empty (off)", c.Assistant.Provider))
	}
	if c.Assistant.URL != "" {
		if u, err := url.Parse(c.Assistant.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			p = append(p, fmt.Sprintf("assistant.url %q must be http(s)://host[:port][/path]", redact.URL(c.Assistant.URL)))
		} else if err := assistant.CheckURL(c.Assistant.URL); err != nil {
			p = append(p, fmt.Sprintf("assistant.url %q: %v", redact.URL(c.Assistant.URL), err))
		}
	}
	if _, ok := m365Clouds[c.M365.Cloud]; !ok && c.M365.Cloud != "" {
		p = append(p, fmt.Sprintf("m365.cloud %q must be commercial, gcc, gcc_high or dod", c.M365.Cloud))
	}
	for _, f := range []struct{ key, what, v string }{{"m365.tenant_id", "tenant ID", c.M365.TenantID}, {"m365.client_id", "application ID", c.M365.ClientID}} {
		if err := m365ID(f.what)(f.v); err != nil {
			p = append(p, f.key+": "+err.Error())
		}
	}
	for _, f := range []struct {
		key   string
		check func(any) error
		v     string
	}{{"okta.domain", checkOktaDomain, c.Okta.Domain}, {"okta.client_id", checkOktaClientID, c.Okta.ClientID},
		{"okta.key_id", checkOktaKeyID, c.Okta.KeyID}, {"okta.private_key", CheckOktaPrivateKey, c.Okta.PrivateKey}} {
		if err := f.check(f.v); err != nil {
			p = append(p, f.key+": "+err.Error())
		}
	}
	if c.Vulns.NVDURL != "" {
		if u, err := url.Parse(c.Vulns.NVDURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			p = append(p, fmt.Sprintf("vulns.nvd_url %q must be http(s)://host[:port][/path]", redact.URL(c.Vulns.NVDURL)))
		}
	}
	for _, f := range []struct{ key, v string }{{"vulns.kev_url", c.Vulns.KEVURL}, {"vulns.epss_url", c.Vulns.EPSSURL}} {
		if err := FeedSource(f.v); err != nil {
			p = append(p, f.key+": "+err.Error())
		}
	}
	if err := OSVSource(c.Vulns.OSVURL); err != nil {
		p = append(p, "vulns.osv_url: "+err.Error())
	}
	p = append(p, c.Intel.problems()...)
	if c.Detections.MaxFindingsPerRun < 1 || c.Detections.MaxFindingsPerRun > 10000 {
		p = append(p, "detections.max_findings_per_run must be between 1 and 10000")
	}
	if c.Detections.SearchBudget < 0 || c.Detections.SearchBudget > detect.MaxSearchBudget {
		p = append(p, fmt.Sprintf("detections.search_budget must be between 0 (automatic) and %d", detect.MaxSearchBudget))
	}
	for _, t := range c.Detections.SLA.slaTargets() {
		if v := strings.TrimSpace(t.v); v != "" && v != "0" {
			if d, err := detect.ParseDuration(v); err != nil || d <= 0 || d > MaxSLATarget {
				p = append(p, fmt.Sprintf("detections.sla.%s %q must be 0 (no target) or a duration up to 90d, for example 4h", t.key, t.v))
			}
		}
	}
	if v := strings.TrimSpace(c.Detections.CatchUp); v != "" && v != "0" {
		if d, err := detect.ParseDuration(v); err != nil || d < 0 || d > detect.MaxCatchUp {
			p = append(p, fmt.Sprintf("detections.catch_up %q must be 0 (off) or a duration up to 168h (7d), for example 6h", c.Detections.CatchUp))
		}
	}
	for _, t := range []struct {
		key, v string
		max    time.Duration
	}{{"assistant.request_timeout", c.Assistant.RequestTimeout, MaxAssistantRequestTimeout},
		{"assistant.investigate_timeout", c.Assistant.InvestigateTimeout, MaxAssistantInvestigateTimeout}} {
		if v := strings.TrimSpace(t.v); v != "" {
			if d, err := detect.ParseDuration(v); err != nil || d < MinAssistantTimeout || d > t.max {
				p = append(p, fmt.Sprintf("%s %q must be a duration from 30s to %s, for example 15m", t.key, t.v, strings.TrimSuffix(t.max.String(), "0m0s")))
			}
		}
	}
	switch c.Detections.ContentUpdates {
	case "", ContentManual, ContentDaily:
	default:
		p = append(p, "detections.content_updates must be manual or daily")
	}
	switch c.Detections.Sync {
	case "", SyncInbox, SyncMirror:
	default:
		p = append(p, "detections.sync must be inbox or mirror")
	}
	if u := c.Detections.ContentURL; u != "" {
		if pu, err := url.Parse(u); err != nil || pu.Scheme != "https" || pu.Host == "" {
			p = append(p, fmt.Sprintf("detections.content_url %q must be https://host/path", redact.URL(u)))
		}
	}
	for i, t := range c.Ingest.Tokens {
		if len(t) < 16 {
			p = append(p, fmt.Sprintf("ingest.tokens[%d] is shorter than 16 characters", i))
		}
	}
	if c.Ingest.MaxEventAge != "" {
		if d, err := detect.ParseDuration(c.Ingest.MaxEventAge); err != nil || d < time.Hour || d > 3650*24*time.Hour {
			p = append(p, fmt.Sprintf("ingest.max_event_age %q must be a duration from 1h to 3650d, for example 7d or 30d (empty: 7 days)", c.Ingest.MaxEventAge))
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.Auth.MFARequired)) {
	case "", "off", "admins", "everyone":
	default:
		p = append(p, fmt.Sprintf("auth.mfa_required %q must be off, admins or everyone (empty: admins)", c.Auth.MFARequired))
	}
	switch strings.ToLower(strings.TrimSpace(c.Ingest.URLQuery)) {
	case "", "keep", "redact", "drop":
	default:
		p = append(p, fmt.Sprintf("ingest.url_query %q must be keep, redact or drop (empty: keep)", c.Ingest.URLQuery))
	}
	p = append(p, c.SnapshotSettings().Problems()...)
	p = append(p, c.Syslog.problems(c.Server)...)
	if len(p) > 0 {
		return &ValidationError{Problems: p}
	}
	return nil
}

// Warnings lists settings that work but put data at risk. validate prints
// them, and the server logs them at startup and shows them on the Health
// page.
func (c *Config) Warnings() []string {
	var w []string
	o := c.OpenSearch
	if o.TLSSkipVerify {
		w = append(w, "opensearch.tls_skip_verify is on, so Signalith does not check OpenSearch's certificate: anyone on the network path "+
			"could read and change events and capture the OpenSearch password. Set opensearch.ca_file to OpenSearch's CA certificate and turn tls_skip_verify off.")
	}
	if u, err := url.Parse(o.URL); err == nil && u.Scheme == "http" && o.AllowInsecureHTTP && (o.Username != "" || o.Password != "") && !isLoopback(u.Hostname()) {
		w = append(w, "opensearch.allow_insecure_http is on, so the OpenSearch username and password cross the network to "+u.Host+" unencrypted. Use an https:// opensearch.url.")
	}
	if u, err := url.Parse(c.AssistantURL()); err == nil && c.Assistant.Provider != "" && assistant.PlainRemote(c.AssistantURL()) {
		if c.Assistant.AllowInsecureHTTP && (assistant.Insecure(c.AssistantURL()) || assistant.PlainName(c.AssistantURL())) {
			w = append(w, "assistant.allow_insecure_http is on, so questions, the events Investigate with AI sends, the AI model's answers and its API key cross the network to "+
				u.Host+" unencrypted, wherever it is, where they can be read or changed. Use an https:// assistant.url.")
		} else if assistant.PlainName(c.AssistantURL()) {
			w = append(w, "assistant.url is plain http to "+u.Host+", so questions, the events Investigate with AI sends, the AI model's answers and any API key "+
				"cross your network unencrypted. Signalith connects to it only while "+u.Hostname()+" resolves to this computer or a private address (checked at each connection); "+
				"if it resolves to a public address, the AI features fail with an error saying so. Use https:// when you can, or, to reach a public address over plain http, "+
				"set assistant.allow_insecure_http: true.")
		} else if !assistant.Insecure(c.AssistantURL()) {
			w = append(w, "assistant.url is plain http to "+u.Host+", so questions, the events Investigate with AI sends, the AI model's answers and any API key "+
				"cross your network unencrypted. Use https:// when you can.")
		} else if c.Assistant.AllowInsecureHTTP {
			w = append(w, "assistant.allow_insecure_http is on, so questions, the events Investigate with AI sends, the AI model's answers and its API key cross the network to "+
				u.Host+" unencrypted, where they can be read or changed. Use an https:// assistant.url.")
		} else {
			w = append(w, "assistant.url is plain http to "+u.Host+", beyond your local network, so the AI features are off: questions, events and the model's answers would cross the network unencrypted, "+
				"and answers changed on the way would become verdicts and queries. Use https://, or, to accept the risk, set assistant.allow_insecure_http: true.")
		}
	}
	if u, err := url.Parse(c.Vulns.NVDURL); err == nil && u.Scheme == "http" && c.Vulns.NVDAPIKey != "" && !isLoopback(u.Hostname()) {
		w = append(w, "vulns.nvd_url is plain http to "+u.Host+", so the NVD API key crosses the network unencrypted. Use https://.")
	}
	if c.Vulns.OpenVASAddress != "" && (c.Vulns.OpenVASUsername == "" || c.Vulns.OpenVASPassword == "") {
		w = append(w, "vulns.openvas_address is set without a user name and password (vulns.openvas_username and vulns.openvas_password, "+
			"or SIGNALITH_OPENVAS_USERNAME and SIGNALITH_OPENVAS_PASSWORD), so OpenVAS cannot be used.")
	}
	if c.PublicAdminPassword() {
		w = append(w, "The built-in admin's password is "+publicAdminPassword+", the example in an older docker-compose.yml, which anyone can look up. "+
			"Remove SIGNALITH_ADMIN_PASSWORD (the Docker quick start now makes a password; from the Signalith folder: "+
			"docker compose -f deploy/docker/docker-compose.yml exec signalith signalith initial-password), or set a new one with signalith passwd.")
	}
	if c.shortAdminPassword && !c.PublicAdminPassword() && c.adminHashFile == "" {
		w = append(w, fmt.Sprintf("SIGNALITH_ADMIN_PASSWORD is shorter than %d characters, the least a new password may have since NIST SP 800-63B-4. "+
			"It still works; set a longer one in SIGNALITH_ADMIN_PASSWORD, or with signalith passwd.", users.MinPasswordLength))
	}
	for _, t := range c.Ingest.Tokens {
		if IsPublicIngestToken(t) {
			w = append(w, "ingest.tokens includes "+t+", the example token in an older docker-compose.yml, which anyone can look up and use to send events. "+
				"Give each agent a new configuration from the Add data page (each gets its own token), then remove "+t+" from ingest.tokens or SIGNALITH_INGEST_TOKEN.")
		}
	}
	if c.httpPublicURL != "" {
		where, fix := "server.public_url is "+c.httpPublicURL, "Change public_url to "+c.Server.PublicURL+" in signalith.yaml"
		if c.Source("server.public_url").Kind == FromPage {
			fix = "Change it to " + c.Server.PublicURL + " on the Settings page"
		}
		if c.publicURLFromEnv {
			where, fix = "SIGNALITH_PUBLIC_URL is "+c.httpPublicURL, "Change SIGNALITH_PUBLIC_URL to "+c.Server.PublicURL+" (in docker-compose.yml, or wherever it is set)"
		}
		w = append(w, where+", but Signalith serves HTTPS on that port now, so agents are set up with "+c.Server.PublicURL+". "+
			fix+". If a reverse proxy in front adds HTTPS, use the proxy's https:// address instead.")
	}
	if host, _, err := net.SplitHostPort(c.Server.Listen); err == nil && !c.Server.HTTPS() && !isLoopback(host) && len(c.Server.TrustedProxies) == 0 {
		w = append(w, "HTTPS is off (server.tls.mode: off) and server.listen accepts connections from other machines, so passwords, sessions, "+
			"the ingest token and events cross the network unencrypted unless a reverse proxy in front adds HTTPS. Turn it on with server.tls.mode: auto, "+
			"or list the proxy's address under server.trusted_proxies.")
	}
	if (c.Server.ProxyProtocol || c.Syslog.ProxyProtocol) && len(c.Server.TrustedProxyList()) == 0 {
		w = append(w, "PROXY protocol is on (server.proxy_protocol or syslog.proxy_protocol) but server.trusted_proxies is empty, so no PROXY header is accepted. "+
			"List your load balancer's address under server.trusted_proxies.")
	}
	if len(c.Server.TrustedProxyList()) > 0 && c.Server.ClientAddressHeader() == "" && !c.Server.ProxyProtocol {
		// AUTHRT-02: every request through such a proxy is one shared
		// client, which no per-address sign-in limit holds back.
		w = append(w, "server.trusted_proxies is set but server.client_header is empty, so Signalith does not read the client's address from the proxy: "+
			"everyone who comes through it counts as one shared client, with no per-address limit on sign-in attempts, and the audit log shows the proxy's address. "+
			"If the proxy sets X-Forwarded-For (or Forwarded) itself, choose it under server.client_header.")
	}
	for _, p := range c.Server.TrustedProxyList() {
		if p.Bits() == 0 {
			w = append(w, "server.trusted_proxies includes "+p.String()+", which trusts every address: anyone can then pick the address they are counted and logged under "+
				"(with X-Forwarded-For, Forwarded or a PROXY header). List only your proxies and load balancers.")
			break
		}
	}
	if l := c.layers; l != nil && c.file != nil && l.file["detections.scheduler"] {
		// Both names set in signalith.yaml, or the old one there and the
		// new one in the environment, saying different things.
		if b := c.Base().Cluster.LeaderEligible; b != nil && *b != c.file.Detections.Scheduler {
			w = append(w, fmt.Sprintf("detections.scheduler (%v) in signalith.yaml is the old name of cluster.leader_eligible, which is %v; cluster.leader_eligible is used. Remove detections.scheduler from signalith.yaml.",
				c.file.Detections.Scheduler, *b))
		}
	}
	return append(w, c.secretWarnings()...)
}

// IngestTokenSource says where the i-th of Ingest.Tokens came from:
// signalith.yaml, SIGNALITH_INGEST_TOKEN or SIGNALITH_INGEST_TOKEN_FILE;
// once the servers share them, the files of the server that brought it
// (see Shared.TokenFrom).
// These are the shared agent tokens of older setups and the Docker quick
// start; new agents get their own (see internal/agenttokens).
func (c *Config) IngestTokenSource(i int) string {
	if c.sharedTokenFrom != nil {
		// Shared by the servers, each brought by one of them.
		if i >= 0 && i < len(c.sharedTokenFrom) && c.sharedTokenFrom[i] != "" {
			return c.sharedTokenFrom[i]
		}
		return "the shared settings"
	}
	if fromEnv := i - (len(c.Ingest.Tokens) - len(c.envTokens)); fromEnv >= 0 && fromEnv < len(c.envTokens) {
		return c.envTokens[fromEnv]
	}
	return "signalith.yaml"
}

// Secrets from older example files, which anyone can look up. Warnings
// names them while they are in use.
const publicAdminPassword = "change-me-please"

var publicIngestTokens = []string{"change-this-ingest-token"}

// IsPublicIngestToken reports whether t is the example ingest token from an
// older docker-compose.yml, which anyone can look up. The Add data page
// never hands it to new agents.
func IsPublicIngestToken(t string) bool { return slices.Contains(publicIngestTokens, t) }

// OpenSearchConnection returns the settings Signalith connects to
// OpenSearch with.
func (c *Config) OpenSearchConnection() store.Config {
	ca, cert, key := c.OpenSearchTLSFiles()
	mcert, mkey := c.ManagedOpenSearchFiles()
	return store.Config{
		URL: c.OpenSearch.URL, URLs: strings.Join(c.OpenSearch.URLs, ","), Username: c.OpenSearch.Username, Password: secrets.New("opensearch.password", c.OpenSearch.Password),
		CAFile: ca, CertFile: cert, KeyFile: key, ManagedCertFile: mcert, ManagedKeyFile: mkey,
		TLSSkipVerify: c.OpenSearch.TLSSkipVerify, Proxy: c.OpenSearch.Proxy,
	}
}

// ManagedOpenSearchDir is the folder in the state folder that holds the
// OpenSearch client certificate the cluster issued this server
// (internal/clusterpki), as ManagedOpenSearchFiles names them.
const ManagedOpenSearchDir = "opensearch"

// ManagedOpenSearchFiles returns the OpenSearch client certificate and
// key the cluster issued this server. Signalith presents them instead of
// opensearch.cert_file and key_file whenever they are there and valid
// (store.Config.ManagedCertFile).
func (c *Config) ManagedOpenSearchFiles() (cert, key string) {
	dir := filepath.Join(c.StateDir(), ManagedOpenSearchDir)
	return filepath.Join(dir, "client.pem"), filepath.Join(dir, "client-key.pem")
}

// ManagedOpenSearchAuditFiles returns the audit certificate and key the
// cluster issued this server (CN=signalith-audit-<name>,
// internal/clusterpki), next to ManagedOpenSearchFiles.
func (c *Config) ManagedOpenSearchAuditFiles() (cert, key string) {
	dir := filepath.Join(c.StateDir(), ManagedOpenSearchDir)
	return filepath.Join(dir, "audit.pem"), filepath.Join(dir, "audit-key.pem")
}

// SiblingOpenSearchAuditFiles returns the audit certificate and key
// Signalith's own installs keep next to its client certificate
// (ospki.AuditCertFile, CN=signalith-audit): in opensearch.cert_file's
// folder. "" when opensearch.cert_file is not set.
func (c *Config) SiblingOpenSearchAuditFiles() (cert, key string) {
	_, client, _ := c.OpenSearchTLSFiles()
	if client == "" {
		return "", ""
	}
	dir := filepath.Dir(client)
	return filepath.Join(dir, "opensearch-audit.pem"), filepath.Join(dir, "opensearch-audit-key.pem")
}

// OpenSearchAuditLogin returns opensearch.audit_username and
// audit_password; "" when they are not set.
func (c *Config) OpenSearchAuditLogin() (user string, password secrets.Secret) {
	return c.OpenSearch.AuditUsername, secrets.New("opensearch.audit_password", c.OpenSearch.AuditPassword)
}

// OpenSearchAuditFiles returns opensearch.audit_cert_file and
// audit_key_file, relative to the folder this config file is in; "" when
// they are not set.
func (c *Config) OpenSearchAuditFiles() (cert, key string) {
	return c.resolve(c.OpenSearch.AuditCertFile), c.resolve(c.OpenSearch.AuditKeyFile)
}

// OpenSearchProblems lists what is wrong with the OpenSearch connection
// settings, as Validate words it.
func (c *Config) OpenSearchProblems() []string {
	o := c.OpenSearch
	o.moveURLCredentials()
	return o.problems(c.resolve)
}

// OpenSearchTLSFiles returns opensearch.ca_file, cert_file and key_file,
// with relative paths made relative to the folder this config file is in.
func (c *Config) OpenSearchTLSFiles() (ca, cert, key string) {
	return c.resolve(c.OpenSearch.CAFile), c.resolve(c.OpenSearch.CertFile), c.resolve(c.OpenSearch.KeyFile)
}

// OpenSearchCRLFile returns opensearch.crl_file, relative to the folder
// this config file is in, "" when it is not set.
func (c *Config) OpenSearchCRLFile() string {
	return c.resolve(c.OpenSearch.CRLFile)
}

// ValidNodeName reports whether name can be a server's name: 1 to 63
// letters, digits, dots, dashes or underscores, starting with a letter or
// digit, as a host name would be.
func ValidNodeName(name string) bool {
	if name == "" || len(name) > 63 {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case i > 0 && (r == '.' || r == '-' || r == '_'):
		default:
			return false
		}
	}
	return true
}

// httpsForHTTP is an http:// public_url read as https://, now that the
// same port serves HTTPS: the same host and port, with :80 when it had
// none, which https:// alone would not mean.
func httpsForHTTP(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "80")
	}
	return "https://" + host
}

func defaultPublicURL(s Server) string {
	host, port, err := net.SplitHostPort(s.Listen)
	if err != nil {
		return ""
	}
	scheme := "https"
	if !s.HTTPS() {
		scheme = "http"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
		// The machine's name, if it can go into an agent config as is.
		if h, err := os.Hostname(); err == nil {
			if _, err := agents.ParseServerURL(scheme + "://" + net.JoinHostPort(h, port)); err == nil {
				host = h
			}
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// HashPassword returns a bcrypt hash for the admin password. Users'
// passwords follow the same rules.
func HashPassword(pw string) (string, error) { return users.HashPassword(pw) }

// CheckNewPassword checks a password someone chooses for the built-in
// admin named user, by the rules for users' passwords (see
// users.CheckNewPassword).
func CheckNewPassword(user, pw string) error { return users.CheckNewPassword(user, pw) }

// CheckPassword reports whether user and pw are the built-in admin's. The
// username ignores case, like every other username.
func (c *Config) CheckPassword(user, pw string) bool {
	if !strings.EqualFold(strings.TrimSpace(user), c.Auth.AdminUser) {
		return false
	}
	return users.ComparePassword(c.Auth.AdminPasswordHash, pw)
}

// RandomToken returns a random hex token.
func RandomToken(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Save writes the config with a header comment explaining each section,
// with its passwords and keys encrypted. A config from Load is written as
// its file had it: settings from environment variables are never written
// out, and neither are changes made after loading (use SetSecret or
// SetAdminPasswordHash to change one setting in a file). A config with
// settings from the Settings page is refused, so they stay in their own
// file; load it with LoadFile to change signalith.yaml.
func (c *Config) Save(path string) error {
	if len(c.PageKeys()) > 0 {
		return errors.New("this configuration includes settings from the Settings page; load signalith.yaml with LoadFile to save it")
	}
	src := c
	if c.file != nil {
		src = c.file
	}
	if c.path == "" {
		// The master key goes with the file: a keyring made before the
		// config had a file is made again for its folder.
		c.path, c.keys = path, nil
	}
	var doc yaml.Node
	if err := doc.Encode(src); err != nil {
		return err
	}
	for _, n := range secretNodes(&doc) {
		if !isPlain(n.node.Value, n.envRefs) {
			continue
		}
		sealed, err := c.Keyring().Seal(n.field, n.node.Value)
		if err != nil {
			return err
		}
		n.node.Value, n.node.Style = sealed, 0
	}
	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if comment, ok := sectionComments[root.Content[i].Value]; ok {
			root.Content[i].HeadComment = comment
		}
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	return securefile.WriteFile(path, []byte(header+string(out)))
}

// sectionComments are written just above a section of the saved file.
var sectionComments = map[string]string{
	"syslog": `Syslog from systems that cannot run an agent (firewalls, switches, routers,
appliances, servers). Point them at this server over TLS on port 6514 (it
uses the web UI's certificate). Plain syslog on UDP or TCP port 514 is
unencrypted and can be forged, so it is off unless udp or tcp is set, such
as 0.0.0.0:514 (Add data > Syslog turns it on). An empty address turns
that listener off. allow limits who may send, as IPs or CIDRs such as
10.0.0.0/8; empty allows only private, loopback and link-local senders, and
0.0.0.0/0 and ::/0 allow every sender.`,
}

const header = `# Signalith configuration.
# Run "signalith validate" after editing. Secrets can come from environment
# variables instead of this file: SIGNALITH_OPENSEARCH_PASSWORD,
# SIGNALITH_ADMIN_PASSWORD, SIGNALITH_INGEST_TOKEN, SIGNALITH_ASSISTANT_API_KEY,
# SIGNALITH_NVD_API_KEY, SIGNALITH_LDAP_BIND_PASSWORD, or from files named by the same variables with
# _FILE added (such as SIGNALITH_ADMIN_PASSWORD_FILE). Passwords and keys
# below are encrypted (enc:v1:...) with Signalith's master key; a plain value
# pasted in works too, and "signalith secrets encrypt" encrypts it (see
# docs/encryption.md).
#
# server.listen      address the web page and API bind to (0.0.0.0:9000 for all interfaces)
# server.agent_listen  address agents send to (default: listen's host, port 7779;
#                    "off" serves agents on the web port as before 0.3)
# server.public_url  URL agents use to reach this server (or SIGNALITH_PUBLIC_URL)
# server.tls.mode    auto: HTTPS with a certificate Signalith makes and renews itself
#                    (browsers warn until you trust its CA; see docs/https.md);
#                    files: your own certificate in server.tls_cert and tls_key;
#                    off: plain HTTP, only behind a reverse proxy that adds HTTPS
# server.tls.names   extra host names or IPs for the auto certificate
# server.tls.plaintext_ingest  allow or deny agents sending over plain http://
# server.tls.ca_scope  standard or strict: how far Signalith's own certificate
#                    authority reaches when one is made (see docs/https.md)
# server.tls.min_version  1.2 (default) or 1.3: the oldest TLS version the web
#                    port, agent port and syslog over TLS accept; only TLS 1.3
#                    has post-quantum key exchange (see docs/post-quantum.md)
# server.trusted_proxies  IPs or CIDRs of reverse proxies whose X-Forwarded-Proto
#                    header is believed
# server.client_header  x-forwarded-for or forwarded: the header those proxies
#                    write each person's address into, for the sign-in limits and
#                    the log; empty counts everyone behind them as one shared address
# server.max_connections  open connections allowed at once (default 10000), on the
#                    web port and again on the agent port; one client may hold a
#                    tenth of them
# server.shared_addresses  IPs or CIDRs of a proxy, load balancer or NAT that many
#                    clients reach Signalith through; not limited as one client,
#                    and wrong passwords from them never lock the address
# auth.admin_user    the built-in admin, a break-glass account; add other users on the Users page
# auth.session_timeout  sign the web UI out after this long idle (default 1h)
# auth.session_max_age  sign the web UI out this long after sign-in, even when kept
#                    signed in (default 24h; 1h to 30d)
# auth.temp_password_max_age  how long a temporary password from an admin works
#                    before it must be changed (default 24h; 1h to 30d)
# auth.keep_signed_in  true offers "Keep me signed in", which keeps users who are
#                    not admins signed in while idle, up to session_max_age
#                    (default false: every session signs out after session_timeout)
# auth.mfa_required     who must use two-step sign-in: off, admins or everyone
#                    (default admins; only off turns it off)
# auth.users_file    where Users page accounts are kept (default users.json in lookups.dir)
# auth.ldap          optional LDAP / Active Directory sign-in; usually set up on the Users
#                    page instead (see docs/users.md)
# opensearch.*       where events are stored; for https with a private CA set
#                    ca_file (cert_file and key_file for certificate sign-in)
# search.*           default time range and result limits
# retention.days     days of events to keep (0 = forever) until a default is saved on the
#                    Data retention page; per-category policies, the disk guard and
#                    archiving are set there too (or here: see docs/retention.md)
# ingest.tokens      shared agent tokens from older setups (legacy); new agents get their
#                    own token on the Add data page, so most installs need none
# ingest.max_event_age  events older than this (default 7d) are filed under the time
#                    they arrived, with their own time in device_time
# syslog.tls         syslog over TLS, e.g. 0.0.0.0:6514; uses the web UI's certificate
# syslog.udp, .tcp   plain, unencrypted syslog for devices that cannot use TLS, e.g.
#                    0.0.0.0:514 (empty = off, the default for a new install;
#                    SIGNALITH_SYSLOG_UDP / _TCP override, "off" turns off)
# syslog.allow       sender IPs or CIDRs allowed to send syslog (empty = private,
#                    loopback and link-local senders only; 0.0.0.0/0 = every sender)
# syslog.public_port port devices send to, if forwarded to another (Docker: 514 -> 5514)
# syslog.spool_mb    most disk space, in MB, for syslog events kept while OpenSearch
#                    refuses them for now (default 1024); when full, the oldest are dropped
# detections.dir     folder for custom detections (relative to this file)
# cluster.leader_eligible  lets this server run detections, threat intel downloads,
#                    notifications and retention (default true; SIGNALITH_LEADER_ELIGIBLE);
#                    servers that share one OpenSearch take turns.
#                    detections.scheduler is its older name
# detections.catch_up  how far back detection runs missed while no server ran them
#                    are made up (default 6h, at most 7d; 0 = off)
# lookups.dir        folder for assets.csv and identities.csv (relative to this file)
# dashboards.dir     folder for custom dashboards, one YAML file each (relative to this file)
# dashboards.stale_after  how long a host can go quiet before the posture dashboard flags it
# assistant.*        optional AI model for "Ask in English" (provider: anthropic or openai);
#                    off by default, and only the question and field names are sent
# intel.feeds        threat intel feeds to download (none by default). The easiest way
#                    is the Threat intel page (Add feed), which keeps its feeds in
#                    lookups.dir/intel_feeds.yaml (intel.feeds_file). Or list them here:
#                      - name: feodo-tracker
#                        url: https://feodotracker.abuse.ch/downloads/ipblocklist.txt
#                    format: lines, csv (with column:), stix or auto; see docs/threat-intel.md
# vulns.nvd_api_key  optional free NVD API key for faster CVE lookups on the
#                    Vulnerabilities page (SIGNALITH_NVD_API_KEY); see docs/vulnerabilities.md
# vulns.kev_url, vulns.epss_url  copies of CISA's KEV catalog and FIRST's EPSS
#                    scores (an address, or a file for a network with no internet);
#                    empty uses the public ones; see docs/vulnerabilities.md
# vulns.osv_url      a copy of OSV.dev's distribution advisories (an address, a
#                    folder for a network with no internet, or off), which installed
#                    packages on osquery hosts are checked against; see docs/vulnerabilities.md
# m365.tenant_id, m365.client_id, m365.client_secret  read Microsoft 365's audit
#                    log with an Entra ID app (SIGNALITH_M365_CLIENT_SECRET); m365.cloud
#                    is commercial, gcc, gcc_high or dod; see docs/microsoft-365.md
# okta.domain, okta.client_id, okta.private_key, okta.key_id  read Okta's System
#                    Log with an API service app (SIGNALITH_OKTA_PRIVATE_KEY_FILE);
#                    or okta.api_token, an admin's API token
#                    (SIGNALITH_OKTA_API_TOKEN); see docs/okta.md
# notify.file        where the Notifications page keeps its channels and rules
#                    (default notifications.yaml in lookups.dir); see docs/notifications.md
# response.file      where the Response actions page keeps its actions (default
#                    lookups.dir/response.yaml; SIGNALITH_RESPONSE_FILE overrides it)
# response.scripts_dir  the only folder script actions may run programs from
#                    (default: scripts in the state folder; only this file or
#                    SIGNALITH_RESPONSE_SCRIPTS_DIR can set it)
# playbooks.file     where the Playbooks page keeps its playbooks (default
#                    lookups.dir/playbooks.yaml; SIGNALITH_PLAYBOOKS_FILE overrides it)
# ticketing.file     where the Ticketing page keeps its Jira and ServiceNow connections
#                    (default lookups.dir/tickets.yaml; SIGNALITH_TICKETING_FILE
#                    overrides it); see docs/ticketing.md
# cluster.node_name  this server's name on the Servers page (default: this computer's
#                    name; SIGNALITH_NODE_NAME overrides it)
# server.node_url    the address other Signalith servers reach this one at (default:
#                    worked out from server.listen; SIGNALITH_NODE_URL overrides it)
# demo.enabled       a public, read-only demo with the sample data (default false;
#                    SIGNALITH_DEMO); see docs/demo.md before turning it on
# demo.admin_networks  IPs or CIDRs password sign-in still works from in demo mode
#                    (default none; SIGNALITH_DEMO_ADMIN_NETWORKS)

`
