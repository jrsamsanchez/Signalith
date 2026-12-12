// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Package api serves the REST API and the embedded web UI.
package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jrsamsanchez/signalith/internal/agentinv"
	"github.com/jrsamsanchez/signalith/internal/agents"
	"github.com/jrsamsanchez/signalith/internal/agenttokens"
	"github.com/jrsamsanchez/signalith/internal/assets"
	"github.com/jrsamsanchez/signalith/internal/assistant"
	"github.com/jrsamsanchez/signalith/internal/auth"
	"github.com/jrsamsanchez/signalith/internal/baselines"
	"github.com/jrsamsanchez/signalith/internal/casefiles"
	"github.com/jrsamsanchez/signalith/internal/cases"
	"github.com/jrsamsanchez/signalith/internal/casetemplates"
	"github.com/jrsamsanchez/signalith/internal/chatops"
	"github.com/jrsamsanchez/signalith/internal/clientaddr"
	"github.com/jrsamsanchez/signalith/internal/clusterinstall"
	"github.com/jrsamsanchez/signalith/internal/compliance"
	"github.com/jrsamsanchez/signalith/internal/compliancehist"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/content"
	"github.com/jrsamsanchez/signalith/internal/dashboards"
	"github.com/jrsamsanchez/signalith/internal/datamodel"
	"github.com/jrsamsanchez/signalith/internal/detect"
	"github.com/jrsamsanchez/signalith/internal/endpoint"
	"github.com/jrsamsanchez/signalith/internal/exceptionreqs"
	"github.com/jrsamsanchez/signalith/internal/findings"
	"github.com/jrsamsanchez/signalith/internal/findingviews"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/intel"
	"github.com/jrsamsanchez/signalith/internal/keytrust"
	"github.com/jrsamsanchez/signalith/internal/m365"
	"github.com/jrsamsanchez/signalith/internal/notebooks"
	"github.com/jrsamsanchez/signalith/internal/oidc"
	"github.com/jrsamsanchez/signalith/internal/okta"
	"github.com/jrsamsanchez/signalith/internal/onboard"
	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/redact"
	"github.com/jrsamsanchez/signalith/internal/reportkeys"
	"github.com/jrsamsanchez/signalith/internal/respond"
	"github.com/jrsamsanchez/signalith/internal/retention"
	"github.com/jrsamsanchez/signalith/internal/saml"
	"github.com/jrsamsanchez/signalith/internal/sample"
	"github.com/jrsamsanchez/signalith/internal/search"
	"github.com/jrsamsanchez/signalith/internal/sensortune"
	"github.com/jrsamsanchez/signalith/internal/setupguide"
	"github.com/jrsamsanchez/signalith/internal/shared"
	"github.com/jrsamsanchez/signalith/internal/store"
	"github.com/jrsamsanchez/signalith/internal/syslog"
	"github.com/jrsamsanchez/signalith/internal/tenants"
	"github.com/jrsamsanchez/signalith/internal/tlsauto"
	"github.com/jrsamsanchez/signalith/internal/upgradecheck"
	"github.com/jrsamsanchez/signalith/internal/users"
)

// Backend is what the API needs from OpenSearch beyond searching.
type Backend interface {
	Health(ctx context.Context) (string, error)
	Mapping(ctx context.Context, pattern string) (map[string]string, error)
}

// writeBlocker is a Backend that can say what keeps OpenSearch from
// writing (store.Client.WriteBlocks).
type writeBlocker interface {
	WriteBlocks(ctx context.Context) ([]string, error)
}

// Server wires the API together.
type Server struct {
	Config   *config.Config
	Engine   *search.Engine
	Pipeline *ingest.Pipeline
	Backend  Backend
	// Detections, Scheduler and Findings enable detections and the
	// findings queue; when nil those endpoints return 503.
	Detections *detect.Library
	Scheduler  *detect.Scheduler
	// SpreadScheduler runs the detection buckets assigned to this server
	// when detections are spread over servers; nil when they cannot be.
	SpreadScheduler *detect.Scheduler
	// DetectionSpread returns how each tenant's detections are spread over
	// the servers, for GET /api/cluster; nil when they cannot be.
	DetectionSpread func(ctx context.Context) []detect.SpreadView
	Findings        findings.Store
	// Assets holds the asset and identity lists; nil disables them.
	Assets *assets.Store
	// Intel holds threat intel indicators and Feeds downloads them; nil
	// Intel disables the threat intel endpoints.
	Intel *intel.Store
	Feeds *intel.Feeds
	// Notify backs the Notifications page; nil disables it.
	Notify *Notify
	// Dashboards holds custom dashboards; nil disables them (the built-in
	// posture dashboard still works).
	Dashboards *dashboards.Store
	// Cases holds investigations; nil disables them.
	Cases cases.Store
	// Notebooks holds hunting notebooks; nil leaves only the starter
	// hunts, which can be run but not saved.
	Notebooks notebooks.Store
	// Respond runs response actions; nil disables them.
	Respond *respond.Runner
	// Playbooks backs the Playbooks and Approvals pages; nil disables
	// them.
	Playbooks *Playbooks
	// Chat answers the buttons in Slack and Teams messages; nil disables
	// them.
	Chat *Chat
	// Ticketing backs the Ticketing page and the case page's Tickets
	// panel; nil disables them.
	Ticketing *Ticketing
	// Retention enforces data retention policies; nil disables the Data
	// retention page.
	Retention *retention.Manager
	// Audit backs the Audit page; nil leaves it empty.
	Audit *Audit
	// Endpoints manages the hosts that run osquery (the Endpoints page and
	// osquery's remote API); nil disables them.
	Endpoints *endpoint.Store
	// SensorTuning keeps the Suricata rule tuning network sensors fetch
	// (Settings > Network sensors); nil without OpenSearch.
	SensorTuning *sensortune.Store
	// Vulns backs the Vulnerabilities page (network scans with Nmap); nil
	// disables it.
	Vulns *Vulns
	// Baselines keeps the behavior baselines' settings and what they
	// learned (Settings > Behavior baselines); nil disables the page.
	Baselines *baselines.Store
	// Content installs content pack updates; nil disables them.
	Content *content.Updater
	// Sample loads and removes the one-click sample data; nil disables the
	// sample-data card and its endpoints.
	Sample *sample.Loader
	// SetupGuide keeps each user's answers to the setup guide; nil keeps
	// them in this server's memory.
	SetupGuide setupguide.Store
	// FindingViews keeps each user's saved views of the findings queue;
	// nil keeps them in this server's memory.
	FindingViews findingviews.Store
	// SearchViews keeps each user's saved searches, the same way.
	SearchViews findingviews.Store
	// ExceptionRequests keeps the exceptions analysts propose until an
	// admin decides; nil keeps them in memory.
	ExceptionRequests exceptionreqs.Store
	// CaseTemplates keeps the admins' case templates; nil keeps them in
	// memory.
	CaseTemplates casetemplates.Store
	// ReportSigner returns the key that signs case reports and where it
	// comes from (reportkeys.FromCluster or FromMaster); nil, or an
	// error, exports reports unsigned. ReportKeys keeps the public keys
	// that ever signed one, so a report verifies after its key changed.
	ReportSigner func() (ed25519.PrivateKey, string, error)
	ReportKeys   reportkeys.Registry
	// CaseFiles keeps the files attached to cases; nil refuses files.
	CaseFiles casefiles.Store
	// ComplianceHistory keeps the monthly compliance evidence records;
	// nil keeps none.
	ComplianceHistory compliancehist.Store
	// Snapshots reports how the scheduled OpenSearch snapshots go, for
	// the Health page; nil leaves them out.
	Snapshots BackupStatus
	// Background is the context of work a request starts that runs on
	// after it, such as a sample-data load: it ends when the process stops
	// (not at a restart in place), so that work can stop cleanly and say
	// so. nil is context.Background().
	Background context.Context
	// Assistant is an optional AI model for plain-English questions.
	Assistant *assistant.Client
	// M365Cursors reads how far the Microsoft 365 audit log was read, for
	// the health page; M365Check is the Settings page's test (nil signs
	// in to Microsoft).
	M365Cursors func(ctx context.Context, tenant string) ([]m365.Cursor, error)
	M365Check   func(ctx context.Context, s m365.Settings) (map[string]bool, error)
	// OktaCursor reads how far Okta's System Log was read, for the health
	// page; OktaCheck is the Settings page's test (nil signs in to Okta).
	OktaCursor func(ctx context.Context, domain string) (okta.Cursor, bool, error)
	OktaCheck  func(ctx context.Context, s okta.Settings) (*okta.CheckResult, error)
	UI         fs.FS // web UI files; nil disables the UI
	Log        *slog.Logger
	Version    string

	// Syslog is the syslog receiver, for its stats; nil when it is off.
	Syslog *syslog.Receiver
	// TLS is the HTTPS certificate, for the CA agents and browsers trust;
	// nil when Signalith does not serve HTTPS itself.
	TLS *tlsauto.Manager
	// Runtime overrides what api/health says about the system the server
	// runs on; nil looks it up.
	Runtime *Runtime

	// Sessions and Limiter back the sign-in page; nil uses defaults.
	// SessionStore, when set, keeps the sessions instead of Sessions (in
	// OpenSearch, for every server of a cluster).
	Sessions     *auth.Sessions
	SessionStore SessionStore
	Limiter      *auth.Limiter
	// KnownBrowsers signs the cookie that marks a browser as one that
	// signed in to an account before (see auth.Limiter); nil makes a key
	// kept in memory only.
	KnownBrowsers *auth.BrowserKey
	// Users holds local users and directory users seen at sign-in, and
	// Directory the LDAP or Active Directory sign-in settings. nil keeps
	// them in memory only.
	Users     *users.Store
	Directory *users.Directory
	// OIDC talks to the single sign-on identity provider; nil makes one
	// on first use.
	OIDC *oidc.Client
	// SAMLMeta reads the SAML identity provider's metadata; nil makes one
	// on first use.
	SAMLMeta *saml.Metadata
	// SharedUsers is set when Users, Directory and SessionStore keep the
	// users, the directory settings and the sessions in the shared
	// settings of a cluster; nil keeps them on this server.
	SharedUsers *SharedUsers
	// BuiltinSetHere, when set, hears that the built-in admin's password
	// was changed in this server's own files (SharedUsers nil), so a
	// change that lands while the users move into the shared settings is
	// carried there too.
	BuiltinSetHere func(ctx context.Context)

	// DirectoryRecheck is how often signed-in directory users are looked
	// up again; 0 means every 5 minutes.
	DirectoryRecheck time.Duration

	// Restarter restarts the server with the settings saved on the
	// Settings page; nil means the page cannot restart it. Started is when
	// the process started, for the page's uptime.
	Restarter Restarter
	Started   time.Time
	// Pages keeps the settings saved on the Settings page; nil keeps them
	// in the settings file next to Config (config.PageFile).
	Pages config.PageStore
	// Settings keeps them in the shared settings once the servers of a
	// cluster share their settings; nil, or while it is not Shared, they
	// stay in Pages.
	Settings SettingsStore
	// NodeURLChanged hears of a new server.node_url applied at once, which
	// the heartbeat then carries; nil when there is no heartbeat.
	NodeURLChanged func(*config.Config)
	// Cluster is this server among those that share its OpenSearch: it
	// says which one runs the background jobs. nil means this server runs
	// them when detections.scheduler is on, and lists no servers.
	Cluster Cluster
	// Shared is the shared configuration in OpenSearch; nil on a server
	// that keeps every setting in its own files.
	Shared Shared
	// ConfigToken is how far this server has read the shared settings,
	// for the X-Signalith-Config headers; nil sends none.
	ConfigToken ConfigToken
	// Security runs the Security page's checks and keeps the last
	// report; it carries over a restart in place. nil makes one.
	Security *SecurityChecker
	// Tokens are the agent tokens, shared by every server on the same
	// OpenSearch; nil keeps only the shared tokens of the configuration
	// (ingest.tokens).
	Tokens *agenttokens.Registry
	// Agents counts the agents that send events, for the Endpoints page;
	// nil keeps no list.
	Agents *agentinv.Inventory
	// EventAge follows ingest.max_event_age when a change applies at once:
	// how old an event's own time may be in the pipeline and syslog. nil
	// leaves the age the server started with.
	EventAge EventAge
	// ClusterTLS is the cluster's one certificate authority; nil on a
	// server that is not a member of a cluster.
	ClusterTLS ClusterTLS
	// Parsers keeps and runs the custom parsers admins save on the Add
	// data page; nil keeps them in the state folder, for this API only.
	Parsers *onboard.Registry
	// ComplianceNotes keeps the notes on compliance controls in the
	// shared settings, used while this server takes its content from them;
	// nil, or until then, they stay in the state folder.
	ComplianceNotes compliance.NoteStore
	// Join adds servers to the cluster: join tokens, the public join and
	// approvals (clusterjoin.go); nil on a server without shared settings.
	Join ClusterJoin
	// ClusterServers drains and removes servers and rotates the cluster
	// key; nil on a server that is not a member of a cluster.
	ClusterServers ClusterServers
	// ClusterOSIdentity is OpenSearch's certificate authority the cluster
	// keeps; nil on a server that is not a member of a cluster.
	ClusterOSIdentity ClusterOSIdentity
	// Features says which features that come with a cluster level are on
	// (GET /api/cluster/features), and ClusterLevel the cluster's level;
	// nil on a server without shared settings.
	Features     func() []shared.FeatureState
	ClusterLevel func() int
	// AgentHostKeys reports whether agents may get keys of their own now
	// (every server reads shared.LevelAgentHostKeys); nil is always, for a
	// server without a cluster.
	AgentHostKeys func() bool
	// MonthlyIndices reports whether every server reads monthly event
	// indices (shared.LevelMonthlyIndices), so quiet data models are
	// stored by month; the OpenSearch card's shard projection counts them
	// so. Nil projects every model by day.
	MonthlyIndices func() bool
	// Upgrade judges whether the next server may be upgraded, for the
	// Servers page's checklist (GET /api/cluster/upgrade); nil on a
	// server without a cluster.
	Upgrade func(ctx context.Context) (upgradecheck.Verdict, error)
	// Install hands new servers the install scripts and this server's
	// program; nil turns that off.
	Install *ClusterInstall
	// AgentPrograms are the Signalith Agent programs this server hands to
	// the computers it is installed on; nil looks in the usual folder
	// (clusterinstall.DefaultProgramsDir).
	AgentPrograms     *clusterinstall.Programs
	agentProgramsOnce sync.Once
	// Revocations is the newest signing key revocation list this server
	// has, which agents are handed with the manifest; nil hands none.
	Revocations *keytrust.Store
	// Tenants lists the tenants of a multi-tenant install (see
	// docs/multi-tenant.md); nil has only the default tenant.
	Tenants *tenants.Registry
	// TenantID is the tenant whose data this server holds: "" for the
	// default tenant's server, which also answers the provider's pages
	// and sends each request in another tenant to that tenant's server
	// (TenantRuntime). A tenant's server answers that tenant's requests
	// only.
	TenantID string
	// TenantRuntime runs the servers of the other tenants; nil runs none.
	TenantRuntime TenantRuntime

	authOnce             sync.Once
	ssoOnce              sync.Once
	samlOnce             sync.Once
	samlReplays          saml.Replays // SAML assertions used, until they expire
	samlEntity           atomic.Value // the SAML provider's entity ID, from its metadata
	samlLoading          atomic.Bool  // whether its metadata is being read for samlIssuerOK
	scimRefused          ssoRefusals  // refused SCIM tokens, to limit their audit records
	ssoRefused           ssoRefusals  // failed single sign-ons that name no user, to limit their audit records
	signInFailed         ssoRefusals  // failed password sign-ins, to limit their audit records (access.go)
	codeFailed           ssoRefusals  // wrong two-step codes after a right password, likewise
	ssoReauth            ssoRefusals  // single sign-on sessions the two-step sign-in policy ended, likewise (sso.go)
	joinRefused          ssoRefusals  // refused cluster joins and withdrawals, likewise (clusterjoin.go)
	switchRefused        ssoRefusals  // tenant switches refused for want of the grant, likewise (tenants.go)
	breakGlassStepUsed   atomic.Int64 // the last app code step taken with the break-glass password (mfa.go)
	creds                credCache    // recently checked Basic credentials
	passkeyChallenges    challengeSet // passkey challenges answered on this server
	routes               []route      // every API route and its role, from Handler
	apiMux               http.Handler // the routes of routes, each behind allow
	caseLocks            caseLocks    // one lock per case being changed
	checksMu             sync.Mutex
	dirChecks            map[string]dirCheck // when each directory user was last checked
	dirSlotsOnce         sync.Once
	hashSlotsOnce        sync.Once
	hashSlots            chan struct{}  // limits password hashes at once (hashSlot)
	adminHashSlots       chan struct{}  // the share of them admins setting passwords may take (adminHashSlot)
	hashWait             time.Duration  // for tests: in place of the const hashWait
	dirSlots             chan struct{}  // limits directory connections at once
	background           sync.WaitGroup // directory checks and API token use records still running
	settingsMu           sync.Mutex     // serializes saves on the Settings page
	testMu               sync.Mutex     // one connection test at a time
	aiModels             modelCache     // model lists read from the AI model's service
	sampleJob            sampleJob      // the one running sample-data load or remove
	setupGuideMem        setupguide.Memory
	findingViewsMem      findingviews.Memory
	searchViewsMem       findingviews.Memory
	exceptionRequestsMem exceptionreqs.Memory
	caseTemplatesMem     casetemplates.Memory
	// caseTemplatesMu makes a template save's version check and write one
	// step on this server (WF3-08).
	caseTemplatesMu sync.Mutex
	pageCache       pages // index.html and login.html, rendered

	// refused is when this server last logged the use of each revoked or
	// expired API token (tokenRefused).
	refusedMu sync.Mutex
	refused   map[string]time.Time
	// live holds Config with the settings saved on the Settings page that
	// apply at once, and liveAI the assistant they give.
	live   atomic.Pointer[config.Config]
	liveAI atomic.Pointer[liveModel]
	// followMu keeps a tenant's server following one change at a time.
	followMu sync.Mutex

	// backtests limits detection backtests running at once.
	backtests backtestSlots

	// legacyProxies are reverse proxies believed only because the config
	// predates HTTPS by default (see viaTrustedProxy).
	legacyProxies addrSeen
	secOnce       sync.Once
	sec           *SecurityChecker
	comp          complianceState
	caMu          sync.Mutex // one change of certificate authority at a time
	// localParsers is the parsers' registry of a server started without
	// one (Parsers), made at first use.
	localParsers localParsers
	// badTuning is the hash of the stored rule tuning last refused to
	// sensors (refusedTuning), so it is logged once.
	badTuningMu sync.Mutex
	badTuning   string
	blockedLog  logOnce // blocked osquery hosts that tried to enroll
	firstPW     firstPasswordCheck
	webAgentLog logOnce // agents that send to the web port
	tokensOnce  sync.Once
	tokenRate   tokenRate // agent token creation
	enrollRate  tokenRate // computer keys, per line (see handleAgentEnroll)
	enrollOnce  sync.Once
	sensorCache sensorHealthCache // the Health page's network sensor counts
	chatOnce    sync.Once
	chatSvc     *chatops.Service
	// demoSess keeps the public demo's visitor sessions, and demoLimits
	// how often they start (demo.go).
	demoOnce   sync.Once
	demoSess   *auth.Sessions
	demoLimits tokenRate
	// searchLim holds the limits on the routes that run a user's
	// search (searchlimit.go).
	searchLimitsOnce sync.Once
	searchLim        *searchLimits
	// metricsRate limits scrapes of GET /metrics by address,
	// metricsRefused the log of refused scrape tokens, and metricsSlow
	// keeps what scrapes ask OpenSearch for a little while (metrics.go).
	metricsRate    tokenRate
	metricsRefused ssoRefusals
	metricsSlow    metricsCache
}

// EventAge is what keeps the age of events the server accepts in step
// with the configuration in use.
type EventAge interface {
	// Use works the age out again from c.
	Use(c *config.Config)
}

// liveModel is the assistant after a change on the Settings page; nil
// when it was turned off.
type liveModel struct{ c *assistant.Client }

// conf returns the configuration in use: Config, with the settings saved
// on the Settings page that apply at once.
func (s *Server) conf() *config.Config {
	if c := s.live.Load(); c != nil {
		return c
	}
	return s.Config
}

// Running returns the configuration in use: the one the server started
// with, plus the settings applied at once from the Settings page since.
func (s *Server) Running() *config.Config { return s.conf() }

// model returns the AI assistant in use, or nil when it is off.
func (s *Server) model() *assistant.Client {
	if s.demo() {
		// A public demo never sends anything to an AI model.
		return nil
	}
	if m := s.liveAI.Load(); m != nil {
		return m.c
	}
	return s.Assistant
}

// Handler returns the HTTP handler. Every API route is registered with
// the least role that may use it (see router); the role table is in
// docs/users.md.
func (s *Server) Handler() http.Handler {
	s.sessions()
	s.tokens()
	mux := http.NewServeMux()
	intake := http.NewServeMux()
	s.routeAgentIntake(intake)
	for _, p := range agentRoutes {
		mux.Handle(p, s.webPortAgents(intake))
	}

	api := &router{s: s, mux: http.NewServeMux()}
	api.viewer("GET /api/health", s.handleHealth)
	// Searching and the query tools only read events.
	api.viewer("POST /api/search", s.handleSearch)
	api.viewer("POST /api/explain", s.handleExplain)
	api.viewer("POST /api/build", s.handleBuild)
	api.viewer("POST /api/parse", s.handleParse)
	api.viewer("GET /api/datamodels", s.handleDatamodels)
	api.viewer("GET /api/fields", s.handleFields)
	api.viewer("GET /api/fields/values", s.handleFieldValues)
	api.viewer("GET /api/language", s.handleLanguage)
	// Agent configs hold a placeholder the page fills with a new agent
	// token (POST /api/agent-tokens).
	api.admin("GET /api/agents/config", s.handleAgentConfig)
	api.admin("GET /api/agents/destinations", s.handleAgentDestinations)
	// Adds the address agents or syslog devices send to to the HTTPS
	// certificate.
	api.admin("POST /api/tls/names", s.handleTLSName)
	// The security checks name files, accounts and addresses on the
	// server, and the certificate authority is the server's to change.
	api.admin("GET /api/security", s.handleSecurity)
	api.sensitive("POST /api/security/ca", s.handleSecurityCA)
	s.routeDetections(api)
	s.routeRisk(api)
	s.routeBaselines(api)
	s.routeSummaries(api)
	s.routeLookupTables(api)
	s.routeParsers(api)
	s.routeAsk(api)
	s.routeInvestigate(api)
	s.routeIntel(api)
	s.routeNotify(api)
	s.routeDashboards(api)
	s.routeCases(api)
	s.routeStoryline(api)
	s.routeNotebooks(api)
	s.routeRespond(api)
	s.routePlaybooks(api)
	s.routeChat(mux, api)
	s.routeTicketing(api)
	s.routeUsers(api)
	s.routeSSO(api)
	s.routeSAML(api)
	s.routeRetention(api)
	s.routeAudit(api)
	s.routeRequests(api)
	s.routeSample(api)
	s.routeSetupGuide(api)
	s.routeFindingViews(api)
	s.routeExceptionRequests(api)
	s.routeCaseTasks(api)
	s.routeCaseReport(api)
	s.routeCaseFiles(api)
	s.routeEndpoints(api)
	s.routeVulns(api)
	s.routeVulnLogins(api)
	s.routeCompliance(api)
	s.routeComplianceHistory(api)
	s.routeSettings(api)
	s.routeCluster(api)
	s.routeClusterTLS(api)
	s.routeClusterServers(api)
	s.routeClusterFeatures(api)
	s.routeClusterUpgrade(api)
	s.routeClusterOSIdentity(api)
	s.routeClusterInstall(mux, api)
	s.routeSensor(mux, api)
	s.routeAgentManaged(mux, api)
	s.routeSCIM(mux, api)
	s.routeSensors(api)
	s.routeTokens(api)
	s.routeAgentHosts(api)
	s.routeAPITokens(api)
	s.routeMetrics(mux, api)
	s.routeNotice(api)
	s.routeAgents(api)
	s.routeTenants(api)
	if s.UI != nil {
		api.add(route{Pattern: "GET /", Role: users.Viewer}, revalidate(s.indexPage(staticFiles(s.UI, true))))
		if v := s.buildToken(); v != "" {
			// The same files under /v/<build>/, which pages name.
			api.add(route{Pattern: "GET /v/" + v + "/", Role: users.Viewer},
				versionedFiles(s.Version, true, http.StripPrefix("/v/"+v, staticFiles(s.UI, false))))
		}
	}
	s.routes = api.routes
	s.apiMux = api.mux
	s.routeLogin(mux)
	mux.Handle("/", s.requireUser(s.configToken(false, s.awaitConfig(s.searchGate(api.mux)))))
	return limitBodies(s.securityHeaders(s.configHeaders(s.guardAPI(mux))))
}

// guardAPI makes sure no /api/ route escapes sign-in: a route registered
// straight on the outer mux, rather than with a role on the router, is
// admin-only unless it is one of publicRoutes. In demo mode most of
// publicRoutes are off too.
func (s *Server) guardAPI(mux *http.ServeMux) http.Handler {
	guarded := s.requireUser(s.configToken(false, s.allow(route{Pattern: "(outer mux)", Role: users.Admin, Unclassified: true}, mux)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.demo() {
			// A public demo keeps only signing in and out of the routes
			// that work without signing in (demo.go).
			if _, pattern := mux.Handler(r); demoPublicOff(pattern) {
				writeDemoOff(w)
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if _, pattern := mux.Handler(r); pattern != "" && pattern != "/" && !slices.Contains(publicRoutes, pattern) {
				guarded.ServeHTTP(w, r)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// writeError answers with an error. A failure on the server (5xx) shows
// only a message meant to be shown; see serverErrorBody.
func writeError(w http.ResponseWriter, status int, err error) {
	if status >= 500 {
		writeJSON(w, status, serverErrorBody(w, status, err))
		return
	}
	body := map[string]any{"error": err.Error()}
	var qe *query.Error
	if errors.As(err, &qe) {
		body["error"] = qe.Msg
		body["pos"] = qe.Pos
	}
	writeJSON(w, status, body)
}

// writeSearchError answers a failed search: 400 for a query that cannot
// run as written, 503 (retry shortly) when too many searches are running,
// 429 when the user's own searches hold their share of the slots, and 502
// when OpenSearch failed.
func writeSearchError(w http.ResponseWriter, err error) {
	var qe *search.QueryError
	switch {
	case errors.As(err, &qe):
		writeError(w, http.StatusBadRequest, err)
	case errors.Is(err, search.ErrBusy):
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, err)
	case errors.Is(err, search.ErrUserBusy):
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, err)
	default:
		writeError(w, http.StatusBadGateway, err)
	}
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(v); err != nil {
		return errors.New("request body must be JSON: " + err.Error())
	}
	return nil
}

func decodeJSON(b []byte, v any) error {
	if err := json.Unmarshal(b, v); err != nil {
		return errors.New("request body must be JSON: " + err.Error())
	}
	return nil
}

// ---- ingest ----

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	if t, wait := s.agentTenant(r); wait {
		w.Header().Set("Retry-After", tenantAgentRetry)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tenantAgentWait, "code": "tenant_unavailable"})
		return
	} else if t != nil {
		t.handleIngest(w, r)
		return
	}
	// The client behind a trusted reverse proxy, not the proxy (ING-04).
	from := s.client(r).Addr
	who, ok := s.agentIdentity(w, r)
	if !ok {
		return
	}
	if !purposeFits(ingest.IntakeAgent, who) {
		s.notePurposeRefused(r, ingest.IntakeAgent, who)
		writeJSON(w, http.StatusForbidden, map[string]any{"error": purposeRefused(ingest.IntakeAgent, who), "code": codePurposeMismatch})
		return
	}
	// Only agents that hold a token count: anyone can send a request.
	s.noteName(r)
	s.notePlainAgent(r)
	var res *ingest.Result
	if plaintextIngest(r) {
		// Noted once the batch is in, with the host names in its events:
		// they tell apart agents that share an address.
		defer func() {
			var hosts []string
			if res != nil {
				hosts = res.Hosts
			}
			s.Pipeline.NotePlaintext(from, hosts)
		}()
	}
	// The whole batch is read before a pipeline slot is taken, so a
	// sender that sends slowly holds only its connection and the bytes it
	// has sent, never a slot other agents are waiting for.
	body, release, err := s.readBatch(w, r)
	if err != nil {
		s.batchReadFailed(w, r, err)
		return
	}
	defer release()
	slot, err := s.Pipeline.Admit(r.Context(), ingestQueueWait, "token:"+who.ID)
	if err != nil {
		// 503 makes Fluent Bit retry later instead of dropping data.
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, err)
		return
	}
	defer slot()
	tag := r.Header.Get("X-Signalith-Tag")
	if tag == "" {
		tag = r.URL.Query().Get("tag")
	}
	res, err = s.Pipeline.IngestBody(s.agentOrigin(r, ingest.IntakeAgent, who), tag, body)
	if res != nil {
		s.tokens().Note(who.ID, from.String(), res.Indexed+res.Duplicates)
		// Only a token made for a sensor speaks for a sensor's health:
		// any other agent token could otherwise keep a stopped sensor
		// looking healthy, or add sensors that are not there.
		sensor := res.Sensor
		if who.Legacy || who.Purpose != agenttokens.PurposeSensor {
			sensor = nil
		}
		s.noteAgent(r, ingest.IntakeAgent, tag, who, res.Indexed+res.Duplicates, nil, sensor)
	}
	if err != nil {
		var bad *ingest.BodyError
		if errors.As(err, &bad) {
			writeError(w, bad.Status, bad)
			return
		}
		s.Log.Error("ingest failed", "err", err, "bytes", len(body))
		// 503 makes Fluent Bit retry later instead of dropping data. The
		// details, such as where OpenSearch is, stay in the server log.
		writeError(w, http.StatusServiceUnavailable, errors.New("events could not be stored right now; try again later"))
		return
	}
	if len(res.Errors) > 0 {
		s.Log.Warn("some events were rejected", "rejected", res.Rejected, "temporary", res.Temporary, "first", res.Errors[0].Reason)
	}
	if res.Temporary > 0 {
		// OpenSearch may take these later (its disk is full, or it is too
		// busy): 503 makes Fluent Bit send the batch again instead of
		// dropping it. Events already stored count as duplicates then.
		w.Header().Set("Retry-After", "30")
		writeJSON(w, http.StatusServiceUnavailable, struct {
			Error string `json:"error"`
			*ingest.Result
		}{"some events could not be stored right now; send them again later", res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// Agent batches. The sender has proved who it is, so its batch may arrive
// more slowly than other request bodies, over a slow link: it has
// ingestReadTimeout, and while it keeps arriving (ingestProgressBytes at
// least every ingestProgressWindow) up to ingestMaxReadTime in all. A
// sender that stalls part way is cut off at the deadline. ingestQueueWait
// is how long a batch that has arrived waits for a free pipeline slot
// before the sender is told to retry. They are variables so tests can
// shorten them.
var (
	ingestReadTimeout    = 2 * time.Minute
	ingestMaxReadTime    = 10 * time.Minute
	ingestProgressWindow = 30 * time.Second
	ingestProgressBytes  = int64(16 << 10)
	ingestQueueWait      = 15 * time.Second
)

// ingestReplyTimeout is how long, once a batch has arrived, Signalith has
// to write it and reply: the server's usual write time, counted from then
// rather than from the request headers.
const ingestReplyTimeout = 10 * time.Minute

// readBatch reads an agent's request body within the ingest deadlines
// and the ingest memory budget (see ingest.Pipeline.ReadBody). Call release
// once the batch has been written.
func (s *Server) readBatch(w http.ResponseWriter, r *http.Request) (body []byte, release func(), err error) {
	rc := http.NewResponseController(w)
	in := &batchBody{ReadCloser: r.Body, rc: rc, start: time.Now()}
	in.deadline = in.start.Add(ingestReadTimeout)
	_ = rc.SetReadDeadline(in.deadline)
	body, release, err = s.Pipeline.ReadBody(http.MaxBytesReader(w, in, ingest.MaxBodyBytes), s.agentSender(r), r.ContentLength)
	if err != nil {
		return nil, nil, &batchError{err: err, received: in.n, took: time.Since(in.start)}
	}
	_ = rc.SetWriteDeadline(time.Now().Add(ingestReplyTimeout))
	return body, release, nil
}

// batchError is why an agent's batch could not be read, with how much of
// it had arrived.
type batchError struct {
	err      error
	received int64
	took     time.Duration
}

func (e *batchError) Error() string { return e.err.Error() }
func (e *batchError) Unwrap() error { return e.err }

// batchReadFailed answers a batch that could not be read: 413 when it is
// too large, 408 when it did not arrive in time, and 503 (retry shortly)
// when too many batches are arriving at once.
func (s *Server) batchReadFailed(w http.ResponseWriter, r *http.Request, err error) {
	status, retry, msg := s.batchFailure(r, err)
	if retry != "" {
		w.Header().Set("Retry-After", retry)
	}
	writeError(w, status, msg)
}

// batchFailure is how to answer a batch that could not be read: the
// status, the Retry-After header ("" for none) and the message.
func (s *Server) batchFailure(r *http.Request, err error) (int, string, error) {
	var tooBig *http.MaxBytesError
	var bad *ingest.BodyError
	var be *batchError
	errors.As(err, &be)
	switch {
	case errors.As(err, &tooBig):
		return http.StatusRequestEntityTooLarge, "", fmt.Errorf("the request body is larger than %d MB; send smaller batches", ingest.MaxBodyBytes>>20)
	case errors.As(err, &bad):
		return bad.Status, "", bad
	case errors.Is(err, ingest.ErrBusy), errors.Is(err, ingest.ErrSenderBusy):
		return http.StatusServiceUnavailable, "5", errors.Unwrap(err)
	case errors.Is(err, os.ErrDeadlineExceeded) && be != nil:
		took := be.took.Round(time.Second)
		s.warnSlowBatch("an agent batch took too long to arrive and was refused; the agent will send it again (logged at most once a minute)",
			"client", r.RemoteAddr, "received_bytes", be.received, "took", took.String())
		return http.StatusRequestTimeout, "", fmt.Errorf("the batch took too long to arrive (%d KB in %s). A batch must arrive within %s, "+
			"or within %s while at least %d KB arrives every %s. Send smaller batches (for example a lower Flush in Fluent Bit's [SERVICE] section) or check the network",
			be.received>>10, took, ingestReadTimeout, ingestMaxReadTime, ingestProgressBytes>>10, ingestProgressWindow)
	default:
		return http.StatusBadRequest, "", fmt.Errorf("the request body could not be read: %w", errors.Unwrap(err))
	}
}

var lastSlowBatchWarning atomic.Int64

// warnSlowBatch logs at most once a minute.
// otlpBatchFailure is batchFailure for the OTLP route: a batch that took
// too long to arrive is answered 503 with Retry-After, which OTLP senders
// retry, rather than 408, which the OpenTelemetry Collector takes as
// final and drops the batch (ING-210).
func (s *Server) otlpBatchFailure(r *http.Request, err error) (int, string, error) {
	status, retry, err := s.batchFailure(r, err)
	if status == http.StatusRequestTimeout {
		status, retry = http.StatusServiceUnavailable, "5"
	}
	return status, retry, err
}

func (s *Server) warnSlowBatch(msg string, args ...any) {
	now := time.Now().UnixNano()
	prev := lastSlowBatchWarning.Load()
	if s.Log == nil || (prev != 0 && now-prev < int64(time.Minute)) || !lastSlowBatchWarning.CompareAndSwap(prev, now) {
		return
	}
	s.Log.Warn(msg, args...)
}

// batchBody gives an agent's batch more time while it keeps arriving:
// each ingestProgressBytes received moves the read deadline to at least
// ingestProgressWindow from then, but never past ingestMaxReadTime after
// the batch began.
type batchBody struct {
	io.ReadCloser
	rc              *http.ResponseController
	start, deadline time.Time
	n, sinceMove    int64
}

func (b *batchBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n += int64(n)
	b.sinceMove += int64(n)
	// Not once the body has ended: the deadline is lifted then (see
	// deadlineBody), and one set again would cancel the request when it
	// passed.
	if err == nil && b.sinceMove >= ingestProgressBytes {
		b.sinceMove = 0
		next := time.Now().Add(ingestProgressWindow)
		if last := b.start.Add(ingestMaxReadTime); next.After(last) {
			next = last
		}
		if next.After(b.deadline) {
			b.deadline = next
			_ = b.rc.SetReadDeadline(next)
		}
	}
	return n, err
}

// bearerToken is the token in r's Authorization header. The scheme is
// matched in any case, as HTTP's are ("bearer <token>" too) (ING-212).
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) >= len("Bearer ") && strings.EqualFold(h[:len("Bearer ")], "Bearer ") {
		h = h[len("Bearer "):]
	}
	return strings.TrimSpace(h)
}

// retiredTokenAccepted decides on a batch whose token is not one of this
// server's, and answers it when it is refused.
//
// The Docker quick start used to give every agent the same example token,
// change-this-ingest-token, over plain HTTP. On a Docker quick start
// upgraded from such a version (see config.Config.OldToken), agents still
// sending it over plain HTTP are accepted while agents on plain HTTP are,
// as other agents set up for http:// are, and the Health page lists them
// to update. There, and while Signalith has not yet found out whether the
// quick start was upgraded, it is otherwise refused with 503, which
// Fluent Bit keeps and sends again. Everywhere else, a quick start
// installed new included, it is a wrong token like any other: anyone can
// look it up. A wrong token is refused with 401. Refused agents are noted
// for the Health page.
func (s *Server) retiredTokenAccepted(w http.ResponseWriter, r *http.Request) bool {
	from := clientaddr.Parse(r.RemoteAddr)
	if s.oldTokenAgent(r) {
		if s.conf().OldToken() == config.OldTokenAccepted && plaintextIngest(r) {
			return true
		}
		s.Pipeline.NoteRefused(from, ingest.RefusedOldToken)
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusServiceUnavailable, errors.New("this agent sends the example ingest token from an older docker-compose.yml, "+
			"which this server no longer accepts; the agent keeps its events and sends them again. Get a new configuration for it from the Add data page"))
		return false
	}
	s.Pipeline.NoteRefused(from, ingest.RefusedToken)
	writeError(w, http.StatusUnauthorized, errors.New("missing or invalid agent token"))
	return false
}

// oldTokenAgent reports whether r carries the example ingest token on a
// Docker quick start that may still have agents sending it: one upgraded
// from a version that gave it to them, or one not yet known to be new.
// Such a batch is answered as one from an agent of this server's.
func (s *Server) oldTokenAgent(r *http.Request) bool {
	if !config.IsPublicIngestToken(bearerToken(r)) || !s.inContainer() {
		return false
	}
	return s.conf().OldToken() != config.OldTokenRefused
}

// UseDockerUpgrade puts into use the decision about the example ingest
// token that Signalith made after the server started (see
// config.Config.OldToken): an upgraded Docker quick start then accepts
// its older agents at once.
func (s *Server) UseDockerUpgrade(u *config.DockerUpgrade) {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	s.live.Store(s.conf().WithDockerUpgrade(u))
	s.endOldTokenLocked()
}

// EndOldTokenIfRefused ends the example ingest token for good when the
// server starts with agents on plain HTTP refused (see endOldTokenLocked).
func (s *Server) EndOldTokenIfRefused() {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	s.endOldTokenLocked()
}

// endOldTokenLocked ends the example ingest token for good on a Docker
// quick start upgraded from a version whose agents send it, once agents
// on plain HTTP are refused: it notes when in the state folder, and the
// token is refused from then on, even if they are accepted again. The
// caller holds settingsMu.
func (s *Server) endOldTokenLocked() {
	c := s.conf()
	if c.OldToken() != config.OldTokenAccepted || c.Server.PlaintextIngest() {
		return
	}
	u := *c.DockerUpgrade()
	u.Ended = time.Now().UTC()
	dir := c.StateDir()
	if err := config.WriteDockerUpgrade(dir, &u); err != nil {
		if s.Log != nil {
			s.Log.Error("could not note in the state folder that the example ingest token change-this-ingest-token is refused for good; "+
				"it is refused until Signalith restarts, and after that while agents on plain HTTP are refused", "file", config.DockerUpgradeFileIn(dir), "err", err)
		}
	} else if s.Log != nil {
		s.Log.Info("agents on plain HTTP are refused, so the example ingest token change-this-ingest-token, which the older Docker quick start gave every agent, is refused for good",
			"audit", true, "file", config.DockerUpgradeFileIn(dir))
	}
	s.live.Store(c.WithDockerUpgrade(&u))
}

// ---- search ----

type searchRequest struct {
	Query    string `json:"query"`
	Earliest string `json:"earliest,omitempty"` // time picker; overridden by earliest= in the query
	Latest   string `json:"latest,omitempty"`
	// TimeZone is the viewer's IANA time zone, which @d, timechart days,
	// bin and strftime use; empty is UTC.
	TimeZone string `json:"time_zone,omitempty"`
	// WriteLookups lets the query's outputlookup write, for an admin who
	// ran it on purpose (the Search page's Run); re-runs leave it out.
	WriteLookups bool `json:"write_lookups,omitempty"`
}

func (s *Server) parseRequest(w http.ResponseWriter, r *http.Request) (*query.Query, bool) {
	q, _, ok := s.parseSearchRequest(w, r)
	return q, ok
}

// parseSearchRequest is parseRequest that also returns the request.
func (s *Server) parseSearchRequest(w http.ResponseWriter, r *http.Request) (*query.Query, searchRequest, bool) {
	var req searchRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return nil, req, false
	}
	if strings.TrimSpace(req.Query) == "" {
		req.Query = "*"
	}
	q, err := query.Parse(req.Query)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return nil, req, false
	}
	if q.Earliest == "" {
		q.Earliest = req.Earliest
	}
	if q.Latest == "" {
		q.Latest = req.Latest
	}
	if err := search.ValidTimeZone(req.TimeZone); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return nil, req, false
	}
	q.TimeZone = req.TimeZone
	return q, req, true
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	q, req, ok := s.parseSearchRequest(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if req.WriteLookups && mayWriteLookups(principalOf(r)) {
		ctx = search.WithLookupWriter(ctx, searchLookupWriter{s, r})
	}
	start := time.Now()
	res, err := s.Engine.Execute(ctx, q)
	s.auditSearch(r, "search.run: ran a search", s.searchAuditAttrs(req.Query, q, res, err, time.Since(start))...)
	if err != nil {
		writeSearchError(w, err)
		return
	}
	res.Drill = q.Drilldown()
	writeSearchResult(w, res)
}

func (s *Server) handleExplain(w http.ResponseWriter, r *http.Request) {
	q, ok := s.parseRequest(w, r)
	if !ok {
		return
	}
	plan, err := s.Engine.Compile(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	steps := Explain(q)
	if plan.SampleLimit > 0 {
		steps = append(steps, fmt.Sprintf("The commands after the search run over at most the newest %d matching events (search.max_events). If more match, the results cover only those and are marked Sampled; to count them all, put stats right after the search.", plan.SampleLimit))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"canonical": q.String(),
		"steps":     steps,
		"index":     plan.Index,
		"body":      plan.Body,
	})
}

func (s *Server) handleBuild(w http.ResponseWriter, r *http.Request) {
	var spec query.Spec
	if err := readJSON(r, &spec); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"query": query.Build(spec).String()})
}

func (s *Server) handleParse(w http.ResponseWriter, r *http.Request) {
	var req searchRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	q, err := query.Parse(req.Query)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	spec, ok := query.FromQuery(q)
	writeJSON(w, http.StatusOK, map[string]any{"spec": spec, "builder_ok": ok, "canonical": q.String()})
}

// ---- fields ----

func (s *Server) handleDatamodels(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, datamodel.Models)
}

type fieldInfo struct {
	datamodel.Field
	Indexed bool `json:"indexed"` // seen in stored data
}

func (s *Server) handleFields(w http.ResponseWriter, r *http.Request) {
	dm := r.URL.Query().Get("datamodel")
	pattern, err := s.Engine.IndexPattern(&query.Query{Datamodel: dm})
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	out := map[string]*fieldInfo{}
	var order []string
	for _, f := range datamodel.FieldsFor(dm) {
		out[f.Name] = &fieldInfo{Field: f}
		order = append(order, f.Name)
	}
	if s.Backend != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if mapping, err := s.Backend.Mapping(ctx, pattern); err == nil {
			var extra []string
			for name, typ := range mapping {
				if name == ingest.SampleField {
					continue // internal marker for sample data; see the sample package
				}
				switch name {
				case "@timestamp":
					name = "_time"
				case "message":
					name = "_raw"
				}
				if fi, ok := out[name]; ok {
					fi.Indexed = true
					continue
				}
				t := "string"
				switch typ {
				case "long", "integer", "short", "byte", "double", "float", "half_float", "scaled_float":
					t = "number"
				case "date":
					t = "time"
				case "text":
					t = "text"
				}
				out[name] = &fieldInfo{Field: datamodel.Field{Name: name, Type: t, Description: "Discovered in your data"}, Indexed: true}
				extra = append(extra, name)
			}
			sort.Strings(extra)
			order = append(order, extra...)
		}
	}
	list := make([]*fieldInfo, 0, len(order))
	for _, n := range order {
		list = append(list, out[n])
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleFieldValues(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	field := v.Get("field")
	if field == "" || strings.ContainsAny(field, " |\"()") {
		writeError(w, http.StatusBadRequest, errors.New("field is required"))
		return
	}
	q := &query.Query{
		Datamodel: v.Get("datamodel"),
		Earliest:  v.Get("earliest"),
		Commands:  []query.Command{&query.Top{Limit: 10, Fields: []string{field}}},
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	start := time.Now()
	res, err := s.Engine.Execute(ctx, q)
	s.auditSearch(r, "search.values: listed a field's top values", s.searchAuditAttrs(q.String(), q, res, err, time.Since(start))...)
	if err != nil {
		writeSearchError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res.Rows)
}

func (s *Server) handleLanguage(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"commands":  query.Commands,
		"functions": query.AggFuncs,
		"eval_functions": func() []string {
			names := make([]string, 0, len(query.EvalFuncs))
			for n := range query.EvalFuncs {
				names = append(names, n)
			}
			sort.Strings(names)
			return names
		}(),
		"operators": []string{"=", "!=", "<", "<=", ">", ">=", "IN", "AND", "OR", "NOT"},
	})
}

// ---- agents and health ----

// handleAgentConfig writes a Fluent Bit config. server=<url> replaces
// server.public_url as the address agents send to, for when the configured
// one (often localhost) is not reachable from the hosts being set up.
// When Signalith serves HTTPS, agents send over https and check the
// server with its CA, and the certificate is made to cover the address.
func (s *Server) handleAgentConfig(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	conf := s.conf()
	server := conf.Server.PublicURL
	fieldError := func(err error) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "field": "server"})
	}
	if o := v.Get("server"); o != "" {
		u, err := agents.ParseServerURL(o)
		if err != nil {
			fieldError(err)
			return
		}
		if u.Scheme == "http" && conf.Server.HTTPS() {
			fieldError(fmt.Errorf("this server only accepts agents over HTTPS; use https://%s", u.Host))
			return
		}
		server = o
	}
	otherServer := false
	if to := v.Get("to"); to != "" && v.Get("server") == "" {
		dest, other, err := s.agentDestination(to)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "field": "to"})
			return
		}
		server, otherServer = dest, other
	} else {
		// This server's address, typed or public: agents send to its
		// agent port.
		server = s.agentURL(server)
	}
	u, err := agents.ParseServerURL(server)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("server.public_url: %w", err))
		return
	}
	// With HTTPS off, a certificate kept for syslog over TLS is not the
	// one agents meet (a proxy in front has its own).
	certs := s.TLS
	if !conf.Server.HTTPS() {
		certs = nil
	}
	// Building the config changes nothing: the page adds the address to
	// the certificate (POST api/tls/names) once it is entered, not while
	// it is being typed. Here it only checks that it can.
	addName := ""
	if u.Scheme == "https" && certs != nil && !otherServer {
		if err := certs.CanCover(u.Hostname()); err != nil {
			fieldError(err)
			return
		}
		if !certs.Covers(u.Hostname()) {
			addName = u.Hostname()
		}
	}
	opts := agents.Options{
		OS:        v.Get("os"),
		ServerURL: server,
		// The page puts a new agent token in its place when the
		// configuration is copied or downloaded.
		Token:       agents.TokenPlaceholder,
		LinuxSource: v.Get("source"),
		Sysmon:      v.Get("sysmon") == "true",
		PowerShell:  v.Get("powershell") == "true",
		CollectorOS: v.Get("collector"),
		Platform:    v.Get("platform"),
		Version:     s.Version,
		Recycle:     s.agentRecycleFor(),
		// A network sensor: both tools unless the page says otherwise.
		Zeek:              v.Get("zeek") != "false",
		Suricata:          v.Get("suricata") != "false",
		ZeekDir:           strings.TrimSpace(v.Get("zeek_dir")),
		EVEPath:           strings.TrimSpace(v.Get("eve_path")),
		SuricataProtocols: v.Get("suricata_protocols") == "true",
		// AWS CloudTrail: the bucket and queue the Collector reads.
		AWSBucket:   v.Get("aws_bucket"),
		AWSQueueURL: v.Get("aws_queue"),
		// Google Cloud: the subscription the Collector pulls.
		GCPProject:      v.Get("gcp_project"),
		GCPSubscription: v.Get("gcp_subscription"),
	}
	agentTLS(&opts, certs)
	a, err := agents.Generate(opts)
	if errors.Is(err, agents.ErrNoNameToCheck) {
		fieldError(err)
		return
	}
	var fe *agents.FieldError
	if errors.As(err, &fe) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fe.Error(), "field": fe.Field})
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	out := agentConfig{Agent: a, AddName: addName, TokenPlaceholder: agents.TokenPlaceholder}
	if a.CA != "" {
		a.CAFingerprint = certs.Fingerprint()
		if next := certs.Next(); next != nil {
			out.NextCAFingerprint = next.Fingerprint
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// agentTLS fills in how an agent checks the server's certificate, made
// by certs (nil when Signalith does not serve HTTPS itself).
func agentTLS(opts *agents.Options, certs *tlsauto.Manager) {
	if certs == nil {
		return
	}
	// While a new certificate authority is prepared, agents get both,
	// so they keep sending after the switch.
	opts.CA = string(certs.AgentCAPEM())
	opts.CAUnknown = opts.CA == "" && !certs.PublicCA()
	opts.OwnCA = certs.LocalCA()
	if leaf := certs.Leaf(); leaf != nil {
		opts.CertNames = leaf.DNSNames
	}
	// The pins name the CAs the agent gets: the current one, and the
	// next one too while a switch is prepared, so the Endpoints page
	// still counts the agent as fine after the switch.
	if opts.CA != "" {
		opts.CAPin = agentinv.Pin(certs.Fingerprint())
		if next := certs.Next(); next != nil && certs.LocalCA() {
			opts.NextCAPin = agentinv.Pin(next.Fingerprint)
		}
	}
}

// agentConfig is the answer to GET api/agents/config. AddName is the
// address the certificate does not cover yet, for the page to add.
type agentConfig struct {
	*agents.Agent
	AddName string `json:"add_name,omitempty"`
	// NextCAFingerprint is the new certificate authority's, while
	// Signalith is switching: the CA file holds both.
	NextCAFingerprint string `json:"next_ca_fingerprint,omitempty"`
	// TokenPlaceholder stands for the agent token in the configuration
	// and steps, until the page makes one.
	TokenPlaceholder string `json:"token_placeholder"`
}

// handleTLSName adds the address agents or syslog devices are being set up
// to send to to the HTTPS certificate (see tlsauto.Manager.EnsureName),
// and answers with the names it covers then.
func (s *Server) handleTLSName(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if s.TLS == nil {
		writeError(w, http.StatusConflict, errors.New("Signalith has no certificate of its own here (server.tls.mode is off), so there is nothing to add the name to"))
		return
	}
	if err := s.TLS.EnsureName(req.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "field": "name"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"names": s.TLS.Names()})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	out := map[string]any{"version": s.Version, "ingest": s.Pipeline.Stats(), "syslog": s.Syslog.Stats(),
		// How long a host and source type may go quiet before the Data
		// sources page and the posture dashboard call it stopped.
		"stale_after_seconds": int(s.conf().StaleAfter().Seconds())}
	status, err := s.Backend.Health(ctx)
	var problem, advice string
	if err != nil {
		status, problem, advice = osTrouble(err)
	} else if b, ok := s.Backend.(writeBlocker); ok {
		// A full disk leaves the cluster green but stops writes (LP-11).
		if says, berr := b.WriteBlocks(ctx); berr == nil && len(says) > 0 {
			status, problem = "refused", string(store.RefusedBlocked)
			advice = strings.Join(says, " ") + " " + store.DiskBlockedFix
		}
	}
	// No server running detections, a full disk: everyone sees those, on
	// every page.
	if s.Cluster != nil {
		if b := s.Cluster.Banners(); len(b) > 0 {
			out["cluster_banners"] = b
		}
	}
	s.addClusterHealth(r, out)
	if sensors := s.sensorHealth(ctx); sensors != nil {
		out["sensors"] = sensors
	}
	if m := s.m365Status(ctx); m != nil {
		out["m365"] = m
	}
	if m := s.oktaStatus(ctx); m != nil {
		out["okta"] = m
	}
	// Everyone signed in sees whether things work. Where they run (file
	// paths, addresses, the OpenSearch URL and its errors) and the setup
	// advice is for admins, who are the ones able to change it.
	if p := principalOf(r); !p.runsServer() {
		if p != nil && p.Tenant != "" {
			// The server, its OpenSearch and the events every tenant
			// sends through it are the provider's business: a tenant user
			// gets the version and the stale time their pages use
			// (UI-ADM-03).
			writeJSON(w, http.StatusOK, map[string]any{"version": out["version"],
				"stale_after_seconds": out["stale_after_seconds"], "tenant": true})
			return
		}
		brief := map[string]any{"status": status}
		if problem != "" {
			brief["problem"] = problem
		}
		out["opensearch"] = brief
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["config_file"] = s.conf().Path()
	// For the steps that turn syslog on: edit the section or add one.
	out["config_has_syslog"] = s.Config.HasSection("syslog")
	out["runtime"] = s.runtimeInfo()
	out["tls"] = s.tlsInfo()
	if sec := s.securityHealth(); sec != nil {
		out["security"] = sec
	}
	if b := s.backupHealth(ctx); b != nil {
		out["backup"] = b
	}
	osOut := map[string]any{"status": status, "url": redact.URL(s.conf().OpenSearch.URL)}
	if err != nil {
		osOut["error"] = err.Error()
	}
	if problem != "" {
		osOut["problem"] = problem
	}
	if advice != "" {
		osOut["advice"] = advice
	}
	out["opensearch"] = osOut
	warnings := s.conf().Warnings()
	if active, shared := s.tokens().Counts(); active == 0 && shared == 0 && s.tokens().Loaded() {
		warnings = append(warnings, "No agent can send data yet, because there are no agent tokens. Copy or download an agent configuration on the Add data page and Signalith makes one.")
	}
	since := time.Now().Add(-plaintextWindow)
	docker := s.inContainer()
	if senders := s.Pipeline.PlaintextSenders(since); len(senders) > 0 {
		out["plaintext_senders"] = senders
		warnings = append(warnings, plaintextWarning(senders, docker, docker && s.conf().OldToken() == config.OldTokenAccepted))
	}
	if refused := s.Pipeline.RefusedSenders(since); len(refused) > 0 {
		out["refused_senders"] = refused
		warnings = append(warnings, refusedWarnings(refused, docker)...)
	}
	if proxies := s.legacyProxies.since(since); len(proxies) > 0 {
		warnings = append(warnings, legacyProxyWarning(proxies))
	}
	if outside := s.TLS.Outside(); len(outside) > 0 {
		warnings = append(warnings, "Signalith's HTTPS certificate leaves out "+joinAnd(outside)+": Signalith's own certificate authority only signs "+
			"the names and private network addresses it was made with, so that trusting it can't expose other websites. "+
			"See \"Names the certificate can cover\" in docs/https.md.")
	}
	if p := s.dir().Problem(); p != "" {
		warnings = append(warnings, p)
	}
	warnings = append(warnings, s.behindWarnings(time.Now())...)
	warnings = append(warnings, s.notifyWarnings(ctx)...)
	if s.Cluster != nil {
		warnings = append(warnings, agentTrafficWarnings(s.Cluster.Status())...)
	}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	writeJSON(w, http.StatusOK, out)
}

// behindWarnings names the detections falling behind their schedule
// (see detect.Behind), and those that had missed runs skipped in the
// last day; none when there are none. With several servers the run
// state is shared, so every server warns the same, whether or not it
// would run the detections itself.
func (s *Server) behindWarnings(now time.Time) []string {
	if s.Scheduler == nil || s.Detections == nil || (s.Cluster == nil && !s.conf().Detections.Scheduler) {
		return nil
	}
	states := s.Scheduler.Status()
	var late, skipped, partial, gaveUp, lateMissed, lateHeld, lateFailed []string
	runs, slots := 0, 0
	for _, d := range s.Detections.List() {
		st := states[d.ID]
		if detect.Behind(d, st, now) {
			late = append(late, "‘"+d.BaseTitle()+"’")
		}
		if d.Enabled && (st.Partial != "" || st.PartialRuns.Recent(now)) {
			partial = append(partial, "‘"+d.BaseTitle()+"’")
		}
		if d.Enabled && st.GaveUp.Recent(now) {
			gaveUp = append(gaveUp, "‘"+d.BaseTitle()+"’")
			slots += st.GaveUp.Count
		}
		switch {
		case !d.Enabled:
		case !st.LateMissedAt.IsZero() && now.Sub(st.LateMissedAt) < 24*time.Hour:
			lateMissed = append(lateMissed, "‘"+d.BaseTitle()+"’")
		case !st.LateHeldAt.IsZero() && now.Sub(st.LateHeldAt) < time.Hour:
			lateHeld = append(lateHeld, "‘"+d.BaseTitle()+"’")
		case st.LateError != "":
			lateFailed = append(lateFailed, "‘"+d.BaseTitle()+"’")
		}
		if sk := st.Skipped; d.Enabled && sk != nil && sk.Count > 0 && now.Sub(sk.At) < 24*time.Hour {
			skipped = append(skipped, "‘"+d.BaseTitle()+"’")
			runs += sk.Count
		}
	}
	short := func(ids []string) []string {
		if len(ids) > 10 {
			return append(ids[:10:10], fmt.Sprintf("%d more", len(ids)-10))
		}
		return ids
	}
	var out []string
	if len(late) > 0 {
		out = append(out, "Detections are running behind schedule. "+joinAnd(short(late))+" waited more than their schedule interval, "+
			"because slower detections held every worker or detections were not running. Missed runs are made up in order, up to "+
			"the Make up missed runs limit on the Settings page, so findings arrive late but nothing is searched twice. On the Detections page, narrow or "+
			"reschedule the slow or timed-out detections.")
	}
	if len(skipped) > 0 {
		noun, verb := "runs", "were"
		if runs == 1 {
			noun, verb = "run", "was"
		}
		out = append(out, fmt.Sprintf("Detections were not running for longer than the Make up missed runs limit on the Settings page, so %d missed %s of %s %s skipped "+
			"and never searched. The Detections page shows the times; search those times by hand if they matter.", runs, noun, joinAnd(short(skipped)), verb))
	}
	if len(lateMissed) > 0 {
		out = append(out, "Some detections missed events that arrived late: "+joinAnd(short(lateMissed))+" had earlier time slots that late events fall in "+
			"wait longer than a day, or more than 1,000 waiting, and did not run them again. Each detection's health on the Detections page says how many; "+
			"Backtest shows what they would have raised.")
	}
	if len(lateHeld) > 0 {
		out = append(out, "Earlier time slots wait to run again for late events: "+joinAnd(short(lateHeld))+" had more than their bounds let them run in the last hour. "+
			"After an outage they catch up by themselves; if events dated in the past keep coming, each detection's health on the Detections page names who sent most of them, "+
			"and if that sender is not yours, revoke its token.")
	}
	if len(lateFailed) > 0 {
		out = append(out, "Some detections could not look for events that arrived late: "+joinAnd(short(lateFailed))+". Their own windows still ran, and "+
			"the next runs try again; each detection's health on the Detections page says what failed.")
	}
	if len(partial) > 0 {
		out = append(out, "Some detections ran on part of their data in the last day: "+joinAnd(short(partial))+" ran on days that store a field differently "+
			"(a number or true/false on some days, text on others), so text compared with it matched nothing on those days, or a day the search failed on was left out, "+
			"or threatmatch had more threat intel domains or emails than it can match in any letter case. "+
			"Findings they raised then say so. Each detection's health on the Detections page names the fields and days. Send those fields the same way every day.")
	}
	if len(gaveUp) > 0 {
		noun, verb := "time slots", "were"
		if slots == 1 {
			noun, verb = "time slot", "was"
		}
		out = append(out, fmt.Sprintf("Detections moved past time they could not search in the last day: %d %s of %s %s not searched, after a query error, "+
			"a missing setup, or three failed tries. Each detection's health on the Detections page says why and when; search those times by hand if they matter.",
			slots, noun, joinAnd(short(gaveUp)), verb))
	}
	return out
}

// tlsInfo says how Signalith serves HTTPS, the names its certificate
// covers and, when it has one to give out, the fingerprint of the CA
// certificate agents and syslog devices check it with (GET
// /api/tls/ca.pem). own_ca says the CA is Signalith's own, which issues
// certificates for this server only.
func (s *Server) tlsInfo() map[string]any {
	t := map[string]any{"mode": s.conf().Server.TLSMode()}
	if s.TLS != nil {
		t["names"] = s.TLS.Names()
	}
	if s.TLS.CAPEM() != nil {
		t["ca_sha256"] = s.TLS.Fingerprint()
		t["own_ca"] = s.TLS.LocalCA()
		if s.clusterCAOwner() != "" {
			// The cluster's: every server's certificate comes from it.
			t["cluster_ca"] = true
		}
	}
	if ca := s.TLS.CAInfo(); ca != nil {
		t["ca_scope"] = ca.Scope
		// When it was made, for the Settings page's "In use now".
		t["ca_made"] = ca.NotBefore
	}
	if next := s.TLS.Next(); next != nil {
		// Signalith is switching certificate authority: agents and browsers
		// get both until then.
		t["next_ca_sha256"] = next.Fingerprint
	}
	return t
}

// plaintextWindow is how far back the Health page looks for agents
// sending over plain HTTP: long enough to see agents that send rarely.
const plaintextWindow = 24 * time.Hour

// plaintextWarning names the agents still sending over plain HTTP and
// says how to move them to HTTPS. docker adds that Docker's port
// forwarding may hide the agents' own addresses, and oldToken that
// refusing them also ends the example token on an upgraded Docker quick
// start.
func plaintextWarning(senders []ingest.Sender, docker, oldToken bool) string {
	n, list := agentList(senders)
	where := "signalith.yaml"
	if docker {
		where = "signalith.yaml (deploy/docker/signalith.yaml in the Docker quick start)"
	}
	var msg string
	if n == 1 {
		msg = "An agent still sends events over plain HTTP, which anyone on the network can read: " + list + ". " +
			"On the Add data page, get a new configuration for it, which uses HTTPS, and put it on that agent. " +
			"Then refuse agents on plain HTTP on the Settings page, under HTTPS, or set server.tls.plaintext_ingest: deny in " + where + "."
	} else {
		msg = fmt.Sprintf("%d agents still send events over plain HTTP, which anyone on the network can read: %s. "+
			"On the Add data page, get a new configuration, which uses HTTPS, and put it on each of them. "+
			"Once all are updated, refuse agents on plain HTTP on the Settings page, under HTTPS, or set server.tls.plaintext_ingest: deny in %s.", n, list, where)
	}
	if oldToken {
		msg += " That also ends for good the example token change-this-ingest-token, which the older Docker quick start gave every agent and which anyone can look up."
	}
	return msg + dockerNote(senders, docker)
}

// refusedWarnings says which agents' batches were turned away and why,
// one warning for each reason.
func refusedWarnings(refused []ingest.Sender, docker bool) []string {
	by := map[string][]ingest.Sender{}
	for _, x := range refused {
		by[x.Reason] = append(by[x.Reason], x)
	}
	var out []string
	for _, reason := range []string{ingest.RefusedPlaintext, ingest.RefusedOldToken, ingest.RefusedRevoked, ingest.RefusedPurpose, ingest.RefusedToken} {
		list := by[reason]
		if len(list) == 0 {
			continue
		}
		n, names := agentList(list)
		agent := "An agent was"
		if n > 1 {
			agent = fmt.Sprintf("%d agents were", n)
		}
		var msg string
		switch reason {
		case ingest.RefusedPlaintext:
			msg = agent + " turned away for sending over plain HTTP (server.tls.plaintext_ingest is deny): " + names + ". " +
				"They keep their events and send them again. On the Add data page, get a new configuration, which uses HTTPS, and put it on each."
		case ingest.RefusedRevoked:
			msg = agent + " turned away for sending with a revoked or no longer accepted token: " + names + ". " +
				"Fluent Bit drops what is refused this way. On the Add data page, get a new configuration and put it on each."
		case ingest.RefusedOldToken:
			msg = agent + " turned away for sending the example ingest token from an older docker-compose.yml: " + names + ". " +
				"They keep their events and send them again. On the Add data page, get a new configuration and put it on each."
		case ingest.RefusedPurpose:
			msg = agent + " turned away for sending with an agent token made for another kind of agent (an OpenTelemetry Collector's token is only for OpenTelemetry, a Linux, Windows, sensor or Signalith Agent token only for Fluent Bit): " + names + ". " +
				"Senders drop what is refused this way. On the Add data page, get a configuration for that agent, with a token made for it, and put it on each."
		default:
			msg = agent + " turned away for a wrong or missing agent token: " + names + ". " +
				"Fluent Bit drops what is refused this way. On the Add data page, get a new configuration and put it on each."
		}
		out = append(out, msg+dockerNote(list, docker))
	}
	return out
}

// agentList counts the agents in senders and names them, at most five
// addresses: an address with host names from several machines counts
// as that many agents.
func agentList(senders []ingest.Sender) (int, string) {
	n := 0
	var names []string
	for i, x := range senders {
		n += max(1, len(x.Hosts))
		if i == 5 {
			names = append(names, fmt.Sprintf("%d more", len(senders)-5))
			continue
		}
		if i > 5 {
			continue
		}
		name := x.Address
		if len(x.Hosts) > 0 {
			name += " (" + strings.Join(x.Hosts, ", ") + ")"
		}
		names = append(names, name)
	}
	return n, joinAnd(names)
}

// dockerNote explains, in Docker, why agents may share one address.
func dockerNote(senders []ingest.Sender, docker bool) string {
	if !docker {
		return ""
	}
	for _, x := range senders {
		if len(x.Hosts) > 0 {
			return " Docker's port forwarding can make every agent seem to come from one address; the names in brackets come from their events."
		}
	}
	return " Docker's port forwarding can make every agent seem to come from one address; each agent's own log (fluent-bit) shows the refusal."
}

// legacyProxyWarning names the reverse proxies believed only because the
// config predates HTTPS by default, and says how to keep them working.
func legacyProxyWarning(proxies []string) string {
	return "A reverse proxy at " + joinAnd(proxies) + " sends requests to Signalith over plain HTTP, saying the browser used HTTPS (X-Forwarded-Proto). " +
		"Signalith believes it for now only because signalith.yaml was written before HTTPS was the default. List it under Trusted reverse proxies on the Settings page, " +
		"under HTTPS, or add server.trusted_proxies: [" + strings.Join(proxies, ", ") + "] to signalith.yaml and restart Signalith."
}

// joinAnd joins a list as "a, b and c".
func joinAnd(list []string) string {
	switch len(list) {
	case 0:
		return ""
	case 1:
		return list[0]
	}
	return strings.Join(list[:len(list)-1], ", ") + " and " + list[len(list)-1]
}
