// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package syslog

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jrsamsanchez/signalith/internal/clientaddr"
	"github.com/jrsamsanchez/signalith/internal/httpserver"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/proxyproto"
	"github.com/jrsamsanchez/signalith/internal/tlsauto"
)

// Defaults for the limits in Config.
const (
	DefaultMaxMessageSize = 64 << 10
	DefaultMaxConnections = 1000
	// DefaultIdleTimeout closes TCP connections that sent nothing for this
	// long. It is long because quiet devices (a switch that logs once a
	// day) keep one connection open, and closing it can lose the next
	// message; TCP keepalives find dead senders much sooner.
	DefaultIdleTimeout = time.Hour
	// DefaultMessageTimeout is how long a sender has to finish a message
	// once its first byte arrived, so a connection cannot hold a partial
	// message (and its buffer) for the whole idle timeout.
	DefaultMessageTimeout = time.Minute
	DefaultBatchSize      = 500
	DefaultFlushInterval  = time.Second
	DefaultQueueSize      = 10000
	DefaultQueueBytes     = 64 << 20
	// maxSenders is how many recent senders the stats keep.
	maxSenders = 50
	// maxExtraNamesPerIndex caps the distinct cef_* and sd_* field names
	// one daily index gets per run, for all servers together, and
	// maxExtraNamesPerSender one sender's share of that, so one device
	// cannot use up the budget of the others. Each server that stored
	// events in the last 10 minutes gets an equal share of the index's
	// budget, at least minExtraNamesPerServer (see Config.Servers).
	// Together with the data model fields this stays well under the 2000
	// fields the index template allows; the ingest pipeline's own budget
	// and mapping guard apply after these.
	maxExtraNamesPerIndex  = 600
	maxExtraNamesPerSender = 150
	minExtraNamesPerServer = 100
	// evictAfter is how long a TCP connection must have been quiet before
	// it is closed to make room for a new one when the limit is reached.
	evictAfter       = 30 * time.Second
	handshakeTimeout = 10 * time.Second
	writeTimeout     = 30 * time.Second
	// finalFlushTimeout is how long the queue has to be written out once
	// the receiver stops; whatever is left then is counted as dropped. It
	// fits in the 10 seconds docker stop waits.
	finalFlushTimeout = 5 * time.Second
)

// Config says where the receiver listens and how it treats senders.
type Config struct {
	// UDP, TCP and TLS are host:port listen addresses; empty turns that
	// listener off.
	UDP, TCP, TLS string
	// GetCertificate gives the TLS certificate (the web UI's, which is
	// renewed and reloaded while the receiver runs). When nil, CertFile
	// and KeyFile are loaded once at Start.
	GetCertificate    func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	CertFile, KeyFile string
	// OnRefusal, when set, hears of each sender that refused the
	// certificate during the TLS handshake, by its address.
	OnRefusal func(addr string)
	// OnTLSName, when set, hears the name a TLS sender asked for in the
	// handshake, once per connection, after its first message: only
	// senders syslog.allow lets in, and that send syslog, count.
	OnTLSName func(name string)
	// Allow lists the senders that may send; empty allows only local ones
	// (see LocalSender).
	Allow []netip.Prefix
	// Proxy, when set, reads a PROXY protocol header from the trusted
	// load balancers on the TCP and TLS listeners (before TLS), so Allow,
	// the per-sender limits and each event's host see the device. Nil
	// reads none.
	Proxy *proxyproto.Config
	// PublicPort is the port senders use for UDP and TCP when something
	// forwards it to the one listened on (Docker publishing 514 as 5514).
	// It is only reported, as Listener.Port; zero means the listen port.
	PublicPort int
	// InContainer is true when the receiver runs in a container, where
	// Docker may show every sender with the container's gateway address,
	// a private one Allow takes while it is empty (SH-20). It only changes
	// the warning logged as the receiver starts.
	InContainer bool
	// Ready, when set, holds back writes until it is closed, so the first
	// syslog indices are created after the index template is in place and
	// get the right field types. Messages wait in the queue meanwhile.
	Ready <-chan struct{}

	// Servers returns how many servers share each day's field-name budget
	// (see cluster.Node.IndexingServers); nil is this server alone.
	Servers func() int

	// MaxAge is how old a message's own timestamp may be and still be the
	// event time (zero: DefaultMaxAge). Older ones use the receive time
	// and are kept in device_time, so senders cannot create an index for
	// every day they name.
	MaxAge time.Duration

	// Limits; zero uses the defaults above.
	MaxMessageSize int
	MaxConnections int
	// MaxConnectionsPerSender limits the TCP and TLS connections from one
	// sender (an IPv4 address, or an IPv6 /64 network); zero uses a tenth
	// of MaxConnections, at least 16.
	MaxConnectionsPerSender int
	IdleTimeout             time.Duration
	MessageTimeout          time.Duration
	BatchSize               int
	FlushInterval           time.Duration
	QueueSize               int
	QueueBytes              int64

	// SpoolDir, when set, is a private folder where batches OpenSearch
	// refuses for now (it is down, too busy, or blocks writes) are kept
	// and written from later, oldest first, also after a restart; empty
	// keeps no spool, and such batches are lost. SpoolMaxBytes bounds it
	// (zero: DefaultSpoolBytes): when full, the oldest batches are
	// dropped.
	SpoolDir      string
	SpoolMaxBytes int64
}

// Sink receives batches of events; ingest.Pipeline is one.
type Sink interface {
	IngestEvents(ctx context.Context, events []ingest.Event) (*ingest.Result, error)
}

// Receiver listens for syslog and writes it through a Sink. Network
// readers parse messages and put them on a bounded queue; one writer sends
// them on in batches. UDP readers never wait: when the queue is full the
// message is dropped and counted. TCP readers wait for room instead, which
// slows the sender down rather than losing its messages.
type Receiver struct {
	// Custom, when set, may parse a message again with a custom parser
	// an admin saved (onboard.Registry.Syslog). Set it before Start.
	Custom func(m *Message, ev *ingest.Event)

	cfg  Config
	sink Sink
	log  *slog.Logger
	now  func() time.Time

	queue       chan queued
	queuedBytes atomic.Int64
	// spool keeps batches OpenSearch refused for now (nil: none), and
	// blocked is set while it refuses whole writes (it is down, say), so
	// new batches go to the spool without waiting for it; the replay
	// clears it once OpenSearch answers a write. Some events refused
	// for now among others it took do not set it. replaying is the
	// replay's goroutine, and stored counts the events new batches
	// stored, which tells the replay OpenSearch takes writes: it had
	// counted storedSeen when its last pass ended.
	spool      *spool
	blocked    atomic.Bool
	replaying  sync.WaitGroup
	stored     atomic.Int64
	storedSeen int64
	// maxAge is cfg.MaxAge, which SetMaxAge changes while it runs.
	maxAge atomic.Int64

	udp       *net.UDPConn
	lns       []net.Listener
	proxyLns  []*proxyproto.Listener
	listeners []Listener
	tlsConf   *tls.Config

	// udpID names the UDP socket in the kernel's drop counts (see
	// udpKernelDrops), 0 when unknown; kernelDropped is its last count.
	udpID         uint64
	kernelDropped atomic.Int64

	readers  sync.WaitGroup
	done     chan struct{}
	started  bool
	stopOnce sync.Once
	// drain ends finalFlushTimeout after the receiver starts stopping;
	// writes use it so a slow OpenSearch cannot hold up the shutdown.
	drain       context.Context
	drainCancel context.CancelFunc

	mu         sync.Mutex
	conns      map[net.Conn]*connState
	perSender  map[netip.Addr]int
	closing    bool
	evictAfter time.Duration
	finalFlush time.Duration
	// replayMin and replayMax bound the wait between tries of the spool
	// (replayMinWait and replayMaxWait; tests shorten them).
	replayMin, replayMax time.Duration

	received, dropped, writeFailed            atomic.Int64
	notAllowed, tooLarge, badFraming, tooMany atomic.Int64
	tooManyFromSender                         atomic.Int64
	lastMessage                               atomic.Int64 // unix nanoseconds
	senders                                   senderTable
	names                                     nameBudget

	warnMu sync.Mutex
	warned map[string]time.Time

	// lastNotAllowed is the latest sender outside syslog.allow, so the
	// health page can say whom to add.
	rejMu          sync.Mutex
	lastNotAllowed netip.Addr
}

type queued struct {
	ev   ingest.Event
	size int64
}

// Listener is one address the receiver listens on.
type Listener struct {
	Protocol string `json:"protocol"` // udp, tcp or tls
	Address  string `json:"address"`
	// Port is the port senders use: Config.PublicPort for UDP and TCP
	// when set, else the port listened on.
	Port int `json:"port"`
}

// Sender is a system that sent syslog recently.
type Sender struct {
	Address  string    `json:"address"`
	Host     string    `json:"host,omitempty"` // host name in its last message
	Protocol string    `json:"protocol"`
	Messages int64     `json:"messages"`
	LastSeen time.Time `json:"last_seen"`
}

// Rejections counts messages and connections turned away.
type Rejections struct {
	NotAllowed         int64 `json:"not_allowed"`          // sender outside syslog.allow
	TooLarge           int64 `json:"too_large"`            // message over the size limit
	BadFraming         int64 `json:"bad_framing"`          // TCP stream with an impossible octet count
	TooManyConnections int64 `json:"too_many_connections"` // TCP connection over the limit
	TooManyFromSender  int64 `json:"too_many_from_sender"` // TCP connection over the per-sender limit
	// ProxyUntrusted counts TCP and TLS connections closed because a
	// peer that is not a trusted proxy sent a PROXY header.
	ProxyUntrusted int64 `json:"proxy_untrusted,omitempty"`
}

// Stats is what the receiver has done since start, for the health page.
type Stats struct {
	Enabled   bool       `json:"enabled"`
	Listeners []Listener `json:"listeners"`
	// Allow lists the senders accepted, as addresses or CIDRs; empty
	// means private, loopback and link-local senders (see LocalSender).
	Allow []string `json:"allow"`
	// Received counts messages accepted from allowed senders.
	Received int64 `json:"received"`
	// Dropped counts received messages lost because the queue was full
	// (OpenSearch slower than the senders) or the server was stopping.
	Dropped int64 `json:"dropped"`
	// UDPKernelDropped counts UDP messages the operating system dropped
	// before the receiver read them, because the socket's buffer was full
	// (they came faster than it could read). Only Linux says; 0 elsewhere.
	UDPKernelDropped int64 `json:"udp_kernel_dropped"`
	// WriteFailed counts messages OpenSearch did not store and the spool
	// did not keep: it refused them for good (such as a field it cannot
	// map), or it was down and there is no spool.
	WriteFailed int64 `json:"write_failed"`
	// Spooled counts messages kept in the spool on disk because
	// OpenSearch refused them for now, Replayed those written from it
	// since, and SpoolDropped those the spool dropped because it was
	// full. SpoolEvents and SpoolBytes are what it holds now, and
	// SpoolMaxBytes its cap; zero when there is no spool.
	Spooled       int64 `json:"spooled"`
	Replayed      int64 `json:"replayed"`
	SpoolDropped  int64 `json:"spool_dropped"`
	SpoolEvents   int64 `json:"spool_events"`
	SpoolBytes    int64 `json:"spool_bytes"`
	SpoolMaxBytes int64 `json:"spool_max_bytes"`
	// SpoolGaveUp counts messages taken out of the spool, and not
	// stored, because OpenSearch refused them for now, for a reason
	// about the message (not a busy or full OpenSearch), in
	// maxReplayTries replays while it took other messages, the first at
	// least minGiveUpAge before. They are also counted in WriteFailed.
	SpoolGaveUp int64 `json:"spool_gave_up,omitempty"`
	// SpoolSkipped counts the files in the spool's folder at start that
	// were not batches it could read, and were left alone.
	SpoolSkipped int64      `json:"spool_skipped,omitempty"`
	Rejected     int64      `json:"rejected"`
	RejectedBy   Rejections `json:"rejected_by"`
	Queued       int        `json:"queued"`
	// Connections is the number of open TCP and TLS connections.
	Connections int       `json:"connections"`
	LastMessage time.Time `json:"last_message,omitzero"`
	// Senders are the most recent senders, newest first.
	Senders []Sender `json:"senders"`
	// LastNotAllowed is the latest sender turned away because it is not
	// in syslog.allow.
	LastNotAllowed string `json:"last_not_allowed,omitempty"`
}

// New returns a receiver; Start opens its listeners.
func New(cfg Config, sink Sink, log *slog.Logger) *Receiver {
	if cfg.MaxMessageSize <= 0 {
		cfg.MaxMessageSize = DefaultMaxMessageSize
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = DefaultMaxConnections
	}
	if cfg.MaxConnectionsPerSender <= 0 {
		cfg.MaxConnectionsPerSender = max(16, cfg.MaxConnections/10)
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.MessageTimeout <= 0 {
		cfg.MessageTimeout = DefaultMessageTimeout
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = DefaultMaxAge
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = DefaultBatchSize
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = DefaultFlushInterval
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = DefaultQueueSize
	}
	if cfg.QueueBytes <= 0 {
		cfg.QueueBytes = DefaultQueueBytes
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	drain, drainCancel := context.WithCancel(context.Background())
	r := &Receiver{
		cfg:         cfg,
		sink:        sink,
		log:         log,
		now:         time.Now,
		queue:       make(chan queued, cfg.QueueSize),
		done:        make(chan struct{}),
		drain:       drain,
		drainCancel: drainCancel,
		conns:       map[net.Conn]*connState{},
		perSender:   map[netip.Addr]int{},
		evictAfter:  evictAfter,
		finalFlush:  finalFlushTimeout,
		replayMin:   replayMinWait,
		replayMax:   replayMaxWait,
		senders:     senderTable{max: maxSenders, m: map[netip.Addr]*Sender{}},
		names:       newNameBudget(maxExtraNamesPerIndex, maxExtraNamesPerSender),
		warned:      map[string]time.Time{},
	}
	r.names.servers = cfg.Servers
	r.maxAge.Store(int64(cfg.MaxAge))
	if cfg.SpoolDir != "" {
		sp, err := openSpool(cfg.SpoolDir, cfg.SpoolMaxBytes)
		if err != nil {
			log.Error("syslog spool: cannot open its folder, so syslog events OpenSearch refuses for now are lost", "dir", cfg.SpoolDir, "err", err)
		} else {
			r.spool = sp
			if sp.skipped > 0 {
				log.Warn("syslog spool: left alone files in its folder that are not batches it can read (links, pipes, folders, other names, or too large)", "dir", cfg.SpoolDir, "files", sp.skipped)
			}
		}
	}
	return r
}

// Start opens every configured listener and starts receiving. It returns
// an error that says what to do when a port cannot be opened. The receiver
// stops when ctx ends; Wait then returns once the queue is written out.
func (r *Receiver) Start(ctx context.Context) error {
	switch {
	case r.cfg.TLS != "" && r.cfg.GetCertificate != nil:
		r.tlsConf = tlsauto.ServerConfig()
		r.tlsConf.GetCertificate = r.cfg.GetCertificate
	case r.cfg.TLS != "":
		cert, err := tls.LoadX509KeyPair(r.cfg.CertFile, r.cfg.KeyFile)
		if err != nil {
			return fmt.Errorf("syslog.tls: cannot load the certificate in server.tls_cert and server.tls_key: %w", err)
		}
		r.tlsConf = tlsauto.ServerConfig()
		r.tlsConf.Certificates = []tls.Certificate{cert}
	}
	if r.tlsConf != nil {
		// No session tickets: syslog senders do not resume sessions, and
		// a TLS 1.3 sender that never reads them resets the connection
		// when it closes, losing lines it had not yet sent.
		r.tlsConf.SessionTicketsDisabled = true
	}
	var lc net.ListenConfig
	if r.cfg.UDP != "" {
		pc, err := lc.ListenPacket(ctx, "udp", r.cfg.UDP)
		if err != nil {
			return bindError("syslog.udp", "udp", r.cfg.UDP, err)
		}
		r.udp = pc.(*net.UDPConn)
		// A bigger socket buffer rides out bursts while a reader is busy.
		_ = r.udp.SetReadBuffer(4 << 20)
		r.udpID = udpSocketID(r.udp)
		r.listeners = append(r.listeners, r.listener("udp", r.cfg.UDP, r.udp.LocalAddr()))
	}
	var protos []string
	for _, l := range []struct{ proto, addr, setting string }{{"tcp", r.cfg.TCP, "syslog.tcp"}, {"tls", r.cfg.TLS, "syslog.tls"}} {
		if l.addr == "" {
			continue
		}
		ln, err := lc.Listen(ctx, "tcp", l.addr)
		if err != nil {
			r.closeListeners()
			return bindError(l.setting, "tcp", l.addr, err)
		}
		if r.cfg.Proxy != nil {
			pl := proxyproto.Wrap(ln, *r.cfg.Proxy)
			r.proxyLns = append(r.proxyLns, pl)
			ln = pl
		}
		r.lns = append(r.lns, ln)
		protos = append(protos, l.proto)
		r.listeners = append(r.listeners, r.listener(l.proto, l.addr, ln.Addr()))
	}
	r.warnOpen()
	for i, ln := range r.lns {
		r.readers.Add(1)
		go r.accept(ctx, ln, protos[i])
	}
	if r.udp != nil {
		for range min(runtime.NumCPU(), 4) {
			r.readers.Add(1)
			go r.readUDP(ctx)
		}
	}
	r.started = true
	go r.write(ctx)
	if r.spool != nil {
		r.replaying.Add(1)
		go r.replay(ctx)
	}
	go func() {
		<-ctx.Done()
		r.stop()
	}()
	return nil
}

// Wait blocks until the receiver has stopped and written out its queue.
// It returns at once if Start was not called or failed.
func (r *Receiver) Wait() {
	if r == nil || !r.started {
		return
	}
	<-r.done
	r.replaying.Wait()
}

// stop closes the listeners and connections, waits for the readers, and
// closes the queue so the writer flushes what is left and finishes. The
// writer has finalFlushTimeout from now, including a write in progress;
// what is still queued then is counted as dropped.
func (r *Receiver) stop() {
	r.stopOnce.Do(func() {
		time.AfterFunc(r.finalFlush, r.drainCancel)
		r.mu.Lock()
		r.closing = true
		for c := range r.conns {
			c.Close()
		}
		r.mu.Unlock()
		r.closeListeners()
		r.readers.Wait()
		close(r.queue)
	})
}

func (r *Receiver) closeListeners() {
	if r.udp != nil {
		r.udp.Close()
	}
	for _, ln := range r.lns {
		ln.Close()
	}
}

// openListeners returns the listeners, as "udp 0.0.0.0:514", that take
// syslog from other computers with no syslog.allow to limit who, or with
// one that takes every sender (0.0.0.0/0): a sender can then name any
// host and pass for any device (ING-05, SH-20).
func (r *Receiver) openListeners() []string {
	if len(r.cfg.Allow) > 0 && !AllowsAnywhere(r.cfg.Allow) {
		return nil
	}
	var addrs []net.Addr
	if r.udp != nil {
		addrs = append(addrs, r.udp.LocalAddr())
	}
	for _, ln := range r.lns {
		addrs = append(addrs, ln.Addr())
	}
	var open []string
	for i, a := range addrs {
		ap, err := netip.ParseAddrPort(a.String())
		if err == nil && ap.Addr().Unmap().IsLoopback() {
			continue
		}
		open = append(open, r.listeners[i].Protocol+" "+r.listeners[i].Address)
	}
	return open
}

// AllowsAnywhere reports whether allow takes every sender: it holds
// 0.0.0.0/0 or ::/0.
func AllowsAnywhere(allow []netip.Prefix) bool {
	for _, p := range allow {
		if p.Bits() == 0 {
			return true
		}
	}
	return false
}

// warnOpen says, as the receiver starts, which listeners other computers
// can reach with no syslog.allow, or with one that takes every sender;
// the Security page says the same.
func (r *Receiver) warnOpen() {
	open := r.openListeners()
	switch {
	case len(open) == 0:
	case len(r.cfg.Allow) > 0:
		r.log.Warn("syslog is accepted from any computer that can reach these listeners: syslog.allow holds 0.0.0.0/0 or ::/0, so anyone could send fake events "+
			"in any device's name. List only the addresses or ranges of the devices that send syslog in syslog.allow (on the Settings page, or in signalith.yaml), "+
			"and limit the ports with a firewall",
			"listeners", strings.Join(open, ", "))
	// Without a PROXY protocol header, which carries the device's own
	// address, a container may see every sender as its gateway (SH-20).
	case r.cfg.InContainer && r.cfg.Proxy == nil:
		r.log.Warn("syslog.allow is empty and Signalith runs in a container, so syslog is accepted from private, loopback and link-local addresses on these listeners. "+
			"Where Docker shows every sender with its own address, as Docker Desktop and rootless Docker do, that is anyone who can reach these ports, "+
			"and they could send fake events in any device's name. Allow only the devices that send syslog to reach the ports with this computer's firewall; "+
			"once a device has sent, the Security page tells whether Signalith sees their real addresses, and if it does, list them in syslog.allow "+
			"(on the Settings page, or in signalith.yaml)",
			"listeners", strings.Join(open, ", "))
	default:
		r.log.Warn("syslog.allow is empty, so syslog is accepted only from private, loopback and link-local addresses on these listeners, "+
			"and senders on public addresses are dropped (before this version they were taken). Any computer on those networks could still send fake events "+
			"in any device's name: list the addresses or ranges of the devices that send syslog in syslog.allow (on the Settings page, or in signalith.yaml), "+
			"and limit the ports with a firewall",
			"listeners", strings.Join(open, ", "))
	}
}

// listener describes a listener that opened: the address it is on, and
// the port senders use.
func (r *Receiver) listener(proto, configured string, actual net.Addr) Listener {
	l := Listener{Protocol: proto, Address: shownAddr(configured, actual)}
	if _, port, err := net.SplitHostPort(l.Address); err == nil {
		l.Port, _ = strconv.Atoi(port)
	}
	if proto != "tls" && r.cfg.PublicPort > 0 {
		l.Port = r.cfg.PublicPort
	}
	return l
}

// shownAddr is the configured address with the port actually bound, so
// "0.0.0.0:514" stays readable and ":0" in tests shows the real port.
func shownAddr(configured string, actual net.Addr) string {
	host, _, err := net.SplitHostPort(configured)
	if err != nil {
		return actual.String()
	}
	_, port, err := net.SplitHostPort(actual.String())
	if err != nil {
		return actual.String()
	}
	return net.JoinHostPort(host, port)
}

// bindError explains why a listener could not open and what to do.
func bindError(setting, network, addr string, err error) error {
	_, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	other := "a free port"
	switch setting {
	case "syslog.udp", "syslog.tcp":
		other = "another port, such as 0.0.0.0:1514"
	case "syslog.tls":
		other = "another port, such as 0.0.0.0:6515"
	}
	var errno syscall.Errno
	isErrno := errors.As(err, &errno)
	switch {
	case errors.Is(err, syscall.EADDRINUSE) || (isErrno && errno == 10048): // WSAEADDRINUSE
		return fmt.Errorf("%s: cannot listen on %s/%s: the port is already in use, probably by another syslog server such as rsyslog or syslog-ng. Stop that service, or set %s to %s", setting, addr, network, setting, other)
	case isErrno && errno == 10013: // WSAEACCES
		return fmt.Errorf("%s: cannot listen on %s/%s: Windows refused the port; another program may hold it, or it is in a reserved range (see: netsh interface ipv4 show excludedportrange protocol=%s). Set %s to %s", setting, addr, network, network, setting, other)
	case errors.Is(err, os.ErrPermission) && p > 0 && p < 1024:
		return fmt.Errorf("%s: cannot listen on %s/%s: permission denied. Ports below 1024 need extra permission on Linux: run Signalith with the systemd unit from deploy/systemd (it grants CAP_NET_BIND_SERVICE), or grant it once with: sudo setcap cap_net_bind_service=+ep $(command -v signalith); or set %s to a port above 1023, such as 0.0.0.0:1514", setting, addr, network, setting)
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%s: cannot listen on %s/%s: permission denied. Run Signalith as a user that may open this port, or set %s to %s", setting, addr, network, setting, other)
	}
	return fmt.Errorf("%s: cannot listen on %s/%s: %w", setting, addr, network, err)
}

// ---- reading ----

func (r *Receiver) readUDP(ctx context.Context) {
	defer r.readers.Done()
	// Room for the largest datagram, so the size check below sees how
	// big a message really was on every platform.
	buf := make([]byte, max(r.cfg.MaxMessageSize, 65535)+1)
	for {
		n, ap, err := r.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			// Such as an ICMP error Windows reports on the socket; keep
			// reading, without spinning if it repeats.
			time.Sleep(time.Millisecond)
			continue
		}
		// Without the zone, fe80::1%eth0 matches fe80::/10 in syslog.allow.
		from := ap.Addr().Unmap().WithZone("")
		if !r.allowed(from) {
			r.rejectSender(from)
			continue
		}
		if n > r.cfg.MaxMessageSize {
			r.tooLarge.Add(1)
			continue
		}
		r.handle(ctx, buf[:n], from, "udp", false)
	}
}

func (r *Receiver) accept(ctx context.Context, ln net.Listener, proto string) {
	defer r.readers.Done()
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			// Out of file descriptors and the like: back off and retry.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			r.warn("accept", "syslog listener could not accept a connection; retrying", "protocol", proto, "err", err)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
			continue
		}
		delay = 0
		if r.cfg.Proxy != nil {
			// The sender is known once the load balancer's header is
			// read, which may take a moment: read it on the
			// connection's own goroutine so others are not held up.
			r.readers.Add(1)
			go func() {
				defer r.readers.Done()
				r.admit(ctx, c, proto)
			}()
			continue
		}
		r.admit(ctx, c, proto)
	}
}

// admit checks a new connection's sender against syslog.allow and the
// connection limits, and serves it or closes it.
func (r *Receiver) admit(ctx context.Context, c net.Conn, proto string) {
	from := remoteAddr(c)
	if !r.allowed(from) {
		r.rejectSender(from)
		c.Close()
		return
	}
	cs := newConnState(from)
	switch r.track(c, cs) {
	case trackOK:
		r.readers.Add(1)
		go r.serveConn(ctx, c, cs, proto)
		return
	case trackSenderFull:
		r.tooManyFromSender.Add(1)
		r.warn("sender-connections", "syslog connection refused: this sender has too many open connections", "limit", r.cfg.MaxConnectionsPerSender, "sender", from.String())
	case trackFull:
		r.tooMany.Add(1)
		r.warn("connections", "syslog connection refused: too many open connections", "limit", r.cfg.MaxConnections, "sender", from.String())
	}
	c.Close()
}

func remoteAddr(c net.Conn) netip.Addr {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.AddrPort().Addr().Unmap().WithZone("")
	}
	ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
	return ap.Addr().Unmap().WithZone("")
}

// connState is what the receiver knows about one TCP or TLS connection.
type connState struct {
	from netip.Addr
	// sender is what the per-sender connection limit counts it under: the
	// address, or for IPv6 its /64 network (see clientaddr.Key).
	sender netip.Addr
	// active is when the connection last sent something, and msgStart
	// when the message being read began (zero between messages), both
	// in unix nanoseconds.
	active, msgStart atomic.Int64
}

func newConnState(from netip.Addr) *connState {
	cs := &connState{from: from, sender: clientaddr.Key(from)}
	cs.active.Store(time.Now().UnixNano())
	return cs
}

type trackResult int

const (
	trackOK trackResult = iota
	trackSenderFull
	trackFull
	trackStopping
)

// track registers a new connection. When its sender, or the receiver as a
// whole, is at the connection limit, the connection quiet the longest (of
// that sender, or of all) makes room if it has been quiet for evictAfter,
// so idle connections cannot lock other devices out; otherwise the new
// connection is refused.
func (r *Receiver) track(c net.Conn, cs *connState) trackResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing {
		return trackStopping
	}
	if r.perSender[cs.sender] >= r.cfg.MaxConnectionsPerSender && !r.evictLocked(cs.sender, true) {
		return trackSenderFull
	}
	if len(r.conns) >= r.cfg.MaxConnections && !r.evictLocked(netip.Addr{}, false) {
		return trackFull
	}
	r.conns[c] = cs
	r.perSender[cs.sender]++
	return trackOK
}

// evictLocked closes the connection quiet the longest, from sender only
// when sameSender is set, if it has been quiet for evictAfter. r.mu is held.
func (r *Receiver) evictLocked(sender netip.Addr, sameSender bool) bool {
	var victim net.Conn
	var quietSince int64
	for c, cs := range r.conns {
		if sameSender && cs.sender != sender {
			continue
		}
		if a := cs.active.Load(); victim == nil || a < quietSince {
			victim, quietSince = c, a
		}
	}
	if victim == nil || time.Since(time.Unix(0, quietSince)) < r.evictAfter {
		return false
	}
	from := r.conns[victim].from
	r.forgetLocked(victim)
	victim.Close()
	r.warn("evict", "closed the longest-quiet syslog connection to make room for a new one (logged once a minute)", "sender", from.String())
	return true
}

func (r *Receiver) forgetLocked(c net.Conn) {
	cs, ok := r.conns[c]
	if !ok {
		return
	}
	delete(r.conns, c)
	if r.perSender[cs.sender] <= 1 {
		delete(r.perSender, cs.sender)
	} else {
		r.perSender[cs.sender]--
	}
}

func (r *Receiver) untrack(c net.Conn) {
	r.mu.Lock()
	r.forgetLocked(c)
	r.mu.Unlock()
	c.Close()
}

// connReader reads from a connection with two deadlines: the idle timeout
// between messages, and the message timeout once a message has begun, so
// a sender trickling a byte at a time cannot hold a partial message open.
type connReader struct {
	c         net.Conn
	cs        *connState
	idle, msg time.Duration
}

func (cr connReader) Read(p []byte) (int, error) {
	deadline := time.Now().Add(cr.idle)
	if start := cr.cs.msgStart.Load(); start != 0 {
		if d := time.Unix(0, start).Add(cr.msg); d.Before(deadline) {
			deadline = d
		}
	}
	_ = cr.c.SetReadDeadline(deadline)
	n, err := cr.c.Read(p)
	if n > 0 {
		cr.cs.active.Store(time.Now().UnixNano())
	}
	return n, err
}

func (r *Receiver) serveConn(ctx context.Context, c net.Conn, cs *connState, proto string) {
	defer r.readers.Done()
	defer r.untrack(c)
	from := cs.from
	conn := c
	if proto == "tls" {
		tc := tls.Server(c, r.tlsConf)
		hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		err := tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			if r.cfg.OnRefusal != nil && refusedCertificate(err) {
				r.cfg.OnRefusal(from.String())
			}
			r.warn("handshake", "syslog TLS handshake failed", "sender", from.String(), "err", err)
			return
		}
		conn = tc
	}
	var tlsName string
	if tc, ok := conn.(*tls.Conn); ok && r.cfg.OnTLSName != nil {
		tlsName = tc.ConnectionState().ServerName
	}
	fr := newFramer(connReader{c: conn, cs: cs, idle: r.cfg.IdleTimeout, msg: r.cfg.MessageTimeout}, r.cfg.MaxMessageSize)
	fr.mark = func(inMessage bool) {
		if inMessage {
			cs.msgStart.Store(time.Now().UnixNano())
		} else {
			cs.msgStart.Store(0)
		}
	}
	for {
		msg, err := fr.Next()
		switch {
		case err == nil:
			r.handle(ctx, msg, from, proto, true)
			if tlsName != "" {
				r.cfg.OnTLSName(tlsName)
				tlsName = ""
			}
		case errors.Is(err, errTooLarge):
			r.tooLarge.Add(1)
		case errors.Is(err, errFraming):
			r.badFraming.Add(1)
			r.warn("framing", "closed a syslog connection that sent an impossible octet count", "sender", from.String())
			return
		default:
			return // closed, idle too long, or stopping
		}
	}
}

// allowed reports whether a may send syslog: it is in syslog.allow, or,
// while that is empty, a local address (see LocalSender).
func (r *Receiver) allowed(a netip.Addr) bool {
	if len(r.cfg.Allow) == 0 {
		return LocalSender(a)
	}
	for _, p := range r.cfg.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// LocalSender reports whether a is an address syslog is taken from while
// syslog.allow is empty (SH-20): this computer (loopback), a private
// network (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7) or a
// link-local one (169.254.0.0/16, fe80::/10). A sender on the internet
// must be listed in syslog.allow; 0.0.0.0/0 and ::/0 there take every
// sender.
func LocalSender(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}

// rejectSender counts a sender outside the allow list, logging at most
// once a minute rather than per message.
func (r *Receiver) rejectSender(a netip.Addr) {
	r.notAllowed.Add(1)
	r.rejMu.Lock()
	r.lastNotAllowed = a
	r.rejMu.Unlock()
	if len(r.cfg.Allow) == 0 {
		r.warn("allow", "dropped syslog from a sender on a public address: while syslog.allow is empty, syslog is taken only from private, loopback and link-local addresses. "+
			"If this device should send, add its address or range to syslog.allow (Allowed senders on the Settings page, or signalith.yaml); "+
			"0.0.0.0/0 and ::/0 take every sender (logged once a minute)",
			"sender", a.String(), "dropped_so_far", r.notAllowed.Load())
		return
	}
	r.warn("allow", "dropped syslog from a sender outside syslog.allow (logged once a minute)", "sender", a.String(), "dropped_so_far", r.notAllowed.Load())
}

// SetMaxAge changes how old a message's own timestamp may be and still be
// the event time, while the receiver runs, as when the shared retention
// policies change; zero or less is ignored.
func (r *Receiver) SetMaxAge(d time.Duration) {
	if d > 0 {
		r.maxAge.Store(int64(d))
	}
}

// handle parses one message and queues its event. wait says whether to
// wait for room in the queue (TCP) or drop the message when it is full
// (UDP).
func (r *Receiver) handle(ctx context.Context, data []byte, from netip.Addr, proto string, wait bool) {
	// A message that stops the parser is dropped rather than crashing the
	// server: handle runs on its own goroutine, where a panic is fatal.
	defer func() {
		if p := recover(); p != nil {
			r.dropped.Add(1)
			r.warn("parse", "dropped a syslog message that stopped the parser (logged once a minute)", "sender", from.String(), "panic", fmt.Sprint(p))
		}
	}()
	now := r.now()
	m := Parse(data, now)
	if m.Raw == "" {
		return
	}
	maxAge := time.Duration(r.maxAge.Load())
	ev := m.Event(from, now, maxAge)
	if r.Custom != nil {
		r.Custom(&m, &ev)
	}
	r.names.limit(ev, from, now, maxAge)
	r.received.Add(1)
	r.lastMessage.Store(now.UnixNano())
	r.senders.seen(from, m.Hostname, proto, now)
	if !r.enqueue(ctx, queued{ev: ev, size: int64(2*len(m.Raw) + 512)}, wait) {
		r.dropped.Add(1)
	}
}

// enqueue puts an event on the queue, which is bounded both in events and
// in (estimated) bytes.
func (r *Receiver) enqueue(ctx context.Context, q queued, wait bool) bool {
	for {
		if r.queuedBytes.Add(q.size) <= r.cfg.QueueBytes {
			if wait {
				select {
				case r.queue <- q:
					return true
				case <-ctx.Done():
					r.queuedBytes.Add(-q.size)
					return false
				}
			}
			select {
			case r.queue <- q:
				return true
			default:
				r.queuedBytes.Add(-q.size)
				return false
			}
		}
		r.queuedBytes.Add(-q.size)
		if !wait {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// ---- writing ----

// write sends queued events in batches: when a batch is full or every
// FlushInterval. When the queue closes it sends the rest and finishes.
func (r *Receiver) write(ctx context.Context) {
	defer close(r.done)
	if r.cfg.Ready != nil {
		select {
		case <-r.cfg.Ready:
		case <-ctx.Done():
		}
	}
	defer r.drainCancel()
	tick := time.NewTicker(r.cfg.FlushInterval)
	defer tick.Stop()
	batch := make([]ingest.Event, 0, r.cfg.BatchSize)
	flush := func() {
		if len(batch) > 0 {
			r.send(batch)
			clear(batch)
			batch = batch[:0]
		}
		// Count the interval from the end of this write, so a slow write
		// is not followed straight away by a tiny batch.
		tick.Reset(r.cfg.FlushInterval)
	}
	for {
		select {
		case q, ok := <-r.queue:
			if !ok {
				flush()
				return
			}
			r.queuedBytes.Add(-q.size)
			if r.drain.Err() != nil && r.spool == nil {
				// Stopping, and out of time to write: what is left is lost.
				// With a spool, it is kept there (see send).
				r.dropped.Add(1)
				continue
			}
			batch = append(batch, q.ev)
			if len(batch) >= r.cfg.BatchSize {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}

func (r *Receiver) ready() bool {
	if r.cfg.Ready == nil {
		return true
	}
	select {
	case <-r.cfg.Ready:
		return true
	default:
		return false
	}
}

// send writes one batch. Events OpenSearch refuses for now (it is down,
// too busy, or blocks writes; see ingest.TemporaryError) go to the spool,
// to be written later by replay; while it refuses whole writes, later
// batches go straight there, so a down OpenSearch cannot back up the
// receiver.
// Events it refuses for good, and all of them when there is no spool, are
// counted (write_failed here, and "failed" in the ingest stats) and
// logged at most once a minute.
func (r *Receiver) send(batch []ingest.Event) {
	if !r.ready() || r.drain.Err() != nil {
		// Stopping before OpenSearch was ever ready, or out of time.
		if !r.keep(batch) {
			r.dropped.Add(int64(len(batch)))
		}
		return
	}
	if r.spool != nil {
		// Each event has its document ID from the first write on, the
		// same when it is spooled and written again, so a write that
		// OpenSearch stored but answered with an error (a timeout, a
		// reset connection) is not stored twice: the second write is
		// refused as a conflict and counted as a duplicate.
		for i := range batch {
			if batch[i].ID == "" {
				batch[i].ID = rand.Text()
			}
		}
		if r.blocked.Load() && r.keep(batch) {
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.drain, writeTimeout)
	defer cancel()
	res, err := r.sink.IngestEvents(ctx, batch)
	if err != nil {
		if ingest.TemporaryError(err) && r.keep(batch) {
			r.blocked.Store(true)
			r.warn("spool", "OpenSearch is not taking syslog events for now; keeping them in the spool on disk to write later", "events", len(batch), "err", err)
			return
		}
		r.writeFailed.Add(int64(len(batch)))
		r.warn("write", "could not write syslog events to OpenSearch; they were dropped", "events", len(batch), "err", err)
		return
	}
	r.stored.Add(int64(res.Indexed))
	failed := res.Rejected
	if len(res.TemporaryAt) > 0 && r.keep(pick(batch, res.TemporaryAt)) {
		// Not blocked: OpenSearch answered, and refusals of single
		// events (a full disk refuses every one) must not send every
		// later batch to the spool behind them (ING3-02).
		failed -= len(res.TemporaryAt)
		r.warn("spool", "OpenSearch refused some syslog events for now; keeping them in the spool on disk to write later", "events", len(res.TemporaryAt), "first", firstReason(res, true))
	}
	// Errors lists only the first few; Rejected counts them all.
	if failed > 0 {
		r.writeFailed.Add(int64(failed))
		r.warn("rejected", "OpenSearch rejected some syslog events", "rejected", failed, "first", firstReason(res, false))
	}
}

// keep puts events in the spool, and reports whether it took them (or
// dropped them because it is full, which it counts). Without a spool, or
// when it cannot be written, it takes none.
func (r *Receiver) keep(events []ingest.Event) bool {
	if r.spool == nil || len(events) == 0 {
		return false
	}
	dropped, err := r.spool.add(events)
	if dropped > 0 {
		r.warn("spool-full", "the syslog spool is full; dropped the oldest batches in it to make room (see syslog.spool_mb)", "events", dropped, "max_bytes", r.spool.max)
	}
	if err != nil {
		r.warn("spool-write", "could not write syslog events to the spool on disk", "events", len(events), "err", err)
		return false
	}
	return true
}

// pick returns the events at the positions given.
func pick(events []ingest.Event, at []int) []ingest.Event {
	out := make([]ingest.Event, 0, len(at))
	for _, i := range at {
		if i >= 0 && i < len(events) {
			out = append(out, events[i])
		}
	}
	return out
}

// firstReason returns the reason of the first event OpenSearch refused
// for now (temporary) or for good, as far as res lists them.
func firstReason(res *ingest.Result, temporary bool) string {
	for _, e := range res.Errors {
		if ingest.Temporary(e) == temporary {
			return e.Reason
		}
	}
	if len(res.Errors) > 0 {
		return res.Errors[0].Reason
	}
	return ""
}

// replay writes the spooled batches, oldest first: those an earlier run
// left as soon as OpenSearch is ready, and the others once a batch went
// to the spool. While OpenSearch refuses them it waits between tries,
// from replayMinWait up to replayMaxWait. It stops when ctx ends.
func (r *Receiver) replay(ctx context.Context) {
	defer r.replaying.Done()
	if r.cfg.Ready != nil {
		select {
		case <-r.cfg.Ready:
		case <-ctx.Done():
			return
		}
	}
	var wait time.Duration
	for {
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
		if r.replayAll(ctx) {
			r.blocked.Store(false)
			select {
			case <-ctx.Done():
				return
			case <-r.spool.kick:
			}
			// A batch went to the spool because OpenSearch refused it
			// just now: give it a moment.
			wait = r.replayMin
			continue
		}
		if ctx.Err() != nil {
			return
		}
		wait = min(max(2*wait, r.replayMin), r.replayMax)
	}
}

// maxReplayTries and minGiveUpAge bound how long the spool keeps an event
// OpenSearch refuses for now for a reason about the event (one that is
// not ingest.Busy) while it takes other events: it gives up on it once
// maxReplayTries replays were refused so and the first of them is
// minGiveUpAge old, so it does not stay in the spool forever. Refusals
// because of OpenSearch's load or room (ingest.Busy: too busy, a full
// disk, the shard limit) never count, nor do replays while OpenSearch
// takes nothing, so neither an outage, a cluster out of shards nor a
// sender flooding OpenSearch makes the spool give up on anything.
const (
	maxReplayTries = 20
	minGiveUpAge   = 24 * time.Hour
)

// replayMisses is how many batches in a row a replay tries that
// OpenSearch refuses entirely, while it has taken nothing, before it
// waits: OpenSearch refuses everything (a full disk), and trying the
// whole spool would only rewrite it.
const replayMisses = 2

// heldBatch is a batch a replay left as it was, before OpenSearch took
// anything in the pass, and the positions of its events whose refusal
// was about the event (not ingest.Busy).
type heldBatch struct {
	f  spoolFile
	at []int
}

// replayAll writes the spooled batches, oldest first, and reports
// whether the spool is empty after; false when OpenSearch refused a
// write as a whole, or some events in it for now. A batch whose events
// are refused for now does not hold back the newer ones: they are
// written after it, and while OpenSearch takes other events (in this
// pass, or new batches since the last pass), each refusal about the
// event counts as a try (see maxReplayTries).
func (r *Receiver) replayAll(ctx context.Context) bool {
	before := r.storedSeen
	defer func() { r.storedSeen = r.stored.Load() }()
	progress := false
	credit := func() bool { return progress || r.stored.Load() != before }
	var after uint64
	misses := 0
	var held []heldBatch
	for {
		f, ok := r.spool.nextAfter(after)
		if !ok {
			break
		}
		after = f.seq
		out := r.replayOne(ctx, f, credit())
		if out.refused {
			return false
		}
		// OpenSearch answered: new batches go to it.
		r.blocked.Store(false)
		if out.stored > 0 {
			progress, misses = true, 0
		}
		if out.left == 0 {
			continue
		}
		if len(out.held) > 0 {
			held = append(held, heldBatch{f: f, at: out.held})
		}
		if out.stored == 0 && !credit() {
			if misses++; misses >= replayMisses {
				break
			}
		}
	}
	if credit() {
		// Batches refused before OpenSearch took anything in this pass.
		for _, h := range held {
			r.countTry(h)
		}
	}
	return r.spool.empty()
}

// replayResult is what replayOne did with a batch: how many events it
// stored, how many stay in the spool, the positions of those whose try
// was not counted but would be with credit (held), and whether
// OpenSearch refused the write as a whole.
type replayResult struct {
	stored, left int
	held         []int
	refused      bool
}

// replayOne writes one spooled batch. Events OpenSearch refused for now
// stay in the spool; when credit (OpenSearch takes other events) or the
// write stored some, each refused for a reason about the event counts a
// try, and those out of tries are taken out, counted and logged.
func (r *Receiver) replayOne(ctx context.Context, f spoolFile, credit bool) replayResult {
	events, tries, bad, err := r.spool.readTries(f)
	if err != nil {
		r.writeFailed.Add(int64(f.events))
		r.warn("spool-read", "could not read a batch of syslog events from the spool; it was dropped", "events", f.events, "err", err)
		r.spool.done(f, 0, nil)
		return replayResult{}
	}
	r.writeFailed.Add(int64(bad))
	if len(events) == 0 {
		r.spool.done(f, 0, nil)
		return replayResult{}
	}
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	res, err := r.sink.IngestEvents(wctx, events)
	if err != nil {
		if ingest.TemporaryError(err) {
			r.spool.release()
			r.warn("replay", "OpenSearch is still not taking syslog events; the spool will try again", "err", err)
			return replayResult{refused: true}
		}
		r.writeFailed.Add(int64(len(events)))
		r.warn("write", "could not write syslog events from the spool to OpenSearch; they were dropped", "events", len(events), "err", err)
		r.spool.done(f, 0, nil)
		return replayResult{}
	}
	rest := pick(events, res.TemporaryAt)
	restTries := pickTries(tries, res.TemporaryAt)
	// Which of rest were refused for a reason about the event.
	about := make([]bool, len(rest))
	var aboutAt []int
	for i, p := range res.TemporaryAt {
		if !slices.Contains(res.BusyAt, p) {
			about[i] = true
			aboutAt = append(aboutAt, p)
		}
	}
	failed := res.Rejected - len(rest)
	if failed > 0 {
		r.writeFailed.Add(int64(failed))
		r.warn("rejected", "OpenSearch rejected some syslog events", "rejected", failed, "first", firstReason(res, false))
	}
	stored := len(events) - len(rest) - failed
	counted := (credit || stored > 0) && len(aboutAt) > 0
	if len(rest) > 0 && !counted && stored == 0 && failed == 0 && bad == 0 {
		// Nothing changed: the batch stays as it is.
		r.spool.release()
		out := replayResult{left: len(rest)}
		if !credit && stored == 0 {
			out.held = aboutAt
		}
		return out
	}
	gaveUp := 0
	if counted {
		rest, restTries, gaveUp = r.tryOnce(rest, restTries, about, firstReason(res, true))
	}
	if err := r.spool.doneTries(f, stored, rest, restTries, gaveUp); err != nil {
		r.writeFailed.Add(int64(len(rest)))
		r.warn("spool-write", "could not write syslog events to the spool on disk", "events", len(rest), "err", err)
		return replayResult{stored: stored}
	}
	if len(rest) > 0 {
		r.warn("replay", "OpenSearch refused some syslog events from the spool for now; the spool will try again", "events", len(rest), "first", firstReason(res, true))
	}
	out := replayResult{stored: stored, left: len(rest)}
	if !counted && !credit && stored == 0 {
		out.held = aboutAt
	}
	return out
}

// tryOnce counts a try for each event whose count is true, and returns
// the events with tries left, their tries, and how many it gave up on
// (counted in write_failed, and logged with why): those refused in
// maxReplayTries counted tries, the first minGiveUpAge ago or more.
func (r *Receiver) tryOnce(events []ingest.Event, tries []replayTry, count []bool, why string) ([]ingest.Event, []replayTry, int) {
	now := r.now()
	var keep []ingest.Event
	var keepTries []replayTry
	gaveUp := 0
	for i, ev := range events {
		var t replayTry
		if i < len(tries) {
			t = tries[i].sane(now)
		}
		if i < len(count) && count[i] {
			if t.n == 0 {
				t.first = now
			}
			t.n++
			if t.n >= maxReplayTries && now.Sub(t.first) >= minGiveUpAge {
				gaveUp++
				continue
			}
		}
		keep = append(keep, ev)
		keepTries = append(keepTries, t)
	}
	if gaveUp > 0 {
		r.writeFailed.Add(int64(gaveUp))
		r.warn("spool-gave-up", "OpenSearch kept refusing some syslog events from the spool, for a reason about each event, while it took others; they were taken out of the spool and not stored",
			"events", gaveUp, "tries", maxReplayTries, "since", minGiveUpAge.String(), "first", why)
	}
	return keep, keepTries, gaveUp
}

// countTry counts a try for the events of a held batch whose refusal was
// about the event, once OpenSearch took other events in the same pass.
func (r *Receiver) countTry(h heldBatch) {
	f, ok := r.spool.take(h.f)
	if !ok {
		return
	}
	events, tries, _, err := r.spool.readTries(f)
	if err != nil || len(events) == 0 || f.size != h.f.size {
		// Gone, or written again since: its positions no longer hold.
		r.spool.release()
		return
	}
	count := make([]bool, len(events))
	for _, p := range h.at {
		if p >= 0 && p < len(count) {
			count[p] = true
		}
	}
	rest, restTries, gaveUp := r.tryOnce(events, tries, count, "")
	if err := r.spool.doneTries(f, 0, rest, restTries, gaveUp); err != nil {
		r.writeFailed.Add(int64(len(rest)))
		r.warn("spool-write", "could not write syslog events to the spool on disk", "events", len(rest), "err", err)
	}
}

// pickTries returns the tries at the positions given.
func pickTries(tries []replayTry, at []int) []replayTry {
	out := make([]replayTry, 0, len(at))
	for _, i := range at {
		var t replayTry
		if i >= 0 && i < len(tries) {
			t = tries[i]
		}
		out = append(out, t)
	}
	return out
}

// warn logs a problem at most once a minute per kind.
func (r *Receiver) warn(kind, msg string, args ...any) {
	now := time.Now()
	r.warnMu.Lock()
	last, seen := r.warned[kind]
	if seen && now.Sub(last) < time.Minute {
		r.warnMu.Unlock()
		return
	}
	r.warned[kind] = now
	r.warnMu.Unlock()
	r.log.Warn(msg, args...)
}

// ---- stats ----

// Stats returns the receiver's counters. A nil receiver (syslog off)
// reports enabled false.
func (r *Receiver) Stats() Stats {
	if r == nil {
		return Stats{Listeners: []Listener{}, Allow: []string{}, Senders: []Sender{}}
	}
	s := Stats{
		Enabled:     true,
		Listeners:   append([]Listener{}, r.listeners...),
		Allow:       make([]string, 0, len(r.cfg.Allow)),
		Received:    r.received.Load(),
		Dropped:     r.dropped.Load(),
		WriteFailed: r.writeFailed.Load(),
		RejectedBy: Rejections{
			NotAllowed:         r.notAllowed.Load(),
			TooLarge:           r.tooLarge.Load(),
			BadFraming:         r.badFraming.Load(),
			TooManyConnections: r.tooMany.Load(),
			TooManyFromSender:  r.tooManyFromSender.Load(),
		},
		Queued:  len(r.queue),
		Senders: r.senders.list(),
	}
	if n, ok := udpKernelDrops(r.udpID); ok {
		// Kept, as the count goes when the socket is closed.
		r.kernelDropped.Store(n)
	}
	s.UDPKernelDropped = r.kernelDropped.Load()
	sp := r.spool.stats()
	s.Spooled, s.Replayed, s.SpoolDropped, s.SpoolGaveUp = sp.spooled, sp.replayed, sp.dropped, sp.gaveUp
	s.SpoolEvents, s.SpoolBytes, s.SpoolMaxBytes, s.SpoolSkipped = sp.events, sp.bytes, sp.max, sp.skipped
	for _, p := range r.cfg.Allow {
		if p.IsSingleIP() {
			s.Allow = append(s.Allow, p.Addr().String())
		} else {
			s.Allow = append(s.Allow, p.String())
		}
	}
	r.rejMu.Lock()
	if r.lastNotAllowed.IsValid() {
		s.LastNotAllowed = r.lastNotAllowed.String()
	}
	r.rejMu.Unlock()
	for _, pl := range r.proxyLns {
		s.RejectedBy.ProxyUntrusted += pl.Untrusted()
	}
	s.Rejected = s.RejectedBy.ProxyUntrusted + s.RejectedBy.NotAllowed + s.RejectedBy.TooLarge + s.RejectedBy.BadFraming + s.RejectedBy.TooManyConnections + s.RejectedBy.TooManyFromSender
	if ns := r.lastMessage.Load(); ns > 0 {
		s.LastMessage = time.Unix(0, ns).UTC()
	}
	r.mu.Lock()
	s.Connections = len(r.conns)
	r.mu.Unlock()
	return s
}

// Traffic is how many messages this receiver took in and when the last
// came, read without locks so a heartbeat never waits on the receiver.
func (r *Receiver) Traffic() (received int64, last time.Time) {
	if r == nil {
		return 0, time.Time{}
	}
	if ns := r.lastMessage.Load(); ns > 0 {
		last = time.Unix(0, ns).UTC()
	}
	return r.received.Load(), last
}

// senderTable keeps the most recent senders, evicting the one heard from
// longest ago when full.
type senderTable struct {
	mu  sync.Mutex
	max int
	m   map[netip.Addr]*Sender
}

func (t *senderTable) seen(a netip.Addr, host, proto string, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.m[a]
	if s == nil {
		if len(t.m) >= t.max {
			var oldest netip.Addr
			for k, v := range t.m {
				if !oldest.IsValid() || v.LastSeen.Before(t.m[oldest].LastSeen) {
					oldest = k
				}
			}
			delete(t.m, oldest)
		}
		s = &Sender{Address: a.String()}
		t.m[a] = s
	}
	s.Messages++
	s.LastSeen = at.UTC()
	s.Protocol = proto
	// Capped like the event's host, and copied so the table does not keep
	// the whole message alive.
	if host = truncate(host, maxHostLen); host != "" && host != s.Host {
		s.Host = strings.Clone(host)
	}
}

func (t *senderTable) list() []Sender {
	t.mu.Lock()
	out := make([]Sender, 0, len(t.m))
	for _, s := range t.m {
		out = append(out, *s)
	}
	t.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].Address < out[j].Address
	})
	return out
}

// nameBudget limits the distinct vendor-specific field names (cef_*,
// sd_*) each daily index gets, and each sender's share of them. Events go
// to an index by their own day, which can be up to MaxAge back or a day
// ahead, so the budget is kept per index rather than per receive day; names
// over it are dropped and stay in the raw message.
type nameBudget struct {
	mu        sync.Mutex
	perIndex  int
	perSender int
	// servers is how many servers share the budget; nil is one.
	servers func() int
	indices map[string]*indexNames // by model and day
}

// shares returns this server's share of the per-index budget, and the most
// one sender may take of it: an equal part for each server, at least
// minExtraNamesPerServer, and a sender never more than the index's share.
func (b *nameBudget) shares() (perIndex, perSender int) {
	n := 1
	if b.servers != nil {
		n = b.servers()
	}
	if n <= 1 {
		return b.perIndex, b.perSender
	}
	perIndex = max(minExtraNamesPerServer, b.perIndex/n)
	return perIndex, min(b.perSender, perIndex)
}

type indexNames struct {
	day     string
	names   map[string]struct{}
	senders map[netip.Addr]int // names each sender (clientaddr.Key) added
}

func newNameBudget(perIndex, perSender int) nameBudget {
	return nameBudget{perIndex: perIndex, perSender: perSender, indices: map[string]*indexNames{}}
}

func (b *nameBudget) limit(ev ingest.Event, from netip.Addr, now time.Time, maxAge time.Duration) {
	day := ev.Time.UTC().Format("2006.01.02")
	key := ev.Model + "/" + day
	sender := clientaddr.Key(from)
	perIndex, perSender := b.shares()
	b.mu.Lock()
	defer b.mu.Unlock()
	ix := b.indices[key]
	for k := range ev.Fields {
		if !isExtra(k) {
			continue
		}
		if ix == nil {
			ix = b.add(key, day, now, maxAge)
		}
		if _, ok := ix.names[k]; ok {
			continue
		}
		if len(ix.names) >= perIndex || ix.senders[sender] >= perSender {
			delete(ev.Fields, k)
			continue
		}
		ix.names[k] = struct{}{}
		ix.senders[sender]++
	}
}

// add starts the budget of an index, forgetting indices no event can be
// written to any more.
func (b *nameBudget) add(key, day string, now time.Time, maxAge time.Duration) *indexNames {
	oldest := now.Add(-maxAge - 24*time.Hour).UTC().Format("2006.01.02")
	for k, ix := range b.indices {
		if ix.day < oldest {
			delete(b.indices, k)
		}
	}
	ix := &indexNames{day: day, names: map[string]struct{}{}, senders: map[netip.Addr]int{}}
	b.indices[key] = ix
	return ix
}

// refusedCertificate reports whether a TLS handshake failed because the
// sender does not trust the certificate it was shown (see
// httpserver.RefusedCertificate).
func refusedCertificate(err error) bool {
	msg := err.Error()
	if i := strings.LastIndex(msg, "remote error: tls: "); i >= 0 {
		msg = msg[i:]
	} else if i := strings.LastIndex(msg, "local error: tls: "); i >= 0 {
		msg = msg[i:]
	}
	return httpserver.RefusedCertificate(msg)
}
