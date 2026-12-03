// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// While OpenSearch refuses writes (its disk is full) nobody can renew or
// take the job lease, so its holder keeps it frozen and runs only the
// delete-only jobs: the retention disk guard. If that holder is gone
// meanwhile (it crashed, or its computer did), the lease still names it
// and nobody would free space. A standby then runs the delete-only jobs
// in its place (a rescue), without writing anything:
//
//   - only after the lease has stood unchanged for the takeover time,
//   - only when Lease.Rescue says the holder is gone and this server is
//     the one to stand in (Node.mayRescue: the holder has not answered at
//     its address for the takeover time, and every eligible server with a
//     lower node id is gone too; or the lease is this server's own, which
//     ran out while frozen, or its previous process's),
//   - only while a read shows the lease unchanged and writes are refused,
//     confirmed before every step that changes data (Check) and on a fence
//     timer of its own,
//   - and the lease keeps its holder and epoch: once writes work again
//     the rescue stops, and the lease is taken over as usual, after the
//     takeover time and with a new epoch.

// rescueStep starts, confirms or stops a rescue after the watcher's read
// of the lease (ver, doc, found), sent at sent. mayRun says whether this
// server may run the jobs, and notWhy why not. It reports whether this
// server runs a rescue now.
func (l *Lease) rescueStep(refused, found bool, ver store.Version, doc LeaseDoc, obs observation, mayRun bool, notWhy string,
	sent time.Duration, sentWall time.Time) bool {
	now := l.Clock.Mono()
	want, why, stopWhy := false, "", "OpenSearch takes writes again"
	switch {
	case l.Rescue == nil || !refused:
	case !found || doc.Holder == "":
		stopWhy = "nobody holds the job lease"
	case !mayRun:
		why, stopWhy = notWhy, notWhy
	case now-obs.first < l.Timing.Takeover:
		// Not yet: the holder may simply not have been able to renew.
		stopWhy = "the job lease changed"
	case !l.guard(doc, false):
		l.mu.Lock()
		why = l.cannot
		l.mu.Unlock()
		stopWhy = why
	default:
		want, why = l.Rescue(doc)
		stopWhy = why
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rescueWhy = why
	if !want || l.state != standby {
		l.stopRescueLocked(stopWhy)
		return false
	}
	if r := l.rescue; r != nil && !r.ver.Same(ver) {
		l.stopRescueLocked("the job lease changed")
	}
	if l.rescue == nil {
		l.startRescueLocked(ver, doc, sent, sentWall)
	} else {
		l.rescue.confirmed, l.rescue.confirmedWall = sent, sentWall
	}
	return true
}

// startRescueLocked starts the delete-only jobs in place of the holder
// of doc, once jobs cancelled earlier have finished. The caller holds
// l.mu.
func (l *Lease) startRescueLocked(ver store.Version, doc LeaseDoc, sent time.Duration, sentWall time.Time) {
	base := l.base
	if base == nil {
		base = context.Background()
	}
	rs := newRunSet(base, doc.Epoch)
	r := &rescueRun{ver: ver, doc: doc, confirmed: sent, confirmedWall: sentWall, run: rs, stop: make(chan struct{})}
	l.rescue = r
	go l.rescueFence(r)
	l.log().Warn("OpenSearch refuses writes and the server that holds the background jobs is gone: "+
		"this server runs the retention disk guard in its place until writes work again", "holder", holderName(doc), "epoch", doc.Epoch)
	waitFor := append([]*runSet(nil), l.draining...)
	go func() {
		for _, d := range waitFor {
			d.wait()
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.draining = removeSet(l.draining, waitFor)
		if l.rescue != r {
			return
		}
		// Frozen: only the emergency jobs start.
		rs.start(l.jobs, true)
	}()
	l.changed()
}

// stopRescueLocked stops a rescue, if one runs: its jobs are cancelled at
// once, without waiting for them. The caller holds l.mu.
func (l *Lease) stopRescueLocked(why string) {
	r := l.rescue
	if r == nil {
		return
	}
	l.rescue = nil
	close(r.stop)
	r.run.cancel()
	l.draining = append(l.draining, r.run)
	l.log().Info("this server stopped running the retention disk guard in place of the server that holds the background jobs",
		"holder", holderName(r.doc), "why", why)
	l.changed()
}

// rescueValidLocked reports whether a rescue runs and was confirmed less
// than Fence ago, the computer not suspended since. The caller holds
// l.mu.
func (l *Lease) rescueValidLocked() bool {
	r := l.rescue
	if r == nil {
		return false
	}
	elapsed := l.Clock.Mono() - r.confirmed
	if elapsed >= l.Timing.Fence {
		return false
	}
	wallElapsed := l.Clock.Now().Sub(r.confirmedWall)
	return wallElapsed < l.Timing.Fence || wallElapsed-elapsed < 5*time.Second
}

// rescueFence stops rescue r once it was not confirmed for the fence
// time, on a timer of its own, as fence does for a holding.
func (l *Lease) rescueFence(r *rescueRun) {
	for {
		l.mu.Lock()
		if l.rescue != r {
			l.mu.Unlock()
			return
		}
		if !l.rescueValidLocked() {
			l.stopRescueLocked("OpenSearch could not be read to confirm the job lease")
			l.mu.Unlock()
			return
		}
		now := l.Clock.Mono()
		wake := min(r.confirmed+l.Timing.Fence, now+time.Second)
		l.mu.Unlock()
		select {
		case <-r.stop:
			return
		case <-l.Clock.Until(wake):
		}
	}
}

// checkRescue is Check during a rescue: the rescue is still valid,
// OpenSearch still refuses writes, a fresh read shows the lease unchanged,
// and Rescue still says this server stands in for its holder.
func (l *Lease) checkRescue(ctx context.Context) error {
	l.mu.Lock()
	r, valid := l.rescue, l.rescueValidLocked()
	l.mu.Unlock()
	if r == nil || !valid || l.WritesRefused == nil || !l.WritesRefused() || l.Rescue == nil {
		return ErrNotHolder
	}
	c, index := l.Target()
	if c == nil {
		return ErrNotHolder
	}
	rctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	_, ver, found, err := c.Get(rctx, index, leaseID)
	if err != nil {
		return fmt.Errorf("could not confirm that the server that holds the background jobs is still gone: %w", err)
	}
	if !found || !ver.Same(r.ver) {
		return ErrNotHolder
	}
	if ok, _ := l.Rescue(r.doc); !ok {
		return ErrNotHolder
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rescue != r || !l.rescueValidLocked() {
		return ErrNotHolder
	}
	return nil
}

// ProbeNodeParam is the query parameter of /livez that names the server
// a probe means to reach. The server with that node id says it is the
// one with ProbeNodeHeader, set to its node id; another one answers
// ProbeOtherNode, so a probe that reaches another server behind the same
// address (a load balancer) does not take it for the one it meant.
const (
	ProbeNodeParam  = "node"
	ProbeNodeHeader = "Signalith-Node"
	ProbeOtherNode  = http.StatusMisdirectedRequest
)

// Probe errors that say nothing either way: something answers at the
// address, but it does not show it is the server meant. They neither
// count as an answer of that server nor as it being gone.
var (
	// ErrProbeOtherNode: another server answered at the address, which
	// many servers share (server.node_url is a load balancer's).
	ErrProbeOtherNode = errors.New("another server answers at this address")
	// ErrProbeUnsure: a server that does not say which one it is (an
	// older version, one that is starting), a certificate this server
	// cannot verify, or any other answer, such as a proxy's error page or a
	// sign-in prompt, that cannot be told to come from the server meant.
	ErrProbeUnsure = errors.New("what answers does not show which server it is")
)

// probeUnsure reports whether a probe error says nothing either way.
func probeUnsure(err error) bool {
	return errors.Is(err, ErrProbeOtherNode) || errors.Is(err, ErrProbeUnsure)
}

// HTTPProbe returns a probe that asks /livez at a server's node URL
// whether that server runs, for Settings.Probe. It returns nil only when
// the server meant answers and says so (ProbeNodeHeader names its node
// id). Another server at the address (ProbeOtherNode), a Signalith that
// does not say which server it is, a certificate this server cannot
// verify, a TLS alert or a plain HTTP reply to the TLS hello, and any
// other HTTP answer (a reverse proxy's 502, a front that
// asks to sign in or does not route /livez) return an error that wraps
// ErrProbeOtherNode or ErrProbeUnsure: they show neither that it runs nor
// that it is gone, since something in front may answer so while the
// server runs. Only no answer at all (nothing listens, or nothing answers
// in time, as for a server that is hung though its computer still
// accepts connections) counts as the server being gone.
// roots returns the certificate authorities to trust, nil for the
// system's.
func HTTPProbe(roots func() *x509.CertPool) func(ctx context.Context, nodeID, nodeURL string) error {
	return func(ctx context.Context, nodeID, nodeURL string) error {
		u, err := url.Parse(nodeURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return fmt.Errorf("%q is not a web address", nodeURL)
		}
		u.Path = strings.TrimSuffix(u.Path, "/") + "/livez"
		u.RawQuery = url.Values{ProbeNodeParam: {nodeID}}.Encode()
		var pool *x509.CertPool
		if roots != nil {
			pool = roots()
		}
		client := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
				Proxy:             nil,
				DisableKeepAlives: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		defer client.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			if cert := (*tls.CertificateVerificationError)(nil); errors.As(err, &cert) || answeredTLS(err) {
				return fmt.Errorf("%w: %v", ErrProbeUnsure, err)
			}
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusOK && resp.Header.Get(ProbeNodeHeader) == nodeID:
			return nil
		case resp.StatusCode == ProbeOtherNode, resp.Header.Get(ProbeNodeHeader) != "":
			return fmt.Errorf("%w (%s)", ErrProbeOtherNode, nodeURL)
		case resp.StatusCode == http.StatusOK && bytes.HasPrefix(bytes.TrimSpace(body), []byte(`{"live":true`)):
			return fmt.Errorf("%w (%s)", ErrProbeUnsure, nodeURL)
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			// Something in front redirects (http:// to https://, say):
			// the probe does not follow it, so it learns nothing either way.
			return fmt.Errorf("%w (server.node_url %s redirects: %s)", ErrProbeUnsure, nodeURL, resp.Status)
		}
		return fmt.Errorf("%w (%s answers %s, not as the server meant)", ErrProbeUnsure, nodeURL, resp.Status)
	}
}

// PlainNodeURL reports whether a node URL is plain http://, over which a
// probe's answer, or its lack, proves nothing: no server stands in for one
// it reaches only so.
func PlainNodeURL(u string) bool {
	return len(u) >= 7 && strings.EqualFold(u[:7], "http://")
}

// answeredTLS reports whether a probe error shows that something at the
// address answered, though not with a reply: plain HTTP on the HTTPS port,
// a TLS alert (a version it refuses, a client certificate it asks for),
// or a connection closed or reset after it was accepted. Only a refused
// connection and no answer in time count as gone. Something that answers so is alive, so it proves nothing about
// the server meant (STO3-03).
func answeredTLS(err error) bool {
	if rec := (tls.RecordHeaderError{}); errors.As(err, &rec) {
		return true
	}
	if op := (*net.OpError)(nil); errors.As(err, &op) && !op.Timeout() &&
		(op.Op == "remote error" || op.Op == "read" || op.Op == "write") {
		// A TLS alert, or a connection reset or broken once it was made:
		// something accepted it (a TLS passthrough or SNI router with no
		// route closes it so while the server behind it runs).
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		// Closed after it was accepted.
		return true
	}
	// net/http words a plain HTTP reply to a TLS hello this way, without
	// the record header error.
	return strings.Contains(err.Error(), "server gave HTTP response to HTTPS client")
}

// probeEvery is how often, while OpenSearch refuses writes, a server
// probes the others' node URLs.
const probeEvery = 5 * time.Second

// maybeProbe starts a round of probes of the other servers' node URLs
// when one is due: only while OpenSearch refuses writes, when nobody can
// write a heartbeat. Otherwise it forgets what earlier rounds found.
func (n *Node) maybeProbe(ctx context.Context) {
	n.mu.Lock()
	probe := n.settings.Probe
	if !n.writesRefused || probe == nil {
		for _, m := range n.members {
			m.silent, m.probed, m.unsure = false, false, false
		}
		n.probeNext = 0
		n.mu.Unlock()
		return
	}
	now := n.clock.Mono()
	if n.probing || now < n.probeNext {
		n.mu.Unlock()
		return
	}
	targets := map[string]string{}
	for id, m := range n.members {
		if id != n.ID() && m.hb.NodeURL != "" {
			targets[id] = m.hb.NodeURL
		}
	}
	n.probing = true
	n.mu.Unlock()
	go n.probeRound(ctx, probe, targets, now)
}

// probeRound probes targets (node id to node URL), sent at sent, and
// records which answered.
func (n *Node) probeRound(ctx context.Context, probe func(context.Context, string, string) error, targets map[string]string, sent time.Duration) {
	type result struct {
		id  string
		err error
	}
	out := make(chan result, len(targets))
	for id, u := range targets {
		go func() {
			pctx, cancel := context.WithTimeout(ctx, requestTimeout)
			defer cancel()
			out <- result{id, probe(pctx, id, u)}
		}()
	}
	results := map[string]error{}
	for range targets {
		r := <-out
		results[r.id] = r.err
	}
	n.mu.Lock()
	for id, err := range results {
		m := n.members[id]
		if m == nil || m.hb.NodeURL != targets[id] {
			continue
		}
		m.probed = true
		switch {
		case err == nil:
			m.silent, m.unsure = false, false
		case probeUnsure(err):
			// Something answered, but not as this server: that is no
			// sign it runs, nor that it is gone, so it ends a run of
			// unanswered probes. A server whose address only ever reaches
			// others is never stood in for.
			m.silent, m.unsure = false, true
			if errors.Is(err, ErrProbeOtherNode) && m.sharedURL != targets[id] {
				m.sharedURL = targets[id]
				n.log.Warn("another server answers at a server's address for the other servers (server.node_url), so it cannot be told whether that server runs, "+
					"and nobody stands in for it if it stops while OpenSearch refuses writes; set server.node_url on each server to its own address, not a load balancer's",
					"server", m.hb.Name, "node_url", targets[id])
			}
		case !m.silent:
			m.silent, m.silentSince, m.unsure = true, sent, false
		}
	}
	n.probing = false
	n.probeNext = n.clock.Mono() + probeEvery
	n.mu.Unlock()
	n.poke()
	n.pokeLease()
}

// silentLocked reports whether server m has not answered at its node URL
// for the takeover time. The caller holds n.mu.
func (n *Node) silentLocked(m *member) bool {
	return m.hb.NodeURL != "" && m.probed && m.silent && n.clock.Mono()-m.silentSince >= n.timing.Takeover
}

// answersLocked reports whether server m answered the last probe of its
// node URL as itself. The caller holds n.mu.
func (n *Node) answersLocked(m *member) bool {
	return m.probed && !m.silent && !m.unsure
}

// sharedLocked reports whether a probe of server m's node URL reached
// another server. The caller holds n.mu.
func (n *Node) sharedLocked(m *member) bool {
	return m.sharedURL != "" && m.sharedURL == m.hb.NodeURL
}

// mayRescue is Lease.Rescue: whether this server should run the
// delete-only jobs in place of the holder of doc, a frozen lease no
// server could renew for the takeover time, and why not. It does when it
// may run the jobs, and either doc names this server's previous process
// (its state folder was started again), or the holder has not answered at
// its node URL for the takeover time and no eligible server with a lower
// node id is up to do it.
func (n *Node) mayRescue(doc LeaseDoc) (bool, string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if ok, why := n.eligibleLocked(); !ok {
		return false, why
	}
	if n.probation {
		return false, "it started a moment ago and is making sure no other process uses its identity"
	}
	name := holderName(doc)
	if doc.Holder == n.ID() {
		// This process's own lease, which ran out while frozen (OpenSearch
		// did not answer a read in time), or the lease of the process that
		// used this state folder before, which is gone since this one
		// holds the folder: nobody else stands in for this server, which
		// answers at its address.
		if doc.HolderBoot != "" && (doc.HolderBoot == n.local.BootID || doc.HolderBoot == n.local.LastBoot) {
			return true, ""
		}
		return false, "the job lease names another process of this server"
	}
	if n.settings.Probe == nil {
		return false, fmt.Sprintf("it cannot tell whether %s still runs", name)
	}
	m := n.members[doc.Holder]
	if m == nil || m.hb.NodeURL == "" {
		return false, fmt.Sprintf("%s's address for the other servers (server.node_url) is not known, so it cannot tell whether %s still runs", name, name)
	}
	if PlainNodeURL(m.hb.NodeURL) {
		// Anyone on the path could drop the probes, or answer for it.
		return false, fmt.Sprintf("%s's address for the other servers (server.node_url) %s is plain http://, so nobody on the network can be ruled out answering for it or hiding it; set server.node_url to its https:// address", name, m.hb.NodeURL)
	}
	if !n.silentLocked(m) {
		if n.answersLocked(m) {
			return false, fmt.Sprintf("%s still answers at %s", name, m.hb.NodeURL)
		}
		if n.sharedLocked(m) {
			return false, fmt.Sprintf("other servers answer at %s's address for the other servers (server.node_url) %s, so it cannot tell whether %s still runs; set server.node_url on each server to its own address, not a load balancer's", name, m.hb.NodeURL, name)
		}
		if m.unsure {
			return false, fmt.Sprintf("what answers at %s does not show it is %s, so it cannot tell whether %s still runs; "+
				"if a reverse proxy or load balancer answers there for it, set server.node_url on %s to its own address", m.hb.NodeURL, name, name, name)
		}
		return false, fmt.Sprintf("%s has not been unreachable at %s for long enough", name, m.hb.NodeURL)
	}
	// One server stands in: the one with the lowest node id of those up
	// that would take the jobs over.
	for id, o := range n.members {
		if id == n.ID() || id == doc.Holder || id > n.ID() {
			continue
		}
		if !o.hb.LeaderEligible || o.hb.State != StateReady || o.hb.Role == RoleScanner || o.hb.CannotTakeOver != "" {
			continue
		}
		if !n.silentLocked(o) {
			return false, fmt.Sprintf("%s stands in for %s", o.hb.Name, name)
		}
	}
	return true, ""
}

// guardView is what this server knows of who runs the disk guard while
// OpenSearch refuses writes, for the full disk warning.
type guardView struct {
	// Mine is true when this server holds the lease; Rescuing when it
	// runs the disk guard in place of a holder that is gone, and SelfName
	// is its name.
	Mine, Rescuing bool
	SelfName       string
	// Unheard is how long the lease has stood unchanged, zero when less
	// than the takeover time; Answers is true when the holder answered
	// the last probe of its node URL, and Silent when it has not for the
	// takeover time.
	Unheard         time.Duration
	Answers, Silent bool
	// Why says why this server does not stand in for the holder, and
	// otherStandsIn is true when that is because another server does.
	Why           string
	otherStandsIn bool
	// Held says why this server, standing in, deletes nothing now.
	Held string
	// NoHolder is true when nobody holds the lease (none was found, or
	// it names nobody), and Refused is how long OpenSearch has refused
	// writes then: nobody can take the lease, so nobody runs the guard.
	NoHolder bool
	Refused  time.Duration
}

// UnattendedAlert is how long, while OpenSearch refuses writes, the
// holder of the background jobs may go unheard with nobody standing in
// for it before Status says so (GuardUnattended) and the log has an
// error: long enough for a holder that only paused to come back.
const UnattendedAlert = 10 * time.Minute

// unattended is how long the holder has gone unheard with nobody standing
// in for it as far as this server knows: not this one, and not another
// it would leave the rescue to, and not this one while it holds off
// (Held). With no holder at all, it is how long OpenSearch has refused
// writes. Zero when the holder answers, or this server holds the lease or
// stands in and deletes.
func (g guardView) unattended() time.Duration {
	if g.NoHolder {
		return g.Refused
	}
	if g.Mine || (g.Rescuing && g.Held == "") || g.Answers || g.Unheard == 0 || g.otherStandsIn {
		return 0
	}
	return g.Unheard
}

// guardViewLocked works out the guardView. The caller holds n.mu.
func (n *Node) guardViewLocked(view LeaseView) guardView {
	g := guardView{Mine: view.Mine, Rescuing: view.Rescuing, SelfName: n.Name(), Why: view.RescueWhy,
		otherStandsIn: strings.HasSuffix(view.RescueWhy, " stands in for "+holderName(view.Doc))}
	if g.Rescuing && n.settings.GuardHeld != nil {
		g.Held = n.settings.GuardHeld()
	}
	if !view.Mine && (!view.Found || view.Doc.Holder == "") {
		g.NoHolder = true
		if n.writesRefused {
			g.Refused = n.clock.Mono() - n.refusedSince
		}
		return g
	}
	if view.Mine {
		return g
	}
	if view.Unheard >= n.timing.Takeover {
		g.Unheard = view.Unheard
	}
	if m := n.members[view.Doc.Holder]; m != nil && view.Doc.Holder != n.ID() {
		g.Answers, g.Silent = n.answersLocked(m), n.silentLocked(m)
	}
	return g
}

// seconds words d in whole seconds, or in minutes from two minutes on.
func seconds(d time.Duration) string {
	if d >= 2*time.Minute {
		return fmt.Sprintf("%d minutes", int(d/time.Minute))
	}
	return fmt.Sprintf("%d seconds", int(d/time.Second))
}
