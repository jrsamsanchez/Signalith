// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// A server that runs the disk guard in place of a holder it takes for
// gone (StandIn) cannot fence that holder out: OpenSearch refuses the
// write that would move the lease. If the holder in fact still runs (only
// this server cannot reach it), its own guard deletes days too. So before
// deleting anything, the stand-in watches the indices for StandInWatch,
// and it deletes nothing for StandInWatch after an index it did not
// delete went away: then another guard is at work, and this one holds off
// and says why. A guard at work deletes at each of its disk checks, so it
// keeps this one out; one index deleted by hand holds it off only for a
// while.

const (
	// StandInWatch is how long a stand-in watches the indices before its
	// first delete: as long as a running guard waits between its checks
	// of the disk (less one look, so the stand-in acts at the check that
	// ends it), so a holder whose guard is at work is seen.
	StandInWatch = diskCheck - standInPoll
	// standInPoll is how often a stand-in lists the indices.
	standInPoll = 30 * time.Second
)

// standIn is what the stand-in saw.
type standIn struct {
	// since is when it started watching, zero while not standing in.
	since time.Time
	// seen is the indices at the last look, and mine those this server
	// deleted while standing in.
	seen, mine map[string]bool
	// foreign names the indices that went away last without this server
	// deleting them, and foreignAt when it saw them go.
	foreign   []string
	foreignAt time.Time
}

// standingIn reports whether this server runs retention in place of
// another (StandIn).
func (m *Manager) standingIn() bool { return m.StandIn != nil && m.StandIn() }

// watchStandIn looks at the indices while this server stands in, and
// forgets what it saw once it no longer does.
func (m *Manager) watchStandIn(ctx context.Context) {
	if !m.standingIn() {
		m.standMu.Lock()
		m.stand = standIn{}
		m.standMu.Unlock()
		return
	}
	// Only days and months of events, which a guard deletes: OpenSearch's
	// own audit retention policy deletes audit months by itself.
	list, err := m.Cluster.Indices(ctx, m.Prefix+"-*")
	if err != nil {
		m.Log.Warn("retention: standing in for the server that holds the background jobs, but the indices could not be listed", "err", err)
		return
	}
	now := map[string]bool{}
	for _, ix := range list {
		if _, _, ok := ParseIndex(m.Prefix, ix.Name); ok {
			now[ix.Name] = true
		}
	}
	m.standMu.Lock()
	defer m.standMu.Unlock()
	st := &m.stand
	if st.since.IsZero() {
		*st = standIn{since: m.now(), seen: now, mine: map[string]bool{}}
		m.Log.Info("retention: standing in for the server that holds the background jobs; watching whether its own disk guard still deletes days before deleting any",
			"for", StandInWatch)
		return
	}
	var gone []string
	for name := range st.seen {
		if !now[name] && !st.mine[name] {
			gone = append(gone, name)
		}
	}
	st.seen = now
	if len(gone) == 0 {
		return
	}
	sort.Strings(gone)
	st.foreignAt, st.foreign = m.now(), gone
	m.Log.Warn("retention: indices this server did not delete went away while it stands in for the server that holds the background jobs, "+
		"so another disk guard is at work (that server most likely still runs, and only this one cannot reach it); this server deletes nothing while that goes on",
		"indices", gone, "for", StandInWatch)
}

// standInBlocked says why a stand-in may not delete now: it has not
// watched long enough, or it saw another guard at work. "" when it may,
// or it does not stand in.
func (m *Manager) standInBlocked() string {
	if !m.standingIn() {
		return ""
	}
	m.standMu.Lock()
	defer m.standMu.Unlock()
	st := m.stand
	switch {
	case st.since.IsZero():
		return "it stands in for the server that holds the background jobs, and has not looked at the indices yet"
	case len(st.foreign) > 0 && m.now().Sub(st.foreignAt) < StandInWatch:
		return fmt.Sprintf("it stands in for the server that holds the background jobs, and %s went away %s ago without this server deleting it, so another disk guard seems at work",
			st.foreign[0], m.now().Sub(st.foreignAt).Round(time.Second))
	case m.now().Sub(st.since) < StandInWatch:
		return "it stands in for the server that holds the background jobs, and watches first whether that server's own disk guard still deletes days"
	}
	return ""
}

// StandInHeld says why this server, standing in for the holder of the
// background jobs, deletes nothing now ("" when it does, or does not
// stand in), for the full disk warning. It reads only what the watch
// saw, so it may be called with other locks held.
func (m *Manager) StandInHeld() string {
	m.standMu.Lock()
	defer m.standMu.Unlock()
	st := m.stand
	switch {
	case st.since.IsZero():
		return ""
	case len(st.foreign) > 0 && m.now().Sub(st.foreignAt) < StandInWatch:
		return fmt.Sprintf("%s went away %s ago without it deleting it, so another disk guard seems at work (most likely the holder's own, which only this server cannot reach)",
			st.foreign[0], m.now().Sub(st.foreignAt).Round(time.Second))
	case m.now().Sub(st.since) < StandInWatch:
		return "it first watches for a few minutes whether the holder's own disk guard still deletes days"
	}
	return ""
}

// standInDeleted notes an index this server deleted while standing in.
func (m *Manager) standInDeleted(index string) {
	m.standMu.Lock()
	defer m.standMu.Unlock()
	if m.stand.mine != nil {
		m.stand.mine[index] = true
	}
}
