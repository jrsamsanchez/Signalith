// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jrsamsanchez/signalith/internal/api"
	"github.com/jrsamsanchez/signalith/internal/audit"
	"github.com/jrsamsanchez/signalith/internal/cluster"
	"github.com/jrsamsanchez/signalith/internal/clusterarchive"
	"github.com/jrsamsanchez/signalith/internal/clustercfg"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/notify"
	"github.com/jrsamsanchez/signalith/internal/retention"
	"github.com/jrsamsanchez/signalith/internal/shared"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// Audit records and archives across servers. Once the cluster reaches
// shared.LevelSharedAudit, each server writes its audit log lines to
// monthly indices in OpenSearch (through a spool on disk, see
// internal/audit), and retention keeps its history, its archive manifests
// and the progress of restores in OpenSearch (internal/clusterarchive), so
// that every server shows the same and a takeover loses nothing. Like the
// shared configuration, the spool belongs to the process; each start of
// the components decides once whether they are shared, and a change
// restarts them in place (followShared).

// processAudit is the process's audit spool, and whether the components
// running now share the audit records.
type processAudit struct {
	sink *audit.Sink
	on   atomic.Bool
	// tap keeps this server's own audit records that an audit alert may
	// be about, for the alerts while the records are not shared.
	tap *notify.AuditTap
}

// auditSpoolDir is the spool's folder in the state folder.
const auditSpoolDir = "audit-spool"

// openAudit returns the process's audit spool, disabled until a start
// finds the cluster keeps audit records, and log with the spool hearing
// its audit lines. The spool's own problems go to log as it was, never
// as audit lines.
func openAudit(c *config.Config, node *cluster.Node, log *slog.Logger) (*processAudit, *slog.Logger) {
	sink := audit.NewSink(audit.SinkOptions{
		Dir:    filepath.Join(c.StateDir(), auditSpoolDir),
		Server: node.Name(), NodeID: node.ID(), Epoch: node.Lease().Epoch,
		Log: log,
	})
	sink.SetEnabled(false)
	tap := &notify.AuditTap{}
	sink.SetTap(tap.Add)
	return &processAudit{sink: sink, tap: tap}, slog.New(audit.Handler(log.Handler(), sink))
}

// auditAlertSource is where the audit alerts read audit records in this
// start: the audit indices when the cluster keeps them, so the records of
// every server are sent, else this server's own.
func (r *runner) auditAlertSource(c *config.Config, cl *store.Client) func() notify.AuditSource {
	if r.audit == nil {
		return nil
	}
	prefix := c.OpenSearch.IndexPrefix
	return func() notify.AuditSource {
		if r.auditOn() {
			return notify.WithRefusals{Src: notify.AuditIndex{Client: cl, Prefix: prefix}, Tap: r.audit.tap}
		}
		return r.audit.tap
	}
}

// auditTap is this server's own records about the audit log itself,
// which a server that does not send alerts still logs and shows.
func (r *runner) auditTap() *notify.AuditTap {
	if r.audit == nil {
		return nil
	}
	return r.audit.tap
}

// auditAlertFrom says, for the Notifications page, where the audit
// alerts' records come from: "cluster" or "server".
func (r *runner) auditAlertFrom() string {
	if r.auditOn() {
		return "cluster"
	}
	return "server"
}

// auditOn reports whether the components running now share the audit
// records.
func (r *runner) auditOn() bool { return r.audit != nil && r.audit.on.Load() }

// wantAudit reports whether the components should share the audit
// records: the cluster keeps them, and the content comes from the shared
// settings.
func (r *runner) wantAudit() bool {
	return r.audit != nil && r.shared != nil && r.sharedContent != nil && r.sharedContent.on.Load() && r.shared.SharedAudit()
}

// useAudit decides, for one start, whether the audit records, the
// retention history and the archive manifests are shared, and points
// the spool and the retention manager at OpenSearch when they are.
func (r *runner) useAudit(ctx context.Context, in *instance, c *config.Config, cl *store.Client, ret *retention.Manager) {
	if r.audit == nil || r.node == nil {
		return
	}
	on := r.wantAudit()
	r.audit.on.Store(on)
	prefix := c.OpenSearch.IndexPrefix
	r.audit.sink.SetTarget(cl, prefix)
	r.audit.sink.CheckTemplate(auditReplicas(c))
	// Written with the audit login when there is one (auditwriter.go);
	// cl reads them and fixes the audit indices' settings.
	r.audit.sink.SetWriter(newAuditWriter(c).bulker)
	r.audit.sink.SetIdentity(r.node.Name(), r.node.ID())
	r.audit.sink.SetEnabled(on)
	// Retention claims the indices it changes whether or not the audit
	// records are shared: the last claim on this month's index tells a
	// write block a disk guard run left from one someone set on purpose,
	// which stays (STO3-06).
	claims := &clusterarchive.Claimer{Client: cl, Prefix: prefix, Server: r.node.Name(), NodeID: r.node.ID(),
		Epoch: r.node.Lease().Epoch, Frozen: r.node.Lease().Frozen}
	ret.Claim, ret.Claimed = claims.Claim, claims.Last
	if !on {
		r.audit.sink.SetKeySource(nil)
		return
	}
	// The records are signed with the audit key of the cluster key in use
	// now. A server that has none at the moment (it has not been handed
	// the key yet) chains its records unsigned until it has one.
	sh := r.shared
	nodeID, log := r.node.ID(), r.log
	var marked, marking atomic.Bool
	r.audit.sink.SetKeySource(func() (string, []byte) {
		k := sh.Hub().Keys().Active()
		if k == nil {
			return "", nil
		}
		if !marked.Load() && marking.CompareAndSwap(false, true) {
			go func() {
				defer marking.Store(false)
				mctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				defer cancel()
				if err := markAuditSigned(mctx, sh, nodeID, time.Now()); err != nil {
					log.Debug("could not note in the shared settings that this server signs its audit records", "err", err)
					return
				}
				marked.Store(true)
			}()
		}
		return k.ID(), k.AuditKey()
	})
	in.jobs.Go(func() { ensureAuditTemplate(ctx, cl, c, r.log) })
	in.jobs.Go(func() { noteAuditRestore(ctx, r.audit.sink, cl, r.log) })
	node := r.node
	name, id := node.Name(), node.ID()
	ret.History = &clusterarchive.History{Client: cl, Prefix: prefix, Log: r.log, Server: name, NodeID: id, Epoch: node.Lease().Epoch}
	ret.Jobs = &clusterarchive.Jobs{Client: cl, Prefix: prefix, Server: name, NodeID: id, Epoch: node.Lease().Epoch}
	if ret.Archive != nil {
		ret.Archive.Server = name
		ret.Archive.Manifests = &clusterarchive.Manifests{Client: cl, Prefix: prefix, Server: name, NodeID: id}
		folders := archiveFolders(cl, prefix, name, id, ret.Archive)
		ret.CanArchive = func() (bool, string) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			return folders.CanArchive(ctx)
		}
		ret.ArchiveOn = func() []string {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			on, _ := folders.On(ctx)
			return on
		}
		// Every server says which archive folder it sees, so the page can
		// say which of them can archive.
		in.jobs.Go(func() { reportArchiveFolder(ctx, folders, r.log) })
	}
}

// archiveFolders is the archive folder check of this server.
func archiveFolders(cl clusterarchive.Client, prefix, name, id string, a *retention.Archive) *clusterarchive.Folders {
	return &clusterarchive.Folders{Client: cl, Prefix: prefix, Server: name, NodeID: id, Dir: a.Dir, StoreID: a.StoreID}
}

// auditReplicas is the audit indices' auto_expand_replicas for
// opensearch.replicas.
func auditReplicas(c *config.Config) string {
	if n, ok := c.OpenSearch.Replicas.IndexSettings()["number_of_replicas"].(int); ok {
		return fmt.Sprintf("%d-%d", n, n)
	}
	return ""
}

// ensureAuditTemplate saves the audit indices' template, trying again
// for a while when OpenSearch does not answer.
func ensureAuditTemplate(ctx context.Context, cl *store.Client, c *config.Config, log *slog.Logger) {
	for wait := 5 * time.Second; ; wait = min(2*wait, 5*time.Minute) {
		tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := audit.EnsureTemplate(tctx, cl, c.OpenSearch.IndexPrefix, auditReplicas(c))
		cancel()
		if err == nil {
			return
		}
		log.Warn("could not save the audit records' index template; trying again", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// noteAuditRestore names the audit records a restore from a backup lost
// (audit.Sink.NoteRestore), trying again for a while when OpenSearch does
// not answer.
func noteAuditRestore(ctx context.Context, sink *audit.Sink, cl *store.Client, log *slog.Logger) {
	for wait := 5 * time.Second; ; wait = min(2*wait, 5*time.Minute) {
		tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := sink.NoteRestore(tctx, cl)
		cancel()
		if err == nil {
			return
		}
		log.Warn("could not name the audit records lost to the restore from a backup; trying again", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// archiveFolderEvery is how often a server reports its archive folder.
const archiveFolderEvery = 10 * time.Minute

func reportArchiveFolder(ctx context.Context, f *clusterarchive.Folders, log *slog.Logger) {
	failing := false
	for {
		tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := f.Report(tctx)
		cancel()
		if err != nil && !failing && ctx.Err() == nil {
			log.Warn("could not record which archive folder this server sees", "err", err)
		}
		failing = err != nil
		select {
		case <-ctx.Done():
			return
		case <-time.After(archiveFolderEvery):
		}
	}
}

// markAuditSigned notes in the cluster document that the server nodeID
// signs its audit records from at on, unless it noted so before: the
// integrity check then counts its later unsigned records as tampered
// with, whatever records it reads (audit.VerifyQuery.SignedSince).
func markAuditSigned(ctx context.Context, rt *shared.Runtime, nodeID string, at time.Time) error {
	doc := rt.Cluster()
	if doc == nil {
		return errors.New("the cluster document cannot be read")
	}
	if b, ok := doc.Get(); ok && b.AuditSigned[nodeID] != "" {
		return nil
	}
	_, err := doc.Mutate(ctx, "signalith", func(b *shared.ClusterBody) error {
		if b.AuditSigned[nodeID] == "" {
			if b.AuditSigned == nil {
				b.AuditSigned = map[string]string{}
			}
			b.AuditSigned[nodeID] = at.UTC().Format(time.RFC3339Nano)
		}
		return nil
	})
	return err
}

// auditSignedSince reads from the cluster document of rt when each server
// started signing its audit records.
func auditSignedSince(rt *shared.Runtime) map[string]time.Time {
	if rt == nil || rt.Cluster() == nil {
		return nil
	}
	b, ok := rt.Cluster().Get()
	if !ok {
		return nil
	}
	out := map[string]time.Time{}
	for node, v := range b.AuditSigned {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			out[node] = t
		}
	}
	return out
}

// auditAPI is the Audit page's backing for this start.
func (r *runner) auditAPI(c *config.Config, cl *store.Client) *api.Audit {
	on := r.auditOn()
	var keys func() *shared.KeySet
	if sh := r.shared; sh != nil {
		keys = func() *shared.KeySet { return sh.Hub().Keys() }
	}
	sh := r.shared
	return &api.Audit{Client: cl, Prefix: c.OpenSearch.IndexPrefix, Shared: func() bool { return on },
		Keys:        func() audit.KeyFunc { return auditKeys(c, keys) },
		SignedSince: func() map[string]time.Time { return auditSignedSince(sh) },
		KeptFrom:    func() time.Time { return auditKeptFrom(c, time.Now()) }}
}

// auditKeptFrom returns when the audit records that retention never
// deletes start, from this server's retention settings: now less the
// audit category's keep_days, or long ago when it keeps them forever
// (audit.VerifyQuery.KeptFrom).
func auditKeptFrom(c *config.Config, now time.Time) time.Time {
	m := &retention.Manager{Config: c.RetentionPolicies(), Store: retention.NewStore(filepath.Join(c.LookupsDir(), "retention.yaml"))}
	s, _ := m.Settings()
	p, _ := s.For(retention.Audit)
	if p.KeepDays <= 0 {
		return time.Unix(1, 0)
	}
	return now.AddDate(0, 0, -p.KeepDays)
}

// auditKeys returns the audit keys of every cluster key this server
// holds, by key id: those the cluster uses now (keys, when set) and those
// kept in the state folder, retired ones included, so records signed
// before a key rotation still verify. It returns nil when there are none.
func auditKeys(c *config.Config, keys func() *shared.KeySet) audit.KeyFunc {
	byID := map[string][]byte{}
	if saved, err := (shared.KeyStore{Dir: c.StateDir(), Master: c.Keyring()}).ClusterKeys(); err == nil {
		for _, k := range saved {
			byID[k.ID()] = k.AuditKey()
		}
	}
	if keys != nil {
		set := keys()
		for _, id := range set.IDs() {
			byID[id] = set.Get(id).AuditKey()
		}
	}
	if len(byID) == 0 {
		return nil
	}
	return func(kid string) []byte { return byID[kid] }
}

// auditJobs are the background jobs of the shared archives, run by the
// server that runs the background jobs: removing archives left
// unfinished, and the daily export of the shared settings into the
// archive folder.
func (r *runner) auditJobs(c *config.Config, cl *store.Client, ret *retention.Manager) []cluster.Job {
	if !r.auditOn() {
		return nil
	}
	jobs := []cluster.Job{r.auditCheckpointJob(c, cl)}
	if ret.Archive == nil || ret.Archive.Dir == "" {
		return jobs
	}
	prefix := c.OpenSearch.IndexPrefix
	manifests := &clusterarchive.Manifests{Client: cl, Prefix: prefix, Server: r.node.Name(), NodeID: r.node.ID()}
	dir, log := ret.Archive.Dir, r.log
	return append(jobs, cluster.Job{Name: "archive housekeeping", Run: func(ctx context.Context) {
		for {
			if n, err := manifests.Housekeep(ctx, dir); err != nil {
				if ctx.Err() == nil {
					log.Warn("could not remove archives left unfinished", "err", err)
				}
			} else if n > 0 {
				log.Info("removed archives left unfinished by a server that stopped while writing them", "archives", n)
			}
			if ret.CanArchive != nil {
				if ok, _ := ret.CanArchive(); ok {
					if file, err := exportSharedSettings(ctx, cl, prefix, dir, time.Now()); err != nil {
						log.Warn("could not export the shared settings into the archive folder", "err", err)
					} else if file != "" {
						log.Info("exported the shared settings into the archive folder", "file", file)
					}
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}})
}

// auditCheckpointEvery is how often the server that runs the background
// jobs writes an audit checkpoint.
const auditCheckpointEvery = time.Hour

// auditCheckpointJob writes an audit.checkpoint record every hour,
// naming the latest audit record of each server in OpenSearch. Removing
// the last records of a server leaves no gap any later record of its own
// would show; the checkpoint, chained in this server's records, still
// names them (see audit.Verify).
func (r *runner) auditCheckpointJob(c *config.Config, cl *store.Client) cluster.Job {
	prefix, sink, log, rt := c.OpenSearch.IndexPrefix, r.audit.sink, r.log, r.shared
	var keys func() *shared.KeySet
	if sh := r.shared; sh != nil {
		keys = func() *shared.KeySet { return sh.Hub().Keys() }
	}
	return cluster.Job{Name: "audit checkpoint", Run: func(ctx context.Context) {
		// After a few minutes first, so the records spooled at the start
		// are written.
		wait := 5 * time.Minute
		failing := false
		st := &auditCheckState{}
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = auditCheckpointEvery
			tctx, cancel := context.WithTimeout(ctx, time.Minute)
			heads, err := audit.Heads(tctx, cl, prefix, auditKeys(c, keys))
			cancel()
			if err != nil {
				if !failing && ctx.Err() == nil {
					log.Warn("could not read the latest audit records for the hourly audit checkpoint", "err", err)
				}
				failing = true
				// No checkpoint means no check this hour either.
				st.checkFailed(ctx, log, fmt.Errorf("the latest audit records cannot be read: %w", err), time.Now())
				continue
			}
			failing = false
			if len(heads) > 0 {
				sink.Add(audit.CheckpointEvent(heads))
			}
			checkAuditRecords(ctx, c, cl, keys, rt, log, st, time.Now())
			checkAuditNames(ctx, cl, prefix, log, time.Now())
		}
	}}
}

// checkAuditNames logs an audit.tamper record, at each hourly run while
// it lasts, for an audit index name of this month or the next that is an
// alias of another index, and for index templates that would change
// where or how audit records are stored. Each server's audit sink
// deletes such templates and keeps the records meant for an alias in its
// spool; this says so from the job's server too, even when its sink
// cannot run.
func checkAuditNames(ctx context.Context, cl audit.Doer, prefix string, log *slog.Logger, now time.Time) {
	tctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	lines, err := audit.AliasTampered(tctx, cl, prefix, now)
	if err != nil && ctx.Err() == nil {
		log.Warn("could not check the audit index names for aliases", "err", err)
	}
	stray, err := audit.StrayTemplates(tctx, cl, prefix)
	if err != nil && ctx.Err() == nil {
		log.Warn("could not check the index templates that match audit indices", "err", err)
	}
	for _, t := range stray {
		lines = append(lines, "the index template "+t.String()+" would change where or how audit records are stored")
	}
	if len(lines) == 0 {
		return
	}
	log.Warn("audit.tamper: the hourly audit check found audit index names or index templates that would put audit records elsewhere",
		"audit", true, "by", "signalith", "index", audit.Pattern(prefix), "detail", strings.Join(lines, "; "))
}

// auditCheckRange is how far back the hourly audit check reads, and
// auditCheckDaily how far back it reads once a day and on its first run;
// auditCheckLag leaves out the latest records, which may still be in a
// server's spool.
const (
	auditCheckRange = 25 * time.Hour
	auditCheckDaily = 35 * 24 * time.Hour
	auditCheckLag   = 15 * time.Minute
)

// auditConfirmAfter is how long the check waits before it checks again a
// problem it found for the first time: a gap seen once may be records
// still on their way, or refused by OpenSearch and kept to try again. A
// variable for tests.
var auditConfirmAfter = 10 * time.Minute

// auditCheckState is what the audit check reported, by problem, with
// when the problem is, so a run over a shorter range keeps what it did not
// read; when it last read the last 35 days; and the runs in a row that
// could not check, since when, and whether that was reported.
type auditCheckState struct {
	reported    map[string]time.Time
	swept       time.Time
	failed      int
	failedSince time.Time
	failTold    bool
}

// checkFailed notes a run of the audit check that could not check, and
// logs an audit.check_failed record, which the audit integrity alert is
// about, once it has failed twice in a row (the job runs hourly, so that
// is within two hours):
// whoever can keep it from reading the audit records (a read block on
// the audit indices, say) would otherwise hide what it would find. Once
// for each run of failures; a check that runs ends it.
func (st *auditCheckState) checkFailed(ctx context.Context, log *slog.Logger, err error, now time.Time) {
	if ctx.Err() != nil {
		// Stopping, not failing.
		return
	}
	st.failed++
	if st.failedSince.IsZero() {
		st.failedSince = now
	}
	if st.failTold || st.failed < 2 {
		return
	}
	st.failTold = true
	log.Warn(audit.ActionCheckFailed+": the hourly audit integrity check could not run, so changed or removed audit records would go unnoticed",
		"audit", true, "by", "signalith", "failures", st.failed, "since", st.failedSince.UTC().Format(time.RFC3339), "reason", err.Error())
}

// checkRan notes a run of the audit check that checked.
func (st *auditCheckState) checkRan() {
	st.failed, st.failedSince, st.failTold = 0, time.Time{}, false
}

// problemKey names one problem a check finds.
func problemKey(p audit.Problem) string {
	return fmt.Sprintf("%s/%s/%s/%d", p.Kind, p.NodeID, p.Chain, p.Seq)
}

// checkAuditRecords runs the integrity check over the recent audit
// records (the last 35 days on its first run and once a day after) and
// logs an audit.tamper record, which the audit integrity
// alert is about, for the records found changed or removed that are still
// so when it checks again auditConfirmAfter later (SH-04). Each problem is
// reported once while it lasts; after a restart, or on another server
// taking over the job, a problem still there may be reported once more.
func checkAuditRecords(ctx context.Context, c *config.Config, cl *store.Client, keys func() *shared.KeySet, rt *shared.Runtime,
	log *slog.Logger, st *auditCheckState, now time.Time) {
	// The 35-day sweep is due a day after the last one that ran, so runs
	// that drift, or fail, never skip it.
	back, sweep := auditCheckRange, st.swept.IsZero() || now.Sub(st.swept) >= 24*time.Hour
	if sweep {
		back = auditCheckDaily
	}
	if st.reported == nil {
		st.reported = map[string]time.Time{}
	}
	// A problem older than any range read is never read again.
	for k, at := range st.reported {
		if at.Before(now.Add(-auditCheckDaily)) {
			delete(st.reported, k)
		}
	}
	q := audit.VerifyQuery{From: now.Add(-back), To: now.Add(-auditCheckLag), SignedSince: auditSignedSince(rt), KeptFrom: auditKeptFrom(c, now)}
	verify := func() (*audit.Report, bool) {
		vctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		rep, err := audit.Verify(vctx, cl, c.OpenSearch.IndexPrefix, q, auditKeys(c, keys))
		if err != nil {
			if ctx.Err() == nil {
				log.Warn("could not run the hourly audit integrity check", "err", err)
			}
			st.checkFailed(ctx, log, err, now)
			return nil, false
		}
		return rep, true
	}
	rep, ok := verify()
	if !ok {
		return
	}
	st.checkRan()
	if sweep {
		st.swept = now
	}
	found := map[string]bool{}
	fresh := map[string]bool{}
	for _, p := range rep.Problems {
		k := problemKey(p)
		found[k] = true
		if _, done := st.reported[k]; !done {
			fresh[k] = true
		}
	}
	// A problem no longer found within the range read is forgotten.
	for k, at := range st.reported {
		if !found[k] && !at.Before(q.From) && at.Before(q.To) {
			delete(st.reported, k)
		}
	}
	if len(fresh) == 0 {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(auditConfirmAfter):
	}
	if rep, ok = verify(); !ok {
		return
	}
	var news []audit.Problem
	for _, p := range rep.Problems {
		if k := problemKey(p); fresh[k] {
			st.reported[k] = p.Time
			news = append(news, p)
		}
	}
	if len(news) == 0 {
		return
	}
	first := news[0]
	log.Warn("audit.tamper: the hourly audit check found audit records changed or removed", "audit", true, "by", "signalith",
		"problems", len(news), "from", q.From.UTC().Format(time.RFC3339), "to", q.To.UTC().Format(time.RFC3339),
		"changed", rep.Edited, "signature_removed", rep.Stripped, "not_linked", rep.Broken, "removed", rep.Missing,
		"removed_at_end", rep.Truncated, "first_server", first.Server, "first_kind", first.Kind, "first_detail", first.Detail)
}

// configExportDir is the folder of the daily exports of the shared
// settings, in the archive folder.
const configExportDir = "config-export"

// exportSharedSettings writes the shared settings, as stored (signed, with
// stored passwords and keys still encrypted), to
// <archive>/config-export/YYYY-MM-DD.json, once a day. It returns the file
// written, or "" when today's is there already.
func exportSharedSettings(ctx context.Context, cl *store.Client, prefix, archive string, now time.Time) (string, error) {
	dir := filepath.Join(archive, configExportDir)
	file := filepath.Join(dir, now.UTC().Format(time.DateOnly)+".json")
	if _, err := os.Stat(file); err == nil {
		return "", nil
	}
	docs, _, err := shared.ReadAll(ctx, cl, prefix)
	if err != nil {
		return "", err
	}
	type exported struct {
		ID       string          `json:"_id"`
		Envelope shared.Envelope `json:"_source"`
	}
	list := make([]exported, 0, len(docs))
	for _, d := range docs {
		list = append(list, exported{ID: d.ID, Envelope: d.Envelope})
	}
	b, err := json.MarshalIndent(map[string]any{
		"format": "signalith-config-export/1", "index": shared.ConfigIndex(prefix),
		"exported": now.UTC().Format(time.RFC3339), "documents": list,
	}, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, file); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return file, nil
}

// auditHandlers are the handlers of the archive restore request, nil
// until the archives are shared (contentHandlers).
func (r *runner) auditHandlers(ret *retention.Manager) map[string]shared.Handler {
	if !r.auditOn() {
		return nil
	}
	return clusterarchive.Handlers(ret, r.shared.Requests().SetProgress)
}

// auditImporters move the founder's retention history and archive
// manifests into OpenSearch once the cluster reaches
// shared.LevelSharedAudit, reading what this start uses when they run.
func auditImporters(f clustercfg.Files) []shared.Importer {
	opts := func() (clusterarchive.ImportOptions, *store.Client) {
		c := f.Config()
		o := clusterarchive.ImportOptions{Server: f.Node, NodeID: f.NodeID, Log: f.Log,
			HistoryFile: filepath.Join(c.LookupsDir(), "retention_history.json"),
			Archive:     &retention.Archive{Dir: c.ArchiveDir()}}
		var cl *store.Client
		if f.Client != nil {
			cl, o.Prefix = f.Client()
			if cl != nil {
				// The imported records are added with the audit login.
				o.Client = auditBulk{Client: cl, w: newAuditWriter(c)}
			}
		}
		return o, cl
	}
	base, _ := opts()
	list := clusterarchive.Importers(base)
	for i := range list {
		name := list[i].Name
		pick := func(o clusterarchive.ImportOptions) shared.Importer {
			for _, im := range clusterarchive.Importers(o) {
				if im.Name == name {
					return im
				}
			}
			return shared.Importer{}
		}
		list[i].Source = func() (string, error) {
			o, _ := opts()
			return pick(o).Source()
		}
		list[i].Run = func(ctx context.Context, by string) error {
			o, cl := opts()
			if cl == nil {
				return errors.New("no OpenSearch to import into yet")
			}
			if err := audit.EnsureTemplate(ctx, cl, o.Prefix, auditReplicas(f.Config())); err != nil {
				return err
			}
			return pick(o).Run(ctx, by)
		}
	}
	return list
}

// auditFromFunc is api.Notify.AuditFrom: nil when this process keeps no
// audit records, so the page offers no audit alerts.
func (r *runner) auditFromFunc() func() string {
	if r.audit == nil {
		return nil
	}
	return r.auditAlertFrom
}
