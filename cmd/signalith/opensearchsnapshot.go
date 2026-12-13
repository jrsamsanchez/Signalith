// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"

	"github.com/jrsamsanchez/signalith/internal/audit"
	"github.com/jrsamsanchez/signalith/internal/cluster"
	"github.com/jrsamsanchez/signalith/internal/oslocal"
	"github.com/jrsamsanchez/signalith/internal/store"
)

const snapshotUsage = `usage: signalith opensearch snapshot create [NAME] | list | restore NAME | finish | delete NAME

Snapshots of Signalith's indices in the OpenSearch Signalith installed on
this computer, in its snapshots folder (` + "`path.repo`" + `), registered as the
repository "signalith". Run as root, or as an administrator on Windows:
it uses OpenSearch's admin certificate, which only they may read.

create can run while Signalith runs. restore replaces the indices the
snapshot holds and keeps newer ones: stop Signalith first, then start it
and run signalith cluster accept-restore -yes. If restore stops before
OpenSearch has ended it, finish opens the indices once OpenSearch has. To
restore on another
computer, copy the snapshots into the snapshots folder there first: each
run gives that folder to OpenSearch's account (docs/backup.md).`

// snapshotName is what a snapshot may be called: OpenSearch's own rules,
// lower case, and nothing a path or query could take another meaning from.
var snapshotName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,200}$`)

// snapshotTimeout is how long the command waits for a snapshot or a
// restore. One that takes longer goes on in OpenSearch: list shows a
// snapshot's state, and finish completes a restore (FIN-DATA-01, N1).
const snapshotTimeout = 24 * time.Hour

// cmdOpenSearchSnapshot runs signalith opensearch snapshot args with the
// layout l, for the indices of prefix. configPath is the config whose
// state folder tells whether Signalith runs (for restore).
func cmdOpenSearchSnapshot(out io.Writer, l oslocal.Layout, args []string, prefix, configPath string) error {
	if len(args) == 0 {
		return errors.New(snapshotUsage)
	}
	st, err := oslocal.LoadState(l)
	if err != nil {
		return err
	}
	if st == nil {
		return errors.New("Signalith has not installed OpenSearch on this computer; on another OpenSearch, take snapshots with its admin login (docs/backup.md)")
	}
	// Snapshots copied in from another computer become OpenSearch's.
	if err := giveSnapshots(l); err != nil {
		return fmt.Errorf("%s: %w", l.Snapshots(), err)
	}
	// A snapshot or a restore answers only when it has ended, which takes
	// as long as the data it copies: the client waits as long as the
	// command does, a minute more, so the command's own limit is what
	// ends a wait (FIN-DATA-01).
	admin := snapshotAdmin(l, st.Port)
	defer admin.CloseIdleConnections()
	// Stopped with Ctrl-C, a restore leaves the indices closed and says
	// how to finish, as when it runs out of time.
	sctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(sctx, snapshotTimeout)
	defer cancel()
	switch {
	case args[0] == "create" && len(args) <= 2:
		name := prefix + "-" + time.Now().UTC().Format("20060102-150405")
		if len(args) == 2 {
			name = args[1]
		}
		return createSnapshot(ctx, out, admin, l, prefix, name)
	case args[0] == "list" && len(args) == 1:
		return listSnapshots(ctx, out, admin, l)
	case args[0] == "restore" && len(args) == 2:
		c, err := backupConfig(configPath, io.Discard)
		if err != nil {
			return err
		}
		if busy, err := cluster.InUse(c.StateDir()); err != nil {
			return err
		} else if busy {
			return errors.New("Signalith is running. Stop it first (sudo systemctl stop signalith, or Stop-Service Signalith), then run restore again")
		}
		return restoreSnapshot(ctx, out, admin, l, prefix, args[1])
	case args[0] == "finish" && len(args) == 1:
		c, err := backupConfig(configPath, io.Discard)
		if err != nil {
			return err
		}
		if busy, err := cluster.InUse(c.StateDir()); err != nil {
			return err
		} else if busy {
			return errors.New("Signalith is running. Stop it first (sudo systemctl stop signalith, or Stop-Service Signalith), then run finish again")
		}
		return finishRestore(ctx, out, admin, prefix)
	case args[0] == "delete" && len(args) == 2:
		if err := checkSnapshotName(args[1]); err != nil {
			return err
		}
		if err := registerSnapshots(ctx, admin, l); err != nil {
			return err
		}
		if err := admin.Do(ctx, http.MethodDelete, snapshotPath(args[1]), nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(out, "Deleted %s.\n", args[1])
		return nil
	}
	return errors.New(snapshotUsage)
}

// snapshotAdmin is the admin client of the snapshot commands.
func snapshotAdmin(l oslocal.Layout, port int) *store.Client {
	return localAdminFor(l, port, snapshotTimeout+time.Minute)
}

func checkSnapshotName(name string) error {
	if !snapshotName.MatchString(name) {
		return fmt.Errorf("%q is not a snapshot name: use lower-case letters, digits, '.', '_' and '-'", name)
	}
	return nil
}

func snapshotPath(name string) string {
	return "/_snapshot/" + oslocal.SnapshotRepository + "/" + url.PathEscape(name)
}

// registerSnapshots registers the snapshots folder as the repository,
// which is needed once, and again after a restore onto a new install.
func registerSnapshots(ctx context.Context, admin audit.Doer, l oslocal.Layout) error {
	body := map[string]any{"type": "fs", "settings": map[string]any{"location": l.Snapshots()}}
	if err := admin.Do(ctx, http.MethodPut, "/_snapshot/"+oslocal.SnapshotRepository, body, nil); err != nil {
		return fmt.Errorf("could not register %s as the snapshot repository %q (run signalith opensearch install once, to add it to OpenSearch's settings): %w",
			l.Snapshots(), oslocal.SnapshotRepository, err)
	}
	return nil
}

// snapshotIndices are Signalith's indices, without OpenSearch's own
// settings and security configuration, which stay with OpenSearch.
func snapshotIndices(prefix string) map[string]any {
	return map[string]any{"indices": prefix + "*", "include_global_state": false}
}

func createSnapshot(ctx context.Context, out io.Writer, admin audit.Doer, l oslocal.Layout, prefix, name string) error {
	if err := checkSnapshotName(name); err != nil {
		return err
	}
	if err := registerSnapshots(ctx, admin, l); err != nil {
		return err
	}
	fmt.Fprintf(out, "Taking snapshot %s of the %s* indices. This takes as long as copying them; leave the command running...\n", name, prefix)
	var res struct {
		Snapshot struct {
			State    string `json:"state"`
			Failures []any  `json:"failures"`
		} `json:"snapshot"`
	}
	if err := admin.Do(ctx, http.MethodPut, snapshotPath(name)+"?wait_for_completion=true", snapshotIndices(prefix), &res); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("stopped waiting for the snapshot %s; OpenSearch may still be taking it: signalith opensearch snapshot list shows its state", name)
		}
		return err
	}
	if res.Snapshot.State != "SUCCESS" {
		return fmt.Errorf("the snapshot %s ended %s: %v", name, res.Snapshot.State, res.Snapshot.Failures)
	}
	fmt.Fprintf(out, "Done: %s, in %s. Copy that folder somewhere else too (docs/backup.md).\n", name, l.Snapshots())
	return nil
}

func listSnapshots(ctx context.Context, out io.Writer, admin audit.Doer, l oslocal.Layout) error {
	if err := registerSnapshots(ctx, admin, l); err != nil {
		return err
	}
	var res struct {
		Snapshots []struct {
			Name    string   `json:"snapshot"`
			State   string   `json:"state"`
			Start   string   `json:"start_time"`
			Indices []string `json:"indices"`
		} `json:"snapshots"`
	}
	if err := admin.Do(ctx, http.MethodGet, "/_snapshot/"+oslocal.SnapshotRepository+"/_all", nil, &res); err != nil {
		return err
	}
	if len(res.Snapshots) == 0 {
		fmt.Fprintf(out, "No snapshots in %s.\n", l.Snapshots())
		return nil
	}
	for _, s := range res.Snapshots {
		fmt.Fprintf(out, "%s\t%s\t%s\t%d indices\n", s.Name, s.State, s.Start, len(s.Indices))
	}
	return nil
}

// restoreSnapshot restores Signalith's indices from the snapshot name.
// Open indices cannot be restored over: it closes Signalith's, restores
// the snapshot's into them, and opens the others again, whatever happened.
func restoreSnapshot(ctx context.Context, out io.Writer, admin audit.Doer, l oslocal.Layout, prefix, name string) error {
	if err := checkSnapshotName(name); err != nil {
		return err
	}
	if err := registerSnapshots(ctx, admin, l); err != nil {
		return err
	}
	if err := admin.Do(ctx, http.MethodGet, snapshotPath(name), nil, nil); err != nil {
		return fmt.Errorf("no snapshot %s in %s (signalith opensearch snapshot list shows them): %w", name, l.Snapshots(), err)
	}
	all := "/" + prefix + "*"
	fmt.Fprintf(out, "Closing the %s* indices...\n", prefix)
	if err := admin.Do(ctx, http.MethodPost, all+"/_close?expand_wildcards=open&ignore_unavailable=true&allow_no_indices=true", nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(out, "Restoring %s. This takes as long as copying it back; leave the command running...\n", name)
	var res struct {
		Snapshot struct {
			Shards struct {
				Total  int `json:"total"`
				Failed int `json:"failed"`
			} `json:"shards"`
		} `json:"snapshot"`
	}
	restoreErr := admin.Do(ctx, http.MethodPost, snapshotPath(name)+"/_restore?wait_for_completion=true", snapshotIndices(prefix), &res)
	var refused *store.Error
	if restoreErr != nil && (ctx.Err() != nil || !errors.As(restoreErr, &refused)) {
		// Out of time, stopped, or the connection lost: the restore may
		// still run, and opening the indices now would let Signalith write
		// into them while they are restored (N1, N2).
		return fmt.Errorf("stopped waiting for the restore of %s (%v); OpenSearch may still be restoring it. "+
			"Leave Signalith stopped, and run signalith opensearch snapshot finish: it says whether OpenSearch has ended, "+
			"and once it has, opens the indices again and gives the next step", name, restoreErr)
	}
	// The restore has ended, or OpenSearch refused it: open the other
	// indices again, on a context of its own.
	octx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	openErr := admin.Do(octx, http.MethodPost, all+"/_open?expand_wildcards=closed&ignore_unavailable=true&allow_no_indices=true", nil, nil)
	switch {
	case restoreErr != nil:
		return restoreErr
	case res.Snapshot.Shards.Failed > 0:
		b, _ := json.Marshal(res)
		return fmt.Errorf("the restore of %s did not finish: %s", name, b)
	case openErr != nil:
		return fmt.Errorf("restored %s, but could not open the other indices again: %w", name, openErr)
	}
	fmt.Fprintf(out, "Done: %d shards restored. Start Signalith, then run: signalith cluster accept-restore -yes\n", res.Snapshot.Shards.Total)
	return nil
}

// finishRestore completes a restore the command stopped waiting for: once
// OpenSearch recovers none of the prefix's indices any more, it opens the
// ones left closed and gives the next step.
func finishRestore(ctx context.Context, out io.Writer, admin audit.Doer, prefix string) error {
	all := "/" + prefix + "*"
	var rec map[string]struct {
		Shards []json.RawMessage `json:"shards"`
	}
	if err := admin.Do(ctx, http.MethodGet, all+"/_recovery?active_only=true&expand_wildcards=open&ignore_unavailable=true&allow_no_indices=true", nil, &rec); err != nil {
		return err
	}
	busy := 0
	for _, r := range rec {
		if len(r.Shards) > 0 {
			busy++
		}
	}
	if busy > 0 {
		return fmt.Errorf("OpenSearch is still restoring %d of the %s* indices: leave Signalith stopped and run finish again later", busy, prefix)
	}
	if err := admin.Do(ctx, http.MethodPost, all+"/_open?expand_wildcards=closed&ignore_unavailable=true&allow_no_indices=true", nil, nil); err != nil {
		return fmt.Errorf("could not open the %s* indices again: %w", prefix, err)
	}
	fmt.Fprintln(out, "OpenSearch has ended the restore, and the indices are open. Start Signalith, then run: signalith cluster accept-restore -yes")
	return nil
}
