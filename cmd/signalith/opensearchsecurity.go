// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/jrsamsanchez/signalith/internal/audit"
	"github.com/jrsamsanchez/signalith/internal/oslocal"
	"github.com/jrsamsanchez/signalith/internal/ospki"
	"github.com/jrsamsanchez/signalith/internal/retention"
	"github.com/jrsamsanchez/signalith/internal/secrets"
	"github.com/jrsamsanchez/signalith/internal/store"
	"gopkg.in/yaml.v3"
)

// The OpenSearch Signalith installs on this computer (the packages and the
// Windows installer) loads its security settings files by itself only on
// its first start. So that an upgrade brings the new roles (roles.yml and
// roles_mapping.yml: the audit records' own login, for one), each
// install or upgrade also stores them through OpenSearch's security API
// with the admin certificate, which only the installer reads, and makes
// the audit retention policy (internal/audit, ISMPolicy) if there is none.
// Mappings made otherwise, such as signalith_snapshots
// (signalith opensearch snapshot-role), are left alone.

// applyLocalSecurity stores the roles and their mappings and makes the
// audit retention policy in the OpenSearch on port; the tests change it.
var applyLocalSecurity = func(ctx context.Context, out io.Writer, l oslocal.Layout, port int, prefix string) error {
	c := localAdmin(l, port)
	defer c.CloseIdleConnections()
	return applySecurity(ctx, out, c, prefix)
}

// localAdminTimeout is how long one request of localAdmin may take.
var localAdminTimeout = 30 * time.Second

// localAdmin is a client that signs in to the local OpenSearch with its
// admin certificate, kept with the CA.
func localAdmin(l oslocal.Layout, port int) *store.Client {
	return localAdminFor(l, port, localAdminTimeout)
}

// localAdminFor is localAdmin whose requests may each take timeout, for
// snapshots and restores that take as long as the data they copy.
func localAdminFor(l oslocal.Layout, port int, timeout time.Duration) *store.Client {
	return store.New(store.Config{URL: "https://127.0.0.1:" + strconv.Itoa(port),
		CAFile:   filepath.Join(l.CA(), ospki.RootCAFile),
		CertFile: filepath.Join(l.CA(), ospki.AdminCertFile), KeyFile: filepath.Join(l.CA(), ospki.AdminKeyFile),
		Password: secrets.New("opensearch.password", ""), Timeout: timeout})
}

// applySecurity stores every role of roles.yml and every mapping of
// roles_mapping.yml, then makes the audit retention policy for prefix
// unless there is one.
func applySecurity(ctx context.Context, out io.Writer, c audit.Doer, prefix string) error {
	files := ospki.SecurityFiles()
	for _, f := range []struct{ file, api string }{{"roles.yml", "roles"}, {"roles_mapping.yml", "rolesmapping"}} {
		var doc map[string]any
		if err := yaml.Unmarshal(files[f.file], &doc); err != nil {
			return fmt.Errorf("%s: %w", f.file, err)
		}
		names := make([]string, 0, len(doc))
		for name := range doc {
			if name != "_meta" {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			if err := c.Do(ctx, http.MethodPut, "/_plugins/_security/api/"+f.api+"/"+url.PathEscape(name), doc[name], nil); err != nil {
				return fmt.Errorf("could not store %s from %s: %w", name, f.file, err)
			}
		}
	}
	wrote, err := audit.EnsureISMPolicy(ctx, c, prefix, retention.DefaultAuditKeepDays, true)
	if err != nil {
		return err
	}
	if wrote {
		fmt.Fprintf(out, "OpenSearch deletes months of audit records %d days after they began (keep_days %d); "+
			"change it with: signalith opensearch audit-retention DAYS\n", audit.ISMDeleteAfter(retention.DefaultAuditKeepDays), retention.DefaultAuditKeepDays)
	}
	return nil
}

// setAuditRetention changes the audit retention policy to keep audit
// records keepDays days (0: forever), with the admin certificate.
func setAuditRetention(ctx context.Context, out io.Writer, c audit.Doer, prefix string, keepDays int) error {
	wrote, err := audit.EnsureISMPolicy(ctx, c, prefix, keepDays, false)
	if err != nil {
		var oe *store.Error
		if errors.As(err, &oe) && oe.Status == http.StatusConflict {
			return fmt.Errorf("the policy changed while this ran; run it again: %w", err)
		}
		return err
	}
	switch {
	case !wrote:
		fmt.Fprintln(out, "The audit retention policy already keeps them that long.")
	case keepDays == 0:
		fmt.Fprintln(out, "OpenSearch now keeps the audit records forever.")
	default:
		fmt.Fprintf(out, "OpenSearch now deletes a month of audit records %d days after it began, at least %d days after its last day. "+
			"Set the audit records' Keep days on the Data retention page to %d too, so a month is archived before it goes.\n",
			audit.ISMDeleteAfter(keepDays), keepDays+audit.ISMArchiveDays, keepDays)
	}
	return nil
}
