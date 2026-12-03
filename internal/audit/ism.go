// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// Audit retention runs in OpenSearch, not in Signalith (ASVS V7.3.3,
// NIST 800-53 AU-9): neither of Signalith's logins may delete an audit
// index (roles.yml), so a month of audit records is deleted by an Index
// State Management (ISM) policy, <prefix>_audit-retention, that the
// security settings loader writes with OpenSearch's admin certificate
// (deploy/docker/opensearch/load-security.sh for Docker and the Helm
// chart, signalith opensearch install and audit-retention for the
// packages). OpenSearch runs a policy with the roles of the user that
// wrote it, so the policy can delete while Signalith cannot, and only
// the admin can change or remove it.
//
// ISM counts an index's age from when it was made, which for a monthly
// audit index is its month's first record. The policy deletes an index
// ISMDeleteAfter(keepDays) days after that: keep_days plus ISMMargin, so
// a month always goes at least 14 days after keep_days counted from its
// last day (how Signalith's own retention counts, docs/audit.md), and the
// current month never goes. Signalith's retention archives a month once
// it is older than keep_days, which leaves it those 14 days or more to do
// so before the policy deletes it.

// ISMMargin is how many days the policy waits beyond keep_days: a month's
// 31 days, plus 14 for archiving.
const ISMMargin = 45

// ISMArchiveDays is the least number of days between a month passing
// keep_days, counted from its last day, and the policy deleting it.
const ISMArchiveDays = ISMMargin - 31

// ISMPolicyID returns the ISM policy that deletes old audit months.
func ISMPolicyID(prefix string) string { return prefix + "_audit-retention" }

// ISMDeleteAfter returns the index age, in days, at which the policy
// deletes an audit index kept keepDays; 0 keeps them forever.
func ISMDeleteAfter(keepDays int) int {
	if keepDays <= 0 {
		return 0
	}
	return keepDays + ISMMargin
}

// ISMPolicy returns the ISM policy for the audit indices of prefix: kept
// forever when keepDays is 0, else deleted ISMDeleteAfter(keepDays) days
// after they were made. It must stay the same as ism_policy in
// deploy/docker/opensearch/load-security.sh.
func ISMPolicy(prefix string, keepDays int) map[string]any {
	keep := map[string]any{"name": "keep", "actions": []any{}, "transitions": []any{}}
	states := []any{keep}
	desc := fmt.Sprintf("Signalith audit records (%s): kept forever", Pattern(prefix))
	if after := ISMDeleteAfter(keepDays); after > 0 {
		keep["transitions"] = []any{map[string]any{"state_name": "delete",
			"conditions": map[string]any{"min_index_age": strconv.Itoa(after) + "d"}}}
		states = append(states, map[string]any{"name": "delete",
			"actions": []any{map[string]any{"delete": map[string]any{}}}, "transitions": []any{}})
		desc = fmt.Sprintf("Signalith audit records (%s): keep_days %d, deleted %d days after the month began", Pattern(prefix), keepDays, after)
	}
	return map[string]any{"policy": map[string]any{
		"description":   desc,
		"default_state": "keep",
		"states":        states,
		"ism_template":  []any{map[string]any{"index_patterns": []string{Pattern(prefix)}, "priority": 100}},
	}}
}

// ISMKeepDays reads keep_days back from a policy as OpenSearch returns
// it (GET _plugins/_ism/policies/<id>): 0 when it keeps the indices
// forever. ok is false when the policy is not one ISMPolicy makes for
// prefix, such as one changed by hand.
func ISMKeepDays(raw []byte, prefix string) (days int, ok bool) {
	var p struct {
		Policy struct {
			DefaultState string `json:"default_state"`
			States       []struct {
				Name    string            `json:"name"`
				Actions []json.RawMessage `json:"actions"`
				Trans   []struct {
					State string `json:"state_name"`
					Cond  struct {
						MinIndexAge string `json:"min_index_age"`
					} `json:"conditions"`
				} `json:"transitions"`
			} `json:"states"`
			Templates []struct {
				Patterns []string `json:"index_patterns"`
			} `json:"ism_template"`
		} `json:"policy"`
	}
	if json.Unmarshal(raw, &p) != nil || p.Policy.DefaultState != "keep" || len(p.Policy.States) == 0 {
		return 0, false
	}
	covers := false
	for _, t := range p.Policy.Templates {
		for _, pat := range t.Patterns {
			covers = covers || pat == Pattern(prefix)
		}
	}
	if !covers {
		return 0, false
	}
	k := p.Policy.States[0]
	if k.Name != "keep" || len(k.Actions) > 0 {
		return 0, false
	}
	switch len(k.Trans) {
	case 0:
		return 0, len(p.Policy.States) == 1
	case 1:
	default:
		return 0, false
	}
	age, found := strings.CutSuffix(k.Trans[0].Cond.MinIndexAge, "d")
	n, err := strconv.Atoi(age)
	if !found || err != nil || n <= ISMMargin || k.Trans[0].State != "delete" {
		return 0, false
	}
	return n - ISMMargin, true
}

// ErrNoISMPolicy is ReadISMPolicy's error when OpenSearch has no audit
// retention policy.
var ErrNoISMPolicy = errors.New("OpenSearch has no audit retention policy")

// ISMPolicyState is the audit retention policy as OpenSearch keeps it.
type ISMPolicyState struct {
	// KeepDays is the policy's keep_days, 0 for forever; valid when Ours.
	KeepDays int
	// Ours is false for a policy of that name that ISMPolicy did not make.
	Ours bool
	// SeqNo and PrimaryTerm guard an update against a concurrent one.
	SeqNo, PrimaryTerm int64
}

// ReadISMPolicy reads the audit retention policy. It needs
// cluster:admin/opendistro/ism/policy/get, which signalith_server has.
func ReadISMPolicy(ctx context.Context, c Doer, prefix string) (ISMPolicyState, error) {
	var raw json.RawMessage
	err := c.Do(ctx, http.MethodGet, "/_plugins/_ism/policies/"+url.PathEscape(ISMPolicyID(prefix)), nil, &raw)
	var oe *store.Error
	if errors.As(err, &oe) && oe.Status == http.StatusNotFound {
		return ISMPolicyState{}, ErrNoISMPolicy
	}
	if err != nil {
		return ISMPolicyState{}, err
	}
	var meta struct {
		SeqNo       int64 `json:"_seq_no"`
		PrimaryTerm int64 `json:"_primary_term"`
	}
	_ = json.Unmarshal(raw, &meta)
	st := ISMPolicyState{SeqNo: meta.SeqNo, PrimaryTerm: meta.PrimaryTerm}
	st.KeepDays, st.Ours = ISMKeepDays(raw, prefix)
	return st, nil
}

// EnsureISMPolicy writes the audit retention policy for keepDays, and
// moves every audit index to it: those managed by an older version of it
// and those not managed yet. With keep false, a policy already there is
// left as it is (an install or upgrade keeps the days chosen before). It
// needs OpenSearch's admin certificate: no Signalith login may write ISM
// policies. It reports whether it wrote the policy.
func EnsureISMPolicy(ctx context.Context, c Doer, prefix string, keepDays int, keep bool) (bool, error) {
	if keepDays < 0 {
		return false, fmt.Errorf("keep days must be 0 (forever) or more, not %d", keepDays)
	}
	cur, err := ReadISMPolicy(ctx, c, prefix)
	path := "/_plugins/_ism/policies/" + url.PathEscape(ISMPolicyID(prefix))
	switch {
	case errors.Is(err, ErrNoISMPolicy):
	case err != nil:
		return false, err
	case keep || cur.Ours && cur.KeepDays == keepDays:
		return false, attachISM(ctx, c, prefix)
	default:
		path += fmt.Sprintf("?if_seq_no=%d&if_primary_term=%d", cur.SeqNo, cur.PrimaryTerm)
	}
	if err := c.Do(ctx, http.MethodPut, path, ISMPolicy(prefix, keepDays), nil); err != nil {
		return false, fmt.Errorf("could not write the audit retention policy %s: %w", ISMPolicyID(prefix), err)
	}
	if cur.PrimaryTerm > 0 {
		// Indices managed by the old version move to the new one.
		body := map[string]any{"policy_id": ISMPolicyID(prefix)}
		if err := c.Do(ctx, http.MethodPost, "/_plugins/_ism/change_policy/"+url.PathEscape(Pattern(prefix)), body, nil); err != nil && !notFound(err) {
			return true, fmt.Errorf("wrote the audit retention policy, but could not move the audit indices to it: %w", err)
		}
	}
	return true, attachISM(ctx, c, prefix)
}

// attachISM puts the audit indices that no policy manages yet, such as
// those made before the policy, under it; ISM attaches new ones itself
// (ism_template).
func attachISM(ctx context.Context, c Doer, prefix string) error {
	body := map[string]any{"policy_id": ISMPolicyID(prefix)}
	err := c.Do(ctx, http.MethodPost, "/_plugins/_ism/add/"+url.PathEscape(Pattern(prefix)), body, nil)
	if err != nil && !notFound(err) {
		return fmt.Errorf("could not put the audit indices under the audit retention policy: %w", err)
	}
	return nil
}

func notFound(err error) bool {
	var oe *store.Error
	return errors.As(err, &oe) && oe.Status == http.StatusNotFound
}
