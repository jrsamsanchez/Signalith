// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Package cases stores investigations: a case groups related findings with
// the analyst's notes, the searches they ran and the events they pinned,
// like a SOC investigation.
package cases

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/findings"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// Cases use the same statuses and severities as findings, so the queue and
// the case read the same way.
var (
	Statuses   = findings.Statuses
	Severities = findings.Severities
)

// Entry kinds on a case's timeline.
const (
	KindNote    = "note"
	KindSearch  = "search"
	KindEvent   = "event"
	KindFinding = "finding"
	// KindAction is a response action run on the case: Text says what
	// ran, on what, by whom and how it went; RunID names its record in
	// the audit log.
	KindAction = "action"
	// KindNotebook is a hunting notebook linked to the case: Text is its
	// title when it was linked, NotebookID names it.
	KindNotebook = "notebook"
	// KindFile is a file attached to the case (package casefiles): the
	// entry names it, and FileSHA256 is the SHA-256 of its bytes.
	KindFile = "file"
)

// Limits keep one case document a reasonable size.
const (
	MaxEntries    = 1000
	MaxRows       = 50 // rows kept from a saved search
	MaxEventBytes = 64 << 10
	MaxFindings   = 500
	MaxTextLen    = 20000
	// MaxBytes caps a whole case document. The case is one document,
	// rewritten on every change, so a much larger one makes every change
	// slow and can trip OpenSearch's memory limits (WF3-06). A change that
	// would make a case larger than this is refused; one that shrinks it
	// is always allowed.
	MaxBytes = 5 << 20
	// Headroom is how far past MaxBytes a full case may still grow by
	// changes that add no timeline entry, such as closing it (WF3-06).
	Headroom = 1 << 20
	// SmallChange is the most a change may add to a case past its
	// headroom, or to one stored too large before the limit existed: room
	// for a status, owner or severity and a short resolution, so such a
	// case can always be closed, reopened or reassigned.
	SmallChange = 2 << 10
	// MaxHistory is how many field changes a case past its headroom
	// keeps: a small change there drops the oldest beyond it, so repeated
	// small changes cannot grow the case without bound. The audit log
	// keeps every change.
	MaxHistory = 1000
)

// ErrTooBig refuses a change that would grow a case past MaxBytes.
var ErrTooBig = errors.New("this investigation is at its size limit (5 MB). Remove pinned events or long notes you no longer need, or open a follow-up case and link it in a note")

// Size is the case's size as stored, in bytes.
func (c *Case) Size() int {
	b, err := json.Marshal(c)
	if err != nil {
		return 0
	}
	return len(b)
}

// GuardSize wraps a Modify change so it is refused with ErrTooBig when it
// would grow the case past MaxBytes.
func GuardSize(change func(c *Case) (bool, error)) func(c *Case) (bool, error) {
	return func(c *Case) (bool, error) {
		before := c.Size()
		entries := len(c.Entries)
		lists := func() [4]int { return [4]int{len(c.Entities), len(c.Findings), len(c.Tasks), len(c.Tickets)} }
		had := lists()
		changed, err := change(c)
		if err != nil || !changed {
			return changed, err
		}
		after := c.Size()
		if after <= MaxBytes || after <= before {
			return changed, nil
		}
		// A full case can still be worked: a change that adds nothing to
		// the timeline (status, owner, severity, a resolution, tasks)
		// may use the headroom, so the case can always be closed.
		if len(c.Entries) > entries {
			return false, ErrTooBig
		}
		if after <= MaxBytes+Headroom {
			return changed, nil
		}
		// Past the headroom, a small change to the case's own fields is
		// still taken, with the history kept to its last MaxHistory
		// changes, so closing never gets stuck and repeated small changes
		// stay bounded. Adding entities, findings, tasks or tickets is not.
		if after-before <= SmallChange && lists() == had {
			if n := len(c.History); n > MaxHistory {
				c.History = slices.Clone(c.History[n-MaxHistory:])
			}
			return changed, nil
		}
		return false, ErrTooBig
	}
}

// Case is one investigation.
type Case struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	Owner       string `json:"owner,omitempty"`
	// Resolution is the summary written when the case is closed.
	Resolution string            `json:"resolution,omitempty"`
	Findings   []string          `json:"findings,omitempty"` // finding IDs
	Entities   []Entity          `json:"entities,omitempty"`
	Entries    []Entry           `json:"entries,omitempty"`
	History    []findings.Change `json:"history,omitempty"`
	// Tickets are the issues in Jira or ServiceNow opened for the case
	// (package ticketing), which are kept in step with it.
	Tickets []Ticket `json:"tickets,omitempty"`
	// Tasks are the investigation's steps (tasks.go), often from a
	// template.
	Tasks []Task `json:"tasks,omitempty"`
	// Template is the ID of the template the case was opened from.
	Template string `json:"template,omitempty"`
	// Sample marks a case the sample-data feature created, holding the
	// load's ID, so Remove can delete it; empty for real investigations.
	Sample    string    `json:"sample,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
}

// Entity is a user, host, IP or other value the case is about.
type Entity struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

// Ticket is an issue in Jira or ServiceNow that was opened for the case.
type Ticket struct {
	// Connection is the ticketing connection's ID.
	Connection string `json:"connection"`
	// System is jira or servicenow.
	System string `json:"system"`
	// Key is the ticket as people name it: PROJ-12 or INC0010001.
	Key string `json:"key"`
	// RemoteID is the ID the system's API knows it by: Jira's issue ID
	// or ServiceNow's sys_id.
	RemoteID  string    `json:"remote_id,omitempty"`
	URL       string    `json:"url,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	Created   time.Time `json:"created"`
}

// Ticket returns the case's ticket of a connection.
func (c *Case) Ticket(connection string) (Ticket, bool) {
	for _, t := range c.Tickets {
		if t.Connection == connection {
			return t, true
		}
	}
	return Ticket{}, false
}

// Entry is one item on the case timeline: a note, a saved search with a
// snapshot of its results, a pinned event, a finding that was added, or a
// response action that was run.
type Entry struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"`
	Author string    `json:"author"`
	Time   time.Time `json:"time"`
	Text   string    `json:"text,omitempty"`

	Query     string           `json:"query,omitempty"`
	Earliest  string           `json:"earliest,omitempty"`
	Latest    string           `json:"latest,omitempty"`
	Result    string           `json:"result_kind,omitempty"` // events, table, timechart
	Columns   []string         `json:"columns,omitempty"`
	Rows      []map[string]any `json:"rows,omitempty"`
	Matched   int64            `json:"matched,omitempty"`
	Truncated bool             `json:"truncated,omitempty"` // more rows than were kept
	// Sampled is how many of the Matched events the commands after the
	// search ran over, when fewer than matched (SL-01).
	Sampled int `json:"sampled,omitempty"`

	Event     map[string]any `json:"event,omitempty"`
	FindingID string         `json:"finding_id,omitempty"`

	NotebookID string `json:"notebook_id,omitempty"`

	RunID  string `json:"run_id,omitempty"`
	Status string `json:"status,omitempty"` // of the run: succeeded or failed

	FileID     string `json:"file_id,omitempty"`
	FileName   string `json:"file_name,omitempty"`
	FileSize   int64  `json:"file_size,omitempty"`
	FileType   string `json:"file_type,omitempty"`
	FileSHA256 string `json:"file_sha256,omitempty"`

	// SHA256 fingerprints a pinned event or a search snapshot when it is
	// added (EvidenceHash), so a report can show it is unchanged since.
	SHA256 string `json:"sha256,omitempty"`
}

// EvidenceHash is the SHA-256, in hex, of what an evidence entry holds:
// the pinned event, the search with its snapshot, or the attached file's
// name, size and SHA-256 (the bytes are checked against FileSHA256). It is taken over
// JSON with sorted keys, so it is the same wherever it is computed. Other
// kinds of entry have none.
func EvidenceHash(e Entry) string {
	var v any
	switch e.Kind {
	case KindEvent:
		v = map[string]any{"kind": e.Kind, "event": e.Event}
	case KindSearch:
		m := map[string]any{"kind": e.Kind, "query": e.Query, "earliest": e.Earliest, "latest": e.Latest,
			"result_kind": e.Result, "columns": e.Columns, "rows": e.Rows, "matched": e.Matched, "truncated": e.Truncated}
		if e.Sampled > 0 {
			// Only when set, so snapshots taken before it hash the same.
			m["sampled"] = e.Sampled
		}
		v = m
	case KindFile:
		v = map[string]any{"kind": e.Kind, "file_id": e.FileID, "file_name": e.FileName, "file_size": e.FileSize,
			"file_type": e.FileType, "file_sha256": e.FileSHA256}
	default:
		return ""
	}
	// Round-trip through JSON first, so values read back from the store
	// (numbers as float64, times as text) hash the same as when added.
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	var norm any
	if err := json.Unmarshal(b, &norm); err != nil {
		return ""
	}
	if b, err = json.Marshal(norm); err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// EvidenceIntact reports whether an evidence entry still matches the hash
// taken when it was added; entries without one are taken as intact.
func EvidenceIntact(e Entry) bool {
	return e.SHA256 == "" || e.SHA256 == EvidenceHash(e)
}

// Filter selects cases.
type Filter struct {
	Status    []string
	Owner     string
	Text      string // title, description, ID or an entity value
	FindingID string
	// Sample, when set, keeps only cases with this sample-load marker. A
	// marker is never empty, so a set but empty one matches no case: it
	// never means "every case".
	Sample *string
	// UpdatedSince, when set, keeps only cases updated at or after it.
	UpdatedSince time.Time
	// Ticketed keeps only cases with a linked ticket.
	Ticketed bool
	Limit    int
}

// Update changes a case. Nil fields stay as they are; a non-empty Comment
// adds a note.
type Update struct {
	Title       *string `json:"title,omitempty"`
	Description *string `json:"description,omitempty"`
	Status      *string `json:"status,omitempty"`
	Severity    *string `json:"severity,omitempty"`
	Owner       *string `json:"owner,omitempty"`
	Resolution  *string `json:"resolution,omitempty"`
	Comment     string  `json:"comment,omitempty"`
	// Expect holds the values the change was based on, by field: when
	// one has changed since, the change is refused (CheckExpected), so a
	// page opened earlier does not undo a teammate's change.
	Expect map[string]string `json:"expect,omitempty"`
}

// ExpectFields are the case fields an Update's Expect may name.
var ExpectFields = []string{"title", "description", "status", "severity", "owner", "resolution"}

// Unexpected lists the fields the Update sets without saying in Expect
// what it was based on. An API change must name each one, so a script
// that read a case earlier cannot silently undo a teammate's change
// (WF3-01). A note alone changes no field and needs nothing.
func (u Update) Unexpected() []string {
	var out []string
	for _, f := range []struct {
		name string
		v    *string
	}{{"title", u.Title}, {"description", u.Description}, {"status", u.Status},
		{"severity", u.Severity}, {"owner", u.Owner}, {"resolution", u.Resolution}} {
		if _, ok := u.Expect[f.name]; f.v != nil && !ok {
			out = append(out, f.name)
		}
	}
	return out
}

// CheckExpected refuses an Update based on values that changed since,
// with a findings.StaleError.
func (c *Case) CheckExpected(expect map[string]string) error {
	if len(expect) == 0 {
		return nil
	}
	return findings.CheckExpected(expect, map[string]string{
		"title": c.Title, "description": c.Description, "status": c.Status,
		"severity": c.Severity, "owner": c.Owner, "resolution": c.Resolution,
	}, c.History)
}

// Validate checks an update's values.
func (u Update) Validate() error {
	if u.Title != nil && strings.TrimSpace(*u.Title) == "" {
		return errors.New("title cannot be empty")
	}
	if u.Status != nil && !slices.Contains(Statuses, *u.Status) {
		return fmt.Errorf("status must be one of %s", strings.Join(Statuses, ", "))
	}
	if u.Severity != nil && !slices.Contains(Severities, *u.Severity) {
		return fmt.Errorf("severity must be one of %s", strings.Join(Severities, ", "))
	}
	for k, v := range u.Expect {
		if !slices.Contains(ExpectFields, k) || len(v) > MaxTextLen {
			return fmt.Errorf("expect: %q is not a field a change can be based on", k)
		}
	}
	for _, s := range []*string{u.Title, u.Description, u.Resolution, &u.Comment} {
		if s != nil && len(*s) > MaxTextLen {
			return errors.New("text is too long")
		}
	}
	return nil
}

// Apply applies an update, recording history. It reports whether anything
// changed.
func (c *Case) Apply(u Update, author string, now time.Time) bool {
	changed := false
	set := func(field string, cur *string, v *string) {
		if v == nil {
			return
		}
		nv := strings.TrimSpace(*v)
		if nv == *cur {
			return
		}
		ch := findings.Change{Author: author, Field: field, From: *cur, To: nv, Time: now}
		if field == "description" || field == "resolution" {
			// Long text would swamp the activity list, so it shows as
			// edited; the text it replaced is kept so it can be recovered.
			ch.From, ch.To, ch.Previous = "", "edited", *cur
		}
		c.History = append(c.History, ch)
		*cur = nv
		changed = true
	}
	set("title", &c.Title, u.Title)
	set("description", &c.Description, u.Description)
	set("status", &c.Status, u.Status)
	set("severity", &c.Severity, u.Severity)
	set("owner", &c.Owner, u.Owner)
	set("resolution", &c.Resolution, u.Resolution)
	if t := strings.TrimSpace(u.Comment); t != "" {
		c.AddEntry(Entry{Kind: KindNote, Text: t}, author, now)
		changed = true
	}
	if changed {
		c.Updated = now
	}
	return changed
}

// AddEntry appends a timeline entry, filling its ID, author and time.
func (c *Case) AddEntry(e Entry, author string, now time.Time) (*Entry, error) {
	if len(c.Entries) >= MaxEntries {
		return nil, fmt.Errorf("a case holds at most %d timeline entries", MaxEntries)
	}
	e.ID = NewEntryID()
	e.Author = author
	e.Time = now
	e.SHA256 = EvidenceHash(e)
	c.Entries = append(c.Entries, e)
	c.Updated = now
	return &c.Entries[len(c.Entries)-1], nil
}

// RemoveEntry deletes a timeline entry. Finding entries are removed by
// removing the finding instead.
func (c *Case) RemoveEntry(id, author string, now time.Time) error {
	i := slices.IndexFunc(c.Entries, func(e Entry) bool { return e.ID == id })
	if i < 0 {
		return ErrEntryNotFound
	}
	e := c.Entries[i]
	c.Entries = slices.Delete(c.Entries, i, i+1)
	c.History = append(c.History, findings.Change{Author: author, Field: "timeline", From: e.Kind, To: "removed", Time: now})
	c.Updated = now
	return nil
}

// AddFinding links a finding and records it on the timeline. It reports
// false when the finding was already linked.
func (c *Case) AddFinding(f *findings.Finding, author string, now time.Time) (bool, error) {
	if slices.Contains(c.Findings, f.ID) {
		return false, nil
	}
	if len(c.Findings) >= MaxFindings {
		return false, fmt.Errorf("a case holds at most %d findings", MaxFindings)
	}
	if _, err := c.AddEntry(Entry{Kind: KindFinding, FindingID: f.ID, Text: f.Title}, author, now); err != nil {
		return false, err
	}
	c.Findings = append(c.Findings, f.ID)
	c.AddEntities(f.Entities)
	if sevRank(f.EffectiveUrgency()) > sevRank(c.Severity) {
		// A case is at least as urgent as its worst finding.
		c.History = append(c.History, findings.Change{Author: author, Field: "severity", From: c.Severity, To: f.EffectiveUrgency(), Time: now})
		c.Severity = f.EffectiveUrgency()
	}
	return true, nil
}

// RemoveFinding unlinks a finding and drops its timeline entry.
func (c *Case) RemoveFinding(id, author string, now time.Time) bool {
	i := slices.Index(c.Findings, id)
	if i < 0 {
		return false
	}
	c.Findings = slices.Delete(c.Findings, i, i+1)
	c.Entries = slices.DeleteFunc(c.Entries, func(e Entry) bool { return e.Kind == KindFinding && e.FindingID == id })
	c.History = append(c.History, findings.Change{Author: author, Field: "finding", From: id, To: "removed", Time: now})
	c.Updated = now
	return true
}

// EntityFields are the event and finding fields collected as case
// entities.
var EntityFields = []string{"user", "src_user", "src", "src_host", "dest", "dest_host", "host",
	"process_name", "process_sha256", "process_md5", "file_sha256", "object", "member", "query", "url", "risk_object"}

// AddEntities merges entity values, skipping ones already present and
// risk_object_type, which describes rather than names an entity.
func (c *Case) AddEntities(m map[string]any) {
	for _, f := range EntityFields {
		v, ok := m[f]
		if !ok || v == nil {
			continue
		}
		var vals []string
		switch x := v.(type) {
		case []any:
			for _, y := range x {
				vals = append(vals, fmt.Sprint(y))
			}
		default:
			vals = []string{fmt.Sprint(x)}
		}
		for _, s := range vals {
			c.AddEntity(Entity{Field: f, Value: s})
		}
	}
}

// AddEntity adds one entity unless it is empty or already present.
func (c *Case) AddEntity(e Entity) bool {
	e.Field, e.Value = strings.TrimSpace(e.Field), strings.TrimSpace(e.Value)
	if e.Field == "" || e.Value == "" || e.Value == "-" || slices.Contains(c.Entities, e) {
		return false
	}
	c.Entities = append(c.Entities, e)
	return true
}

// EntityValues lists entity values for searching cases.
func (c *Case) EntityValues() []string {
	var out []string
	for _, e := range c.Entities {
		out = append(out, e.Value)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func sevRank(s string) int { return slices.Index(Severities, s) }

// TrimEvent bounds a pinned event's size, dropping _raw first.
func TrimEvent(ev map[string]any) (map[string]any, error) {
	b, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	if len(b) <= MaxEventBytes {
		return ev, nil
	}
	out := map[string]any{}
	for k, v := range ev {
		if k != "_raw" {
			out[k] = v
		}
	}
	if b, _ := json.Marshal(out); len(b) > MaxEventBytes {
		return nil, errors.New("the event is too large to pin to a case")
	}
	return out, nil
}

// NewID returns a case ID such as "CASE-20261012-3fa9c1d27b40e865". The
// 64 random bits make two cases with one ID practically impossible, and
// stores refuse to create a case whose ID exists (ErrExists) rather than
// replace it.
func NewID(now time.Time) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "CASE-" + now.UTC().Format("20060102") + "-" + hex.EncodeToString(b)
}

// NewEntryID returns a random timeline entry ID.
func NewEntryID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Store persists cases.
type Store interface {
	// Create adds a new case. It returns ErrExists, and changes nothing,
	// when a case with that ID exists.
	Create(ctx context.Context, c *Case) error
	Get(ctx context.Context, id string) (*Case, error)
	// Save replaces a whole case. Changes to a case go through Modify.
	Save(ctx context.Context, c *Case) error
	// Modify reads a case, lets change edit a fresh copy and writes it back
	// if change reports a change, but only if nobody else changed the case
	// in between; if someone did, it reads again and reruns change, so
	// change must be safe to run more than once. It returns the case as
	// written (or as read, when nothing changed), ErrNotFound when it is
	// not there, ErrBusy when others kept changing it, and change's own
	// error as it is.
	Modify(ctx context.Context, id string, change func(c *Case) (bool, error)) (*Case, error)
	// Delete removes one case by ID. A missing case is not an error.
	Delete(ctx context.Context, id string) error
	// Search returns matching cases, most recently updated first, without
	// their timelines, and the total number that match.
	Search(ctx context.Context, flt Filter) ([]*Case, int, error)
}

// Errors returned by stores and case methods.
var (
	ErrNotFound      = errors.New("case not found")
	ErrExists        = errors.New("a case with this ID exists")
	ErrEntryNotFound = errors.New("timeline entry not found")
	// ErrBusy is a Modify that lost to other changes of the same case on
	// every try.
	ErrBusy = errors.New("someone else changed this investigation at the same moment; try again")
)

// changeError carries the error of a Modify's change function through
// the retry loop, so it is returned as it is and never retried.
type changeError struct{ err error }

func (e changeError) Error() string { return e.err.Error() }

// modifyResult turns the outcome of a Modify loop into its error.
func modifyResult(err error) error {
	var ce changeError
	switch {
	case errors.As(err, &ce):
		return ce.err
	case errors.Is(err, store.ErrConflict):
		return ErrBusy
	case errors.Is(err, store.ErrNotFound):
		return ErrNotFound
	}
	return err
}

// OpenStatuses are the statuses that still need work.
var OpenStatuses = []string{findings.StatusNew, findings.StatusInProgress, findings.StatusPending}

// FileUsage counts the files attached to the case and their bytes.
func (c *Case) FileUsage() (n int, bytes int64) {
	for _, e := range c.Entries {
		if e.Kind == KindFile {
			n++
			bytes += e.FileSize
		}
	}
	return n, bytes
}
