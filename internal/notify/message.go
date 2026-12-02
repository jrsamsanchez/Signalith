// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jrsamsanchez/signalith/internal/detect"
	"github.com/jrsamsanchez/signalith/internal/findings"
)

// Message kinds.
const (
	KindFinding = "finding"
	// KindSummary stands for several findings at once, when one pass
	// would send a channel more than FloodLimit messages.
	KindSummary = "summary"
	KindTest    = "test"
	// KindApproval asks people to approve a playbook step about a
	// finding: Ask says what waits, and Link opens the Approvals page.
	KindApproval = "approval"
	// KindAudit is about one of Signalith's own audit records, sent by an
	// audit alert (see AuditAlerts).
	KindAudit = "audit"
	// KindAuditSummary stands for several audit alerts at once.
	KindAuditSummary = "audit_summary"
)

// isSummary reports whether m stands for several messages at once.
func (m Message) isSummary() bool { return m.Kind == KindSummary || m.Kind == KindAuditSummary }

// summaryHint says, in a summary, where to see what it stands for.
func (m Message) summaryHint() string {
	if m.Kind == KindAuditSummary {
		return "There were too many to send one message each. Open the Audit page to see them all."
	}
	return "There were too many to send one message each. Open the Findings page to see them all."
}

// Entities are the entity fields a message names, in order, with their
// labels.
var Entities = []struct{ Field, Label string }{
	{"user", "User"}, {"host", "Host"}, {"src", "Source"}, {"dest", "Destination"},
}

// Message is what a channel is sent about one finding, or about several
// at once. It never holds the event that fired, or the finding's result
// row: only its title, urgency, detection, MITRE techniques, key
// entities, risk score, when it was raised and a link, so a chat channel
// or mailbox never receives raw log data.
type Message struct {
	Kind        string            `json:"kind"`
	FindingID   string            `json:"finding_id,omitempty"`
	Title       string            `json:"title"`
	Urgency     string            `json:"urgency,omitempty"`
	Severity    string            `json:"severity,omitempty"`
	DetectionID string            `json:"detection_id,omitempty"`
	MITRE       []string          `json:"mitre,omitempty"`
	Entities    map[string]string `json:"entities,omitempty"`
	RiskScore   *float64          `json:"risk_score,omitempty"`
	Created     time.Time         `json:"created"`
	// Credit names the rule's author and licence, as in "Rule by Florian
	// Roth, from Sigma (DRL-1.1, ...)", for a rule whose licence asks
	// for it; "" for built-in rules.
	Credit string `json:"credit,omitempty"`
	// Link opens the Findings page; "" when server.public_url is not
	// known.
	Link   string `json:"link,omitempty"`
	Sample bool   `json:"sample,omitempty"`
	// Late is set on a finding sent again because it is still unassigned
	// past its due time.
	Late bool `json:"late,omitempty"`
	// Count is how many findings a summary stands for.
	Count int `json:"count,omitempty"`
	// Ask says what waits for approval, in a KindApproval message, as in
	// "Playbook Brute force response waits for approval to: Send POST to
	// fw.example.com for 203.0.113.7."
	Ask string `json:"ask,omitempty"`
	// RunID and Step name the playbook run and the step that waits, in a
	// KindApproval message, for the buttons of interactive channels.
	RunID string `json:"run_id,omitempty"`
	Step  int    `json:"step,omitempty"`

	// The audit record a KindAudit message is about: its ID, the audit
	// alert that matched it, its action, what it was done to, the server
	// that logged it, the tenant it was done in and, for a failed
	// sign-in, why. Who did it and from where are Entities user and src.
	AuditID     string `json:"audit_id,omitempty"`
	AuditAlert  string `json:"audit_alert,omitempty"`
	AuditAction string `json:"audit_action,omitempty"`
	AuditTarget string `json:"audit_target,omitempty"`
	AuditServer string `json:"audit_server,omitempty"`
	AuditTenant string `json:"audit_tenant,omitempty"`
	AuditReason string `json:"audit_reason,omitempty"`
}

// Limits on the text of a message, which comes from the events that
// fired.
const (
	maxTitle  = 300
	maxEntity = 200
	maxMITRE  = 20
	maxCredit = 500
)

// FindingsLink returns the link to the Findings page of the Signalith at
// publicURL, or "" when it is not known.
func FindingsLink(publicURL string) string {
	publicURL = strings.TrimRight(strings.TrimSpace(publicURL), "/")
	if publicURL == "" {
		return ""
	}
	return publicURL + "/#findings"
}

// NewMessage returns the message about a finding. A link to the Findings
// page (FindingsLink) is made to open this finding.
func NewMessage(f *findings.Finding, link string) Message {
	if id := clean(f.ID, 100); id != "" && strings.HasSuffix(link, "/#findings") {
		link += "?id=" + url.QueryEscape(id)
	}
	m := Message{
		Kind: KindFinding, FindingID: clean(f.ID, 100), Title: clean(f.Title, maxTitle),
		Urgency: clean(f.EffectiveUrgency(), 20), Severity: clean(f.Severity, 20), DetectionID: clean(f.DetectionID, 200),
		Created: f.Created.UTC(), Credit: clean(f.Credit, maxCredit), Link: link, Sample: f.Sample != "",
	}
	if m.Title == "" {
		m.Title = m.DetectionID
	}
	for i, t := range f.MITRE {
		if i == maxMITRE {
			break
		}
		if t = clean(t, 20); t != "" {
			m.MITRE = append(m.MITRE, t)
		}
	}
	for _, e := range Entities {
		v, ok := f.Entities[e.Field]
		if !ok || v == nil {
			continue
		}
		if s := shown(fmt.Sprint(v), maxEntity); s != "" {
			if m.Entities == nil {
				m.Entities = map[string]string{}
			}
			m.Entities[e.Field] = s
		}
	}
	if score, ok := RiskScore(f); ok {
		m.RiskScore = &score
	}
	return m
}

// ApprovalsLink returns the link to the Approvals page of the Signalith
// at publicURL, or "" when it is not known.
func ApprovalsLink(publicURL string) string {
	publicURL = strings.TrimRight(strings.TrimSpace(publicURL), "/")
	if publicURL == "" {
		return ""
	}
	return publicURL + "/#approvals"
}

// ApprovalMessage asks a channel to approve a playbook step about a
// finding: ask says what waits, link opens the Approvals page, and runID
// and step name the run and the step that waits.
func ApprovalMessage(f *findings.Finding, ask, link, runID string, step int) Message {
	m := NewMessage(f, link)
	m.Kind, m.Ask, m.RunID, m.Step = KindApproval, clean(ask, 1000), runID, step
	return m
}

// summaryMessage stands for count findings sent in one message.
func summaryMessage(count int, link string, now time.Time) Message {
	return Message{Kind: KindSummary, Title: fmt.Sprintf("And %d more new %s", count, plural(count, "finding", "findings")),
		Count: count, Link: link, Created: now.UTC()}
}

// TestMessage is what Send test sends: made-up values, marked as a test.
func TestMessage(link string, now time.Time) Message {
	score := 0.0
	return Message{
		Kind: KindTest, FindingID: "test", Title: "Test message from Signalith", Urgency: "informational", Severity: "informational",
		DetectionID: "test", Entities: map[string]string{"user": "test-user", "host": "test-host"}, RiskScore: &score,
		Created: now.UTC(), Link: link,
	}
}

// clean makes text from a finding safe to put in a message: control
// characters (line breaks among them) become spaces, and it is cut to at
// most max characters.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return cut(s, max)
}

// shown is clean for a value from an event, which anyone who can get a
// line into a log controls: characters that hide or disguise text, such
// as a right-to-left override or a zero-width space, are written as
// markers like ⟨U+202E⟩ (detect.ShowHidden), as the web UI shows them.
func shown(s string, max int) string {
	return cut(detect.ShowHidden(clean(s, len(s))), max)
}

// cut shortens s to at most max characters.
func cut(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max-1]) + "…"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// UrgencyLabel is an urgency as people read it: High.
func UrgencyLabel(u string) string {
	switch u {
	case "":
		return "Unknown"
	case "informational":
		return "Informational"
	}
	return strings.ToUpper(u[:1]) + u[1:]
}

// headline is the first line of a message, as in "High: Brute force from
// 10.0.0.5".
func (m Message) headline() string {
	switch m.Kind {
	case KindSummary, KindAuditSummary:
		return m.Title
	case KindTest:
		return m.Title
	case KindApproval:
		return "Approval needed: " + m.Title
	}
	h := UrgencyLabel(m.Urgency) + ": " + m.Title
	if m.Sample {
		h += " (sample data)"
	}
	return h
}

// fact is one labeled value of a message.
type fact struct{ Label, Value string }

// facts are the message's details, in order, without the title.
func (m Message) facts() []fact {
	switch m.Kind {
	case KindSummary:
		return []fact{{"Findings", fmt.Sprint(m.Count)}}
	case KindAuditSummary:
		return []fact{{"Audit alerts", fmt.Sprint(m.Count)}}
	case KindAudit:
		return m.auditFacts()
	}
	var out []fact
	if m.Urgency != "" {
		u := UrgencyLabel(m.Urgency)
		if m.Severity != "" && m.Severity != m.Urgency {
			u += " (severity " + m.Severity + ")"
		}
		out = append(out, fact{"Urgency", u})
	}
	if m.DetectionID != "" {
		out = append(out, fact{"Detection", m.DetectionID})
	}
	if len(m.MITRE) > 0 {
		out = append(out, fact{"MITRE ATT&CK", strings.Join(m.MITRE, ", ")})
	}
	for _, e := range Entities {
		if v := m.Entities[e.Field]; v != "" {
			out = append(out, fact{e.Label, v})
		}
	}
	if m.RiskScore != nil {
		out = append(out, fact{"Risk score", trimFloat(*m.RiskScore)})
	}
	if !m.Created.IsZero() {
		out = append(out, fact{"Raised", m.Created.UTC().Format("2006-01-02 15:04:05 UTC")})
	}
	return out
}

// text is the message as plain text, for email.
func (m Message) text(channel string) string {
	var b strings.Builder
	switch m.Kind {
	case KindTest:
		b.WriteString("This is a test message from Signalith. If you can read it, Signalith can send notifications to " + channel + ".\n\n")
	case KindSummary, KindAuditSummary:
		fmt.Fprintf(&b, "%s.\n\n%s\n\n", m.Title, m.summaryHint())
	case KindApproval:
		b.WriteString(m.headline() + "\n\n" + m.Ask + " Approve or reject it on the Approvals page within 24 hours.\n\n")
	default:
		b.WriteString(m.headline() + "\n\n")
	}
	if !m.isSummary() {
		facts := m.facts()
		width := 0
		for _, f := range facts {
			width = max(width, utf8.RuneCountInString(f.Label))
		}
		for _, f := range facts {
			fmt.Fprintf(&b, "%-*s %s\n", width+1, f.Label+":", f.Value)
		}
		b.WriteString("\n")
	}
	if m.Credit != "" {
		b.WriteString(m.Credit + "\n\n")
	}
	if m.Link != "" && m.Kind == KindApproval {
		b.WriteString("Approve or reject: " + m.Link + "\n\n")
	} else if m.Link != "" {
		b.WriteString("Open in Signalith: " + m.Link + "\n\n")
	}
	b.WriteString("-- \nSent by Signalith. Admins choose what is sent where on the Notifications page.\n")
	return b.String()
}

// subject is an email's subject line.
func (m Message) subject() string {
	return clean("[Signalith] "+m.headline(), 200)
}

// WebhookVersion is the version of the webhook body's schema. Fields may
// be added within a version; none are removed or changed.
const WebhookVersion = 1

// WebhookBody is the JSON a webhook channel posts.
type WebhookBody struct {
	Version int    `json:"version"`
	Type    string `json:"type"` // finding, summary, approval, audit, audit_summary or test
	// Sent is when the message was sent; a receiver can refuse old ones.
	Sent    time.Time       `json:"sent"`
	Finding *WebhookFinding `json:"finding,omitempty"`
	Summary *WebhookSummary `json:"summary,omitempty"`
	// Approval, in an approval message, says what waits for approval.
	Approval *WebhookApproval `json:"approval,omitempty"`
	// Audit, in an audit message, is the audit record it is about.
	Audit *WebhookAudit `json:"audit,omitempty"`
}

// WebhookAudit is the audit record an audit message is about.
type WebhookAudit struct {
	ID       string    `json:"id"`
	Alert    string    `json:"alert"`
	Title    string    `json:"title"`
	Urgency  string    `json:"urgency"`
	Action   string    `json:"action"`
	User     string    `json:"user"`
	SourceIP string    `json:"source_ip"`
	Target   string    `json:"target"`
	Server   string    `json:"server"`
	Tenant   string    `json:"tenant"`
	Reason   string    `json:"reason"`
	Time     time.Time `json:"time"`
	Link     string    `json:"link"`
}

// WebhookApproval is a playbook step waiting for approval.
type WebhookApproval struct {
	Text string `json:"text"`
	Link string `json:"link"`
}

// WebhookFinding is the finding a webhook message is about.
type WebhookFinding struct {
	ID        string            `json:"id"`
	Title     string            `json:"title"`
	Urgency   string            `json:"urgency"`
	Severity  string            `json:"severity"`
	Detection string            `json:"detection"`
	MITRE     []string          `json:"mitre"`
	Entities  map[string]string `json:"entities"`
	RiskScore *float64          `json:"risk_score"`
	Created   time.Time         `json:"created"`
	Link      string            `json:"link"`
	Sample    bool              `json:"sample"`
	// Credit names the rule's author and licence; "" for built-in rules.
	Credit string `json:"credit"`
	// Late is true when the finding is sent again because nobody picked
	// it up by its due time.
	Late bool `json:"late,omitempty"`
}

// WebhookSummary stands for several new findings at once.
type WebhookSummary struct {
	Count int    `json:"count"`
	Text  string `json:"text"`
	Link  string `json:"link"`
}

// webhookBody returns the webhook body of a message.
func (m Message) webhookBody(sent time.Time) WebhookBody {
	b := WebhookBody{Version: WebhookVersion, Type: m.Kind, Sent: sent.UTC()}
	if m.Kind == KindAudit {
		b.Audit = &WebhookAudit{ID: m.AuditID, Alert: m.AuditAlert, Title: m.Title, Urgency: m.Urgency, Action: m.AuditAction,
			User: m.Entities["user"], SourceIP: m.Entities["src"], Target: m.AuditTarget, Server: m.AuditServer,
			Tenant: m.AuditTenant, Reason: m.AuditReason, Time: m.Created, Link: m.Link}
		return b
	}
	if m.isSummary() {
		b.Summary = &WebhookSummary{Count: m.Count, Text: m.Title, Link: m.Link}
		return b
	}
	mitre := slices.Clone(m.MITRE)
	if mitre == nil {
		mitre = []string{}
	}
	ent := map[string]string{}
	for k, v := range m.Entities {
		ent[k] = v
	}
	b.Finding = &WebhookFinding{ID: m.FindingID, Title: m.Title, Urgency: m.Urgency, Severity: m.Severity, Detection: m.DetectionID,
		MITRE: mitre, Entities: ent, RiskScore: m.RiskScore, Created: m.Created, Link: m.Link, Sample: m.Sample,
		Credit: m.Credit, Late: m.Late}
	if m.Kind == KindApproval {
		b.Approval = &WebhookApproval{Text: m.Ask, Link: m.Link}
	}
	return b
}

// linkLabel names a message's link button.
func (m Message) linkLabel() string {
	if m.Kind == KindApproval {
		return "Approve or reject"
	}
	return "Open in Signalith"
}

// slackEscape escapes the characters Slack's mrkdwn gives meaning to
// (links and mentions are written <...>).
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// slackBody returns a Slack incoming webhook message in Block Kit for
// channel c. Text from the finding goes in plain_text elements, which
// Slack shows as they are, so it cannot add links, mentions or
// formatting; only the fallback text Slack shows in notifications is
// mrkdwn, escaped. On an interactive channel the message carries buttons
// (see Message.buttons), whose clicks Slack sends to Signalith.
func (m Message) slackBody(c Channel) map[string]any {
	plain := func(s string, max int) map[string]any {
		return map[string]any{"type": "plain_text", "text": cut(s, max), "emoji": false}
	}
	buttons := m.buttons(c)
	blocks := []any{map[string]any{"type": "header", "text": plain(m.headline(), 150)}}
	switch m.Kind {
	case KindTest:
		text := "If you can read this, Signalith can send notifications to " + c.Label() + "."
		if c.Interactive() {
			text += " Messages here carry buttons to acknowledge findings and approve or reject playbook steps."
		}
		blocks = append(blocks, map[string]any{"type": "section", "text": plain(text, 2000)})
	case KindSummary, KindAuditSummary:
		blocks = append(blocks, map[string]any{"type": "section", "text": plain(m.summaryHint(), 2000)})
	case KindApproval:
		blocks = append(blocks, map[string]any{"type": "section", "text": plain(m.Ask+" "+m.approvalHint(c), 2000)})
	}
	if !m.isSummary() {
		var fields []any
		for _, f := range m.facts() {
			if len(fields) == 10 {
				break
			}
			fields = append(fields, plain(f.Label+"\n"+f.Value, 2000))
		}
		if len(fields) > 0 {
			blocks = append(blocks, map[string]any{"type": "section", "fields": fields})
		}
	}
	if m.Credit != "" {
		blocks = append(blocks, map[string]any{"type": "context", "elements": []any{plain(m.Credit, 2000)}})
	}
	var elements []any
	for _, b := range buttons {
		e := map[string]any{"type": "button", "text": plain(ButtonLabel(b.Action), 75), "action_id": "signalith_" + b.Action,
			"value": SignButton(c, b)}
		switch b.Action {
		case ButtonApprove:
			e["style"] = "primary"
			// Approving runs the action, so Slack asks once more.
			e["confirm"] = map[string]any{"title": plain("Approve this step?", 100), "text": plain(cut(m.Ask, 300), 300),
				"confirm": plain("Approve", 30), "deny": plain("Cancel", 30)}
		case ButtonReject:
			e["style"] = "danger"
		}
		elements = append(elements, e)
	}
	if m.Link != "" {
		elements = append(elements, map[string]any{"type": "button", "text": plain(m.linkLabel(), 75), "url": m.Link, "action_id": "signalith_open"})
	}
	if len(elements) > 0 {
		blocks = append(blocks, map[string]any{"type": "actions", "block_id": "signalith_actions", "elements": elements})
	}
	return map[string]any{"text": slackEscape(m.headline()), "blocks": blocks, "unfurl_links": false, "unfurl_media": false}
}

// approvalHint says how to approve or reject a step on channel c.
func (m Message) approvalHint(c Channel) string {
	switch {
	case c.Interactive() && c.ApproveInChat:
		return "Approve or reject it here or on the Approvals page within 24 hours."
	case c.Interactive():
		return "Reject it here, or approve or reject it on the Approvals page, within 24 hours."
	}
	return "Approve or reject it on the Approvals page within 24 hours."
}

// teamsEscape keeps text from a finding from being read as markdown in an
// Adaptive Card, where it could add links or formatting.
func teamsEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "`", "\\`", "~", `\~`, "<", "&lt;", ">", "&gt;").Replace(s)
}

// teamsBody returns a Teams Workflows webhook message: an Adaptive Card in
// the "message" envelope that the "Post to a channel when a webhook
// request is received" workflow expects.
func (m Message) teamsBody(c Channel) map[string]any {
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content":     m.teamsCard(c),
		}},
	}
}

// teamsCard returns the message as an Adaptive Card for channel c. On a
// Teams app channel it carries buttons (Action.Execute), whose clicks
// Teams sends to Signalith.
func (m Message) teamsCard(c Channel) map[string]any {
	body := []any{map[string]any{"type": "TextBlock", "text": teamsEscape(m.headline()), "weight": "Bolder", "size": "Medium", "wrap": true}}
	switch m.Kind {
	case KindTest:
		text := "If you can read this, Signalith can send notifications to " + c.Label() + "."
		if c.Interactive() {
			text += " Messages here carry buttons to acknowledge findings and approve or reject playbook steps."
		}
		body = append(body, map[string]any{"type": "TextBlock", "text": teamsEscape(text), "wrap": true})
	case KindSummary, KindAuditSummary:
		body = append(body, map[string]any{"type": "TextBlock", "text": m.summaryHint(), "wrap": true})
	case KindApproval:
		body = append(body, map[string]any{"type": "TextBlock", "text": teamsEscape(m.Ask + " " + m.approvalHint(c)), "wrap": true})
	}
	if !m.isSummary() {
		var facts []any
		for _, f := range m.facts() {
			facts = append(facts, map[string]any{"title": f.Label, "value": teamsEscape(f.Value)})
		}
		if len(facts) > 0 {
			body = append(body, map[string]any{"type": "FactSet", "facts": facts})
		}
	}
	if m.Credit != "" {
		body = append(body, map[string]any{"type": "TextBlock", "text": teamsEscape(m.Credit), "size": "Small", "isSubtle": true, "wrap": true})
	}
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    body,
	}
	var actions []any
	if c.Type == TypeTeamsApp {
		for _, b := range m.buttons(c) {
			a := map[string]any{"type": "Action.Execute", "title": ButtonLabel(b.Action), "verb": TeamsVerb(b.Action),
				"data": map[string]any{TeamsButtonField: SignButton(c, b)}}
			switch b.Action {
			case ButtonApprove:
				a["style"] = "positive"
			case ButtonReject:
				a["style"] = "destructive"
			}
			actions = append(actions, a)
		}
	}
	if m.Link != "" {
		actions = append(actions, map[string]any{"type": "Action.OpenUrl", "title": m.linkLabel(), "url": m.Link})
	}
	if len(actions) > 0 {
		card["actions"] = actions
	}
	return card
}

// TeamsButtonField holds a button's signed value in the data of its
// Action.Execute.
const TeamsButtonField = "signalith"

// TeamsVerb is the Action.Execute verb of a button action.
func TeamsVerb(action string) string { return "signalith." + action }

// auditFacts are the details of an audit message.
func (m Message) auditFacts() []fact {
	out := []fact{{"Urgency", UrgencyLabel(m.Urgency)}}
	add := func(label, v string) {
		if v != "" {
			out = append(out, fact{label, v})
		}
	}
	add("Audit alert", m.AuditAlert)
	add("Action", m.AuditAction)
	add("User", m.Entities["user"])
	add("From", m.Entities["src"])
	add("Target", m.AuditTarget)
	add("Reason", m.AuditReason)
	add("Tenant", m.AuditTenant)
	add("Server", m.AuditServer)
	if !m.Created.IsZero() {
		out = append(out, fact{"When", m.Created.UTC().Format("2006-01-02 15:04:05 UTC")})
	}
	return out
}
