// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Fixed end times: tests never depend on the clock.
var (
	end1 = time.Date(2026, 12, 8, 15, 30, 0, 0, time.UTC)
	end2 = time.Date(2027, 3, 1, 2, 7, 0, 0, time.UTC)
)

func mustPlan(t testing.TB, seed uint64, end time.Time) *Plan {
	t.Helper()
	p, err := NewPlan(seed, end)
	if err != nil {
		t.Fatalf("seed %d: %v", seed, err)
	}
	return p
}

// truth is the sheet the plan itself would pass with: each question's
// first accepted answer, or for a choice the listed item it names.
func truth(p *Plan) map[string]string {
	out := map[string]string{}
	for _, it := range p.Items {
		out[it.ID] = it.Answers[0]
		for _, c := range it.Choices {
			if Normalize(KindChoice, c) == it.Answers[0] {
				out[it.ID] = c
			}
		}
	}
	return out
}

// manyPlans are seeds 1..n at end1, built once in parallel and shared.
var (
	manyOnce  sync.Once
	manyCache []*Plan
	manyErr   error
)

const manySeeds = 2000

func many(t *testing.T) []*Plan {
	t.Helper()
	if quick() {
		t.Skip("builds 2000 scenarios")
	}
	manyOnce.Do(func() {
		manyCache = make([]*Plan, manySeeds)
		var mu sync.Mutex
		var wg sync.WaitGroup
		next := make(chan int)
		for range runtime.GOMAXPROCS(0) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range next {
					p, err := NewPlan(uint64(i+1), end1)
					mu.Lock()
					if err != nil && manyErr == nil {
						manyErr = err
					}
					manyCache[i] = p
					mu.Unlock()
				}
			}()
		}
		for i := range manySeeds {
			next <- i
		}
		close(next)
		wg.Wait()
	})
	if manyErr != nil {
		t.Fatal(manyErr)
	}
	return manyCache
}

func TestBadInputsRefused(t *testing.T) {
	if p, err := NewPlan(0, end1); err == nil || p != nil {
		t.Fatal("seed 0 was accepted")
	}
	for _, end := range []time.Time{{}, time.Date(1999, 12, 31, 0, 0, 0, 0, time.UTC), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if _, err := NewPlan(1, end); err == nil {
			t.Fatalf("end time %v was accepted", end)
		}
	}
}

func TestEndTruncatedToTheMinuteInUTC(t *testing.T) {
	zone := time.FixedZone("x", 5*3600+30*60)
	p := mustPlan(t, 9, time.Date(2026, 12, 8, 21, 0, 42, 999, zone))
	if want := time.Date(2026, 12, 8, 15, 30, 0, 0, time.UTC); !p.End.Equal(want) || p.End.Location() != time.UTC {
		t.Fatalf("end = %v, want %v", p.End, want)
	}
	for _, r := range eventTimes(t, p.Events()) {
		if r.After(p.End) || r.Before(p.End.Add(-Window)) {
			t.Fatalf("event at %v is outside %v-6h..%v", r, p.End, p.End)
		}
	}
}

// eventTimes reads every line's own time: TimeCreated, ts, or the
// syslog line's leading time.
func eventTimes(t *testing.T, events []byte) []time.Time {
	t.Helper()
	var out []time.Time
	for i, line := range bytes.Split(bytes.TrimRight(events, "\n"), []byte("\n")) {
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		var s string
		switch {
		case m["TimeCreated"] != nil:
			s = m["TimeCreated"].(string)
		case m["ts"] != nil:
			s = m["ts"].(string)
		case m["log"] != nil:
			s, _, _ = strings.Cut(m["log"].(string), " ")
		default:
			t.Fatalf("line %d has no time: %s", i+1, line)
		}
		ts, err := time.Parse(time.RFC3339Nano, s)
		if err != nil || !strings.HasSuffix(s, "Z") {
			t.Fatalf("line %d: time %q is not RFC 3339 UTC", i+1, s)
		}
		out = append(out, ts)
	}
	return out
}

func TestDeterministic(t *testing.T) {
	for _, seed := range []uint64{1, 77, 1 << 63} {
		a, b := mustPlan(t, seed, end2), mustPlan(t, seed, end2)
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if !bytes.Equal(ja, jb) {
			t.Errorf("seed %d: two plans differ", seed)
		}
		ea, eb := a.Events(), b.Events()
		if len(ea) == 0 || !bytes.Equal(ea, eb) {
			t.Errorf("seed %d: two renders differ or are empty", seed)
		}
		if !bytes.Equal(ea, a.Events()) {
			t.Errorf("seed %d: Events differs between calls", seed)
		}
	}
	if bytes.Equal(mustPlan(t, 5, end1).Events(), mustPlan(t, 6, end1).Events()) {
		t.Error("two seeds gave the same events")
	}
	if bytes.Equal(mustPlan(t, 5, end1).Events(), mustPlan(t, 5, end1.Add(time.Minute)).Events()) {
		t.Error("two end times gave the same events")
	}
}

// Golden digests (Format 2): a change to any of these means scenarios
// changed, which needs a new Format.
func TestGolden(t *testing.T) {
	cases := []struct {
		seed          uint64
		end           time.Time
		shape         string
		events, items string
	}{
		{1, end1, goldenShape1, goldenEvents1, goldenItems1},
		{42, end2, goldenShape42, goldenEvents42, goldenItems42},
		{20261208, end1, goldenShapeBig, goldenEventsBig, goldenItemsBig},
	}
	for _, c := range cases {
		p := mustPlan(t, c.seed, c.end)
		ev := sha256.Sum256(p.Events())
		items, _ := json.Marshal(p.Items)
		it := sha256.Sum256(items)
		got := [3]string{p.Shape, hex.EncodeToString(ev[:]), hex.EncodeToString(it[:])}
		if want := [3]string{c.shape, c.events, c.items}; got != want {
			t.Errorf("seed %d:\n got %q\nwant %q", c.seed, got, want)
		}
		if p.Digest != got[1] {
			t.Errorf("seed %d: plan digest %s, events %s", c.seed, p.Digest, got[1])
		}
	}
}

const (
	goldenShape1    = "link/mshta/procdump/rdp/account@first/dns/2|lockout|certutil,adminpsexec,scanner"
	goldenEvents1   = "38947d2baba4eb0e95c0271470f9f44b155a4a08dc2603520debd31ce7e6dfe6"
	goldenItems1    = "1c8e5696471ce20d645283adb07722f1e4ae7d6d4c297c24239ea7b7488b4569"
	goldenShape42   = "webshell/regsvr32/kerberoast/winrm/service@first/ransom/3|miner|stalepw,backup,adminpsexec"
	goldenEvents42  = "3dca8aa898fc653dc63dfd6523a83e8afe107c77474921e63c40108df08bde65"
	goldenItems42   = "44f31ff9abdba5647140a76bfb26aa415e143fc8ca3af144d43b4544e90e01f9"
	goldenShapeBig  = "iso/wscript/procdump/winrm/account@first/c2/2|miner,phish|newsvc,scanner,adminpsexec"
	goldenEventsBig = "3a3d7d6fc95e6bda486f73f53d08d2d06e3b9a7cc9e14b5ce218c70cff7e63d3"
	goldenItemsBig  = "c6611ec74993d6d3b292a5c818f668543e24363b49a2a762f14b406d80be3f52"
)

// FB-08: the generator is ChaCha8 keyed by SHA-256 over a label and the
// seed, so the file's random values do not give the seed away.
func TestRNGIsKeyedChaCha8(t *testing.T) {
	if Format != 2 {
		t.Fatalf("Format %d: the ChaCha8 generator is Format 2", Format)
	}
	key := sha256.Sum256(append([]byte("signalith learnfinal rng v2\x00"), 0, 0, 0, 0, 0, 0, 0, 42))
	want := rand.New(rand.NewChaCha8(key))
	g := newRNG(42)
	for i := 0; i < 64; i++ {
		if a, b := g.r.Uint64(), want.Uint64(); a != b {
			t.Fatalf("output %d: %x, want %x", i, a, b)
		}
	}
	// The raw seed is not the key: a ChaCha8 keyed by the seed's own bytes
	// gives other output.
	var raw [32]byte
	raw[31] = 42
	if newRNG(42).r.Uint64() == rand.New(rand.NewChaCha8(raw)).Uint64() {
		t.Error("the generator is keyed by the bare seed")
	}
}

func TestPlanShape(t *testing.T) {
	p := mustPlan(t, 3, end1)
	if p.Format != Format || len(p.Items) != NumQuestions || len(p.Questions()) != NumQuestions {
		t.Fatalf("format %d, %d items", p.Format, len(p.Items))
	}
	b := p.Briefing()
	if len(b.Intel) != numIntel || len(b.Assets) < numHosts || len(b.Rules) == 0 {
		t.Fatalf("briefing: %d intel, %d assets, %d rules", len(b.Intel), len(b.Assets), len(b.Rules))
	}
	for _, q := range p.Questions() {
		if q.ID == "" || q.Text == "" || q.Kind == "" {
			t.Errorf("incomplete question %+v", q)
		}
		if (q.Kind == KindChoice) != (len(q.Choices) == 20) {
			t.Errorf("%s: kind %s with %d choices", q.ID, q.Kind, len(q.Choices))
		}
		if strings.Contains(strings.ToLower(q.Text), "finding id") && !strings.Contains(q.Text, "No question") {
			t.Errorf("%s asks for a finding ID", q.ID)
		}
	}
	// Questions carries no answers.
	qj, _ := json.Marshal(p.Questions())
	if bytes.Contains(qj, []byte(`"answers"`)) || bytes.Contains(qj, []byte(`"decoys"`)) || bytes.Contains(qj, []byte(`"template"`)) {
		t.Error("Questions leaks grading data")
	}
}

func TestGradeOwnTruthAndWrongSheets(t *testing.T) {
	for _, p := range many(t)[:300] {
		tr := truth(p)
		if got := p.Grade(tr); got != NumQuestions {
			t.Fatalf("seed %d: own truth scores %d", p.Seed, got)
		}
		wrong := map[string]string{}
		for _, it := range p.Items {
			wrong[it.ID] = map[string]string{KindAccount: "nobody.here", KindHost: "ws-none-99", KindIP: "192.0.2.255",
				KindDomain: "nowhere.example", KindTime: "1999-01-01 00:00", KindTechnique: "T9999.999", KindCount: "100000",
				KindChoice: "not on the list"}[it.Kind]
		}
		if got := p.Grade(wrong); got != 0 {
			t.Fatalf("seed %d: an all-wrong sheet scores %d", p.Seed, got)
		}
		if got := p.Grade(nil); got != 0 {
			t.Fatalf("seed %d: no answers scores %d", p.Seed, got)
		}
		// Unknown IDs are ignored; a missing answer is wrong.
		partial := map[string]string{"q99": "x", "": "y"}
		for id, a := range tr {
			partial[id] = a
		}
		delete(partial, p.Items[0].ID)
		if got := p.Grade(partial); got != NumQuestions-1 {
			t.Fatalf("seed %d: partial sheet scores %d", p.Seed, got)
		}
		// Empty answers never match.
		empty := map[string]string{}
		for _, it := range p.Items {
			empty[it.ID] = "  "
		}
		if p.Grade(empty) != 0 {
			t.Fatalf("seed %d: blank answers score", p.Seed)
		}
	}
}

// The plan's answers written the way a learner might: other case, a
// domain prefix on an account, a port on an address, a time in RFC 3339
// with an offset.
func TestGradeAcceptsLearnerForms(t *testing.T) {
	p := mustPlan(t, 11, end1)
	zone := time.FixedZone("CET", 3600)
	sheet := map[string]string{}
	for id, a := range truth(p) {
		var it Item
		for _, x := range p.Items {
			if x.ID == id {
				it = x
			}
		}
		switch it.Kind {
		case KindAccount:
			a = `CORP\` + strings.ToUpper(a)
		case KindHost:
			a = strings.ToUpper(a) + ".corp.test"
		case KindIP:
			a = "src=" + a + ":443"
		case KindDomain:
			a = "https://" + strings.ToUpper(a) + "/path"
		case KindTime:
			tm, _ := time.Parse(timeFormat, a)
			a = tm.Add(37 * time.Second).In(zone).Format(time.RFC3339)
		case KindTechnique:
			a = strings.ToLower(a) + " (technique)"
		case KindCount:
			a = " " + a + " events."
		case KindChoice:
			a = strings.ToUpper(a)
		}
		sheet[id] = a
	}
	if got := p.Grade(sheet); got != NumQuestions {
		t.Fatalf("learner forms score %d: %v", got, sheet)
	}
}

// Every answer is in the events or the briefing: names and addresses
// appear as whole tokens, times are the minute of an event, choices are
// on the list.
func TestAnswersAreFindable(t *testing.T) {
	technique := regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	count := regexp.MustCompile(`^[1-9]\d*$`)
	for _, seed := range []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 99, 1234, 98765} {
		p := mustPlan(t, seed, end1)
		ev := p.Events()
		low := bytes.ToLower(ev)
		brief, _ := json.Marshal(p.Briefing())
		lowBrief := bytes.ToLower(brief)
		minutesSeen := map[string]bool{}
		for _, tm := range eventTimes(t, ev) {
			minutesSeen[at(tm)] = true
		}
		for _, it := range p.Items {
			for _, a := range it.Answers {
				switch it.Kind {
				case KindAccount, KindHost, KindIP, KindDomain:
					if !appears(low, a) && !appears(lowBrief, a) {
						t.Errorf("seed %d %s (%s): %q is in neither events nor briefing", seed, it.ID, it.Template, a)
					}
				case KindTime:
					if !minutesSeen[a] {
						t.Errorf("seed %d %s (%s): no event at %s", seed, it.ID, it.Template, a)
					}
				case KindTechnique:
					if !technique.MatchString(a) {
						t.Errorf("seed %d %s: technique %q", seed, it.ID, a)
					}
				case KindCount:
					if !count.MatchString(a) {
						t.Errorf("seed %d %s: count %q", seed, it.ID, a)
					}
				case KindChoice:
					if !inChoices(it.Choices, a) {
						t.Errorf("seed %d %s: %q not among the choices", seed, it.ID, a)
					}
				}
			}
			if it.Kind == KindChoice {
				seen := map[string]bool{}
				for _, c := range it.Choices {
					n := Normalize(KindChoice, c)
					if seen[n] || n == "" {
						t.Errorf("seed %d %s: choice %q twice or empty", seed, it.ID, c)
					}
					seen[n] = true
				}
			}
		}
	}
}

// Decision questions: answering with the look-alike's entity is wrong,
// and every plan has at least minDecisions of them.
func TestDecoyAnswersAreWrong(t *testing.T) {
	for _, p := range many(t)[:500] {
		n := 0
		for _, it := range p.Items {
			if !it.Decision {
				continue
			}
			n++
			if len(it.Decoys) == 0 {
				t.Fatalf("seed %d %s: a decision with no decoy", p.Seed, it.ID)
			}
			for _, d := range it.Decoys {
				sheet := truth(p)
				sheet[it.ID] = d
				if p.Grade(sheet) != NumQuestions-1 {
					t.Fatalf("seed %d %s (%s): decoy %q is accepted", p.Seed, it.ID, it.Template, d)
				}
			}
		}
		if n < minDecisions {
			t.Fatalf("seed %d: %d decision questions", p.Seed, n)
		}
	}
}

// shapeSpace is how many scenario shapes the templates allow before any
// name is chosen: the intrusion's variants (with where persistence goes
// and how many servers it reaches), times the choice of one or two of
// the lesser true positives and two or three of the decoys.
func shapeSpace() float64 {
	choose := func(n, k int) float64 {
		r := 1.0
		for i := range k {
			r = r * float64(n-i) / float64(i+1)
		}
		return r
	}
	intrusion := float64(len(entryVariants) * len(execVariants) * len(credVariants) * len(lateralVariants) *
		len(persistVariants) * 2 * len(exfilVariants) * 3)
	lesser := choose(len(lesserTemplates), 1) + choose(len(lesserTemplates), 2)
	decoys := choose(len(decoyTemplates), 2) + choose(len(decoyTemplates), 3)
	return intrusion * lesser * decoys
}

func TestVariety(t *testing.T) {
	if n := len(entryVariants) + len(lesserTemplates) + len(decoyTemplates); n < 12 {
		t.Errorf("%d story templates", n)
	}
	if len(bank) < 40 {
		t.Errorf("%d question templates", len(bank))
	}
	space := shapeSpace()
	t.Logf("shape space %.3g", space)
	if space <= 1e6 {
		t.Fatalf("shape space %.0f is not above 10^6", space)
	}
	plans := many(t)
	shapes := map[string]bool{}
	sets := map[string]uint64{}
	templates := map[string]int{}
	for _, p := range plans {
		shapes[p.Shape] = true
		var b strings.Builder
		for _, it := range p.Items {
			b.WriteString(it.Template + "=" + strings.Join(it.Answers, ",") + ";")
			templates[it.Template]++
		}
		if prev, ok := sets[b.String()]; ok {
			t.Fatalf("seeds %d and %d have the same questions and answers", prev, p.Seed)
		}
		sets[b.String()] = p.Seed
	}
	// With 4*10^7 shapes, 2000 draws should almost never repeat one.
	if len(shapes) < len(plans)*95/100 {
		t.Errorf("only %d distinct shapes in %d seeds", len(shapes), len(plans))
	}
	for _, q := range bank {
		if templates[q.id] == 0 {
			t.Errorf("question template %s never drawn in %d seeds", q.id, len(plans))
		}
	}
	t.Logf("%d distinct shapes, %d question templates used", len(shapes), len(templates))
}

func TestFileLimits(t *testing.T) {
	for _, seed := range []uint64{1, 2, 3, 500, 4321} {
		p := mustPlan(t, seed, end2)
		ev := p.Events()
		if len(ev) > 5<<20 {
			t.Errorf("seed %d: events are %d bytes", seed, len(ev))
		}
		lastRID := map[string]float64{}
		for i, line := range bytes.Split(bytes.TrimRight(ev, "\n"), []byte("\n")) {
			if len(line) >= maxLine {
				t.Fatalf("seed %d line %d is %d bytes", seed, i+1, len(line))
			}
			var m map[string]any
			if err := json.Unmarshal(line, &m); err != nil {
				t.Fatalf("seed %d line %d is not a JSON object: %v", seed, i+1, err)
			}
			// Each Windows log numbers its records in time order, so the
			// numbers say nothing about which story wrote an event.
			if rid, ok := m["EventRecordID"].(float64); ok {
				log := m["Computer"].(string) + "/" + m["Channel"].(string)
				if rid <= lastRID[log] {
					t.Fatalf("seed %d line %d: record %v after %v in %s", seed, i+1, rid, lastRID[log], log)
				}
				lastRID[log] = rid
			}
		}
		pj, _ := json.Marshal(p)
		if len(pj) > 64<<10 {
			t.Errorf("seed %d: the plan is %d bytes", seed, len(pj))
		}
		t.Logf("seed %d: %d events, %d bytes; plan %d bytes", seed, bytes.Count(ev, []byte("\n")), len(ev), len(pj))
	}
}

func TestPlanRoundTrip(t *testing.T) {
	p := mustPlan(t, 31337, end2)
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var q Plan
	if err := json.Unmarshal(b, &q); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Items, q.Items) || !reflect.DeepEqual(p.Brief, q.Brief) || q.Format != Format ||
		q.Seed != p.Seed || !q.End.Equal(p.End) || q.Digest != p.Digest {
		t.Fatal("the plan changed in a JSON round trip")
	}
	if !bytes.Contains(b, []byte(`"seed":"31337"`)) {
		t.Error("the seed is not written as a string")
	}
	sheets := []map[string]string{truth(p), {}, {p.Items[0].ID: truth(p)[p.Items[0].ID]}}
	for _, s := range sheets {
		if p.Grade(s) != q.Grade(s) {
			t.Fatal("the reloaded plan grades differently")
		}
	}
	if !bytes.Equal(p.Events(), q.Events()) {
		t.Fatal("the reloaded plan renders other events")
	}
	// A plan of another format, or whose digest is not what this code
	// makes, gets no events.
	q.Format = Format + 1
	if q.Events() != nil {
		t.Error("events for another format")
	}
	q.Format, q.Digest = Format, strings.Repeat("0", 64)
	if q.Events() != nil {
		t.Error("events despite a wrong digest")
	}
}

func TestNewPlanNeverPanics(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	n := 300
	if quick() {
		n = 30
	}
	for range n {
		seed := r.Uint64() | 1<<r.IntN(64)
		end := time.Unix(946684800+r.Int64N(4e9), r.Int64N(1e9)) // 2000 to 2126
		if _, err := NewPlan(seed, end); err != nil {
			t.Errorf("seed %d end %v: %v", seed, end, err)
		}
	}
}

func FuzzNewPlan(f *testing.F) {
	f.Add(uint64(1), int64(1796743800))
	f.Add(uint64(1<<64-1), int64(0))
	f.Add(uint64(12345), int64(-62135596800))
	f.Fuzz(func(t *testing.T, seed uint64, unix int64) {
		end := time.Unix(unix, 0)
		p, err := NewPlan(seed, end)
		if y := end.UTC().Year(); seed == 0 || end.IsZero() || y < 2000 || y > 9999 {
			if err == nil {
				t.Fatal("seed 0 accepted")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if p.Grade(truth(p)) != NumQuestions {
			t.Fatal("own truth fails")
		}
	})
}

func TestQuestionTextsShowNoAnswers(t *testing.T) {
	for _, p := range many(t)[:300] {
		for _, it := range p.Items {
			if it.Kind == KindChoice {
				continue
			}
			low := strings.ToLower(it.Text)
			for _, a := range it.Answers {
				if len(a) > 3 && strings.Contains(low, a) {
					t.Fatalf("seed %d %s: text names its answer %q", p.Seed, it.ID, a)
				}
			}
		}
		// No two questions with the same answer.
		var keys []string
		for _, it := range p.Items {
			k := it.Kind + ":" + it.Answers[0]
			if slices.Contains(keys, k) {
				t.Fatalf("seed %d: two questions answer %s", p.Seed, k)
			}
			keys = append(keys, k)
		}
	}
}

// quick reports whether the large sweeps should be cut down: in -short
// runs and under the race detector (see raceOn).
func quick() bool { return testing.Short() || raceOn }
