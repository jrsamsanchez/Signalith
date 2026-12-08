// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package sample

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// The Signalith Fundamentals course (site/learn/, built by tools/learn/)
// asks questions whose answers come from the sample data. This test works
// each answer out from generated data, for several load times and both
// sizes, and checks the course accepts it, so a change to the sample that
// changes an answer fails here rather than on a learner's install.
func TestCourseLabAnswersMatchTheSample(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "tools", "learn", "answers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var answers map[string]struct {
		Kind     string   `json:"kind"`
		Accepted []string `json:"accepted"`
	}
	if err := json.Unmarshal(b, &answers); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		now  time.Time
		size Size
	}{
		{time.Date(2026, 12, 7, 17, 30, 0, 0, time.UTC), SizeStandard},
		{time.Date(2026, 12, 10, 3, 10, 0, 0, time.UTC), SizeStandard},
		{time.Date(2026, 12, 12, 22, 45, 0, 0, time.UTC), SizeSmall},
	} {
		t.Run(c.now.Format(time.RFC3339)+"-"+string(c.size), func(t *testing.T) {
			d := Generate(Options{Now: c.now, Size: c.size})
			facts := courseFacts(t, d)
			// Every question answered from the sample must be worked out here.
			for _, qid := range []string{"m1-a2", "m1-a3", "m1-a4", "m1-a5", "m3-a1", "m3-a2", "m3-a3", "m3-a4", "m3-a5", "m3-a6",
				"m4-a3", "m4-a4", "m4-a6", "m5-a1", "m5-a2", "m5-a3", "m5-a4"} {
				if _, ok := facts[qid]; !ok {
					t.Errorf("%s: not worked out from the sample", qid)
				}
			}
			for qid, got := range facts {
				a, ok := answers[qid]
				if !ok {
					t.Errorf("%s: no such question in answers.json", qid)
					continue
				}
				if !slices.Contains(a.Accepted, strings.ToLower(got)) {
					t.Errorf("%s: the sample gives %q, the course accepts %q", qid, got, a.Accepted)
				}
			}
		})
	}
}

// courseFacts works out each sample-based lab answer, keyed by question id.
func courseFacts(t *testing.T, d *Data) map[string]string {
	t.Helper()
	str := func(f map[string]any, k string) string {
		if v, ok := f[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	lower := func(f map[string]any, k string) string { return strings.ToLower(str(f, k)) }
	short := func(u string) string {
		u = strings.ToLower(u)
		if i := strings.LastIndex(u, `\`); i >= 0 {
			u = u[i+1:]
		}
		return u
	}
	type ev struct {
		t time.Time
		m string
		f map[string]any
	}
	var all []ev
	for _, e := range d.Events {
		all = append(all, ev{e.Time, e.Model, e.Fields})
	}
	find := func(desc string, match func(e ev) bool) []ev {
		var out []ev
		for _, e := range all {
			if match(e) {
				out = append(out, e)
			}
		}
		if len(out) == 0 {
			t.Fatalf("no event for %s", desc)
		}
		slices.SortFunc(out, func(a, b ev) int { return a.t.Compare(b.t) })
		return out
	}
	r := map[string]string{}

	// Module 1: the credential dumping on ws-fin-07.
	mimi := find("mimikatz", func(e ev) bool {
		return lower(e.f, "host") == "ws-fin-07" && strings.Contains(lower(e.f, "process"), "sekurlsa")
	})[0]
	r["m1-a2"] = lower(mimi.f, "parent_process_name")
	r["m1-a3"] = short(str(mimi.f, "user"))
	cu := find("certutil download", func(e ev) bool {
		return lower(e.f, "host") == "ws-fin-07" && strings.Contains(lower(e.f, "process"), "update.exe") && strings.Contains(lower(e.f, "process"), "certutil")
	})[0]
	r["m1-a4"] = regexp.MustCompile(`https?://([0-9.]+)/`).FindStringSubmatch(str(cu.f, "process"))[1]
	big := find("1.4 GB upload", func(e ev) bool {
		n, _ := e.f["bytes_out"].(int64)
		if n == 0 {
			if x, ok := e.f["bytes_out"].(float64); ok {
				n = int64(x)
			}
			if x, ok := e.f["bytes_out"].(int); ok {
				n = int64(x)
			}
		}
		return n >= 1_000_000_000
	})
	r["m1-a5"] = str(big[0].f, "dest")

	// Module 3: the SSH attack on db-01 and the DNS burst.
	auth := func(e ev) bool { return e.m == "Authentication" && str(e.f, "src") == "203.0.113.45" }
	fails := find("SSH failures", func(e ev) bool { return auth(e) && str(e.f, "action") == "failure" && lower(e.f, "dest") == "db-01" })
	rootIn := find("root sign-in", func(e ev) bool {
		return auth(e) && str(e.f, "action") == "success" && lower(e.f, "dest") == "db-01" && lower(e.f, "user") == "root"
	})[0]
	if m := regexp.MustCompile(`port (\d+)`).FindStringSubmatch(str(rootIn.f, "message")); m != nil {
		r["m3-a1"] = m[1]
	}
	invalid := map[string]bool{}
	for _, e := range fails {
		if strings.Contains(str(e.f, "message"), "invalid user") {
			invalid[str(e.f, "user")] = true
		}
	}
	r["m3-a2"] = fmt.Sprint(len(invalid))
	ok := find("SSH success", func(e ev) bool { return auth(e) && str(e.f, "action") == "success" })
	r["m3-a3"] = fmt.Sprint(int(ok[0].t.Sub(fails[0].t).Seconds()))
	sudo := find("sudo failures on db-01", func(e ev) bool {
		return e.m == "Authentication" && lower(e.f, "app") == "sudo" && str(e.f, "action") == "failure" &&
			lower(e.f, "dest") == "db-01" && strings.Contains(lower(e.f, "src_user")+lower(e.f, "user"), "bob.okafor")
	})
	r["m3-a4"] = fmt.Sprint(len(sudo))
	var ip string
	for _, e := range all {
		if lower(e.f, "host") == "eng-ws-02" && str(e.f, "src") != "" && str(e.f, "src") != "-" {
			ip = str(e.f, "src")
			break
		}
	}
	nx := find("failed lookups", func(e ev) bool {
		return e.m == "Network_Resolution" && str(e.f, "src") == ip && str(e.f, "reply_code") == "NXDomain"
	})
	// The burst: the densest run of failed lookups.
	best, bestAt := 0, time.Time{}
	for i := range nx {
		j := i
		for j < len(nx) && nx[j].t.Sub(nx[i].t) <= 5*time.Minute {
			j++
		}
		if j-i > best {
			best, bestAt = j-i, nx[j-1].t
		}
	}
	answered := find("first answer after the burst", func(e ev) bool {
		return e.m == "Network_Resolution" && str(e.f, "src") == ip && str(e.f, "reply_code") == "NoError" && !e.t.Before(bestAt)
	})[0]
	r["m3-a5"] = str(answered.f, "query")
	r["m3-a6"] = strings.Trim(str(answered.f, "answer"), "[]")

	// Module 4: the trojan outbreak, the backup job and the hidden admin.
	hosts := map[string]bool{}
	for _, e := range find("trojan", func(e ev) bool { return strings.Contains(str(e.f, "signature"), "Trojan:Win32/Fakepay") }) {
		hosts[lower(e.f, "host")] = true
	}
	r["m4-a3"] = fmt.Sprint(len(hosts))
	backup := find("backup job", func(e ev) bool {
		return lower(e.f, "host") == "file-01" && strings.Contains(lower(e.f, "user"), "svc-backup") && strings.Contains(lower(e.f, "process"), "-enc ")
	})[0]
	enc := strings.Fields(str(backup.f, "process"))
	raw, err := base64.StdEncoding.DecodeString(enc[len(enc)-1])
	if err != nil {
		t.Fatal(err)
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	r["m4-a4"] = strings.Fields(string(utf16.Decode(u16)))[0]
	created := find("svc-helpdesk created", func(e ev) bool {
		return e.m == "Change" && str(e.f, "object") == "svc-helpdesk" && str(e.f, "action") == "created"
	})[0]
	added := find("svc-helpdesk made admin", func(e ev) bool {
		// The lesson's query keeps only these groups.
		admin := map[string]bool{"domain admins": true, "enterprise admins": true, "administrators": true}
		return e.m == "Change" && strings.HasPrefix(str(e.f, "member"), "CN=svc-helpdesk,") && admin[lower(e.f, "object")]
	})[0]
	r["m4-a6"] = fmt.Sprint(int(added.t.Sub(created.t).Seconds()))

	// Module 5: the file server.
	vss := find("shadow copies deleted", func(e ev) bool {
		return lower(e.f, "host") == "file-01" && strings.Contains(lower(e.f, "process"), "delete shadows")
	})[0]
	r["m5-a1"] = short(str(vss.f, "user"))
	logon := find("network logon on file-01", func(e ev) bool {
		return e.m == "Authentication" && lower(e.f, "dest") == "file-01" && short(str(e.f, "user")) == r["m5-a1"] && str(e.f, "logon_type") == "3"
	})[0]
	r["m5-a2"] = lower(logon.f, "src_host")
	excl := find("exclusion", func(e ev) bool { return lower(e.f, "host") == "file-01" && str(e.f, "exclusion") != "" })[0]
	r["m5-a3"] = lower(excl.f, "exclusion")
	cfa := find("controlled folder access", func(e ev) bool {
		return lower(e.f, "host") == "file-01" && strings.Contains(str(e.f, "signature"), "Controlled folder access")
	})[0]
	r["m5-a4"] = strings.ToLower(filepath.Base(strings.ReplaceAll(str(cfa.f, "file_path"), `\`, "/")))
	return r
}
