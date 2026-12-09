// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// workflow is the part of a GitHub Actions workflow file these tests read.
type workflow struct {
	Name string               `yaml:"name"`
	On   map[string]yaml.Node `yaml:"on"`
	Jobs map[string]struct {
		Environment yaml.Node `yaml:"environment"`
		Uses        string    `yaml:"uses"`
	} `yaml:"jobs"`
}

func readWorkflows(t *testing.T) map[string]workflow {
	t.Helper()
	dir := filepath.Join("..", "..", ".github", "workflows")
	files, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows in %s: %v", dir, err)
	}
	out := map[string]workflow{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var w workflow
		if err := yaml.Unmarshal(b, &w); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out[filepath.Base(f)] = w
	}
	return out
}

// TestEveryMainWorkflowRaisesAnAlert: ci-alerts.yml opens an issue when a
// workflow fails on main, so every workflow that runs on main, on a
// schedule or after another must be in its list, and every name in the
// list must be a workflow's.
func TestEveryMainWorkflowRaisesAnAlert(t *testing.T) {
	wfs := readWorkflows(t)
	alerts, ok := wfs["ci-alerts.yml"]
	if !ok {
		t.Fatal("no .github/workflows/ci-alerts.yml")
	}
	var run struct {
		Workflows []string `yaml:"workflows"`
	}
	node := alerts.On["workflow_run"]
	if err := node.Decode(&run); err != nil || len(run.Workflows) == 0 {
		t.Fatalf("ci-alerts.yml lists no workflows: %v", err)
	}
	names := map[string]string{}
	for file, w := range wfs {
		names[w.Name] = file
	}
	for _, n := range run.Workflows {
		if names[n] == "" {
			t.Errorf("ci-alerts.yml lists %q, which no workflow is named", n)
		}
	}
	// Release and Learn server release run on version tags, where a
	// failure is seen at once; Packages is called by others.
	exempt := map[string]bool{"ci-alerts.yml": true, "release.yml": true, "learn-release.yml": true, "packages.yml": true}
	var files []string
	for f := range wfs {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, file := range files {
		w := wfs[file]
		if exempt[file] {
			continue
		}
		_, sched := w.On["schedule"]
		_, after := w.On["workflow_run"]
		push := false
		if p, ok := w.On["push"]; ok {
			var on struct {
				Branches []string `yaml:"branches"`
			}
			_ = p.Decode(&on)
			push = len(on.Branches) == 0 || slices.Contains(on.Branches, "main")
		}
		if (sched || after || push) && !slices.Contains(run.Workflows, w.Name) {
			t.Errorf("%s (%q) runs on main but ci-alerts.yml does not list it, so its failures open no issue", file, w.Name)
		}
	}
}

// signingSecrets are the keys that sign what Signalith publishes. Only
// jobs in a protected environment may read them: "release" (version tags
// only) or "signing" (main only), see docs/releasing.md.
var signingSecrets = regexp.MustCompile(`secrets\.(SIGNALITH_GPG_PRIVATE_KEY|SIGNALITH_GPG_PASSPHRASE|SIGNALITH_AGENT_KEY|SIGNALITH_CONTENT_KEY|SIGNPATH_API_TOKEN)\b`)

// protectedEnvironment is the environment of a job that may read a
// signing key: release or signing by name, or chosen by a condition that
// falls back to no environment (and so to no key), as dry runs do.
var protectedEnvironment = regexp.MustCompile(`^(release|signing|\$\{\{ [^}]+ && '(release|signing)' \|\| '' \}\})$`)

// TestSigningSecretsOnlyInProtectedEnvironments: a job that reads a
// signing key names the release or signing environment, so the key can
// be a secret of that environment instead of the whole repository, out of
// reach of branches and pull requests. A call of a reusable workflow that
// passes the secrets on by name is checked in the workflow it calls;
// "secrets: inherit" would hand it every secret, so no job uses it.
func TestSigningSecretsOnlyInProtectedEnvironments(t *testing.T) {
	dir := filepath.Join("..", "..", ".github", "workflows")
	files, _ := filepath.Glob(filepath.Join(dir, "*.yml"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Jobs map[string]yaml.Node `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for name, job := range doc.Jobs {
			var j struct {
				Uses        string    `yaml:"uses"`
				Secrets     yaml.Node `yaml:"secrets"`
				Environment yaml.Node `yaml:"environment"`
			}
			if err := job.Decode(&j); err != nil {
				t.Fatalf("%s: job %s: %v", f, name, err)
			}
			if j.Secrets.Kind == yaml.ScalarNode && j.Secrets.Value == "inherit" {
				t.Errorf("%s: job %s passes on every secret with secrets: inherit; name the ones it needs", filepath.Base(f), name)
			}
			text, err := yaml.Marshal(&job)
			if err != nil {
				t.Fatal(err)
			}
			used := signingSecrets.FindAllString(string(text), -1)
			if len(used) == 0 || strings.HasPrefix(j.Uses, "./") {
				continue
			}
			env := j.Environment.Value
			if j.Environment.Kind == yaml.MappingNode {
				var m struct {
					Name string `yaml:"name"`
				}
				_ = j.Environment.Decode(&m)
				env = m.Name
			}
			if !protectedEnvironment.MatchString(env) {
				t.Errorf("%s: job %s reads %s without the release or signing environment", filepath.Base(f), name, strings.Join(slices.Compact(used), ", "))
			}
		}
	}
}

// TestPagesPublishesBadgeLists: the Website workflow pulls the course
// badge lists every six hours (docs/learn-service.md) in its read-only
// build job, after the site is copied and before it is uploaded, with no
// secret in reach; the six-hourly runs stop early while no badge key is
// listed; and the twice-weekly repository run is kept.
func TestPagesPublishesBadgeLists(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "pages.yml"))
	if err != nil {
		t.Fatal(err)
	}
	type step struct {
		Name string            `yaml:"name"`
		Uses string            `yaml:"uses"`
		Run  string            `yaml:"run"`
		Env  map[string]string `yaml:"env"`
	}
	var doc struct {
		On struct {
			Schedule []struct {
				Cron string `yaml:"cron"`
			} `yaml:"schedule"`
		} `yaml:"on"`
		Jobs map[string]struct {
			Needs       yaml.Node         `yaml:"needs"`
			If          string            `yaml:"if"`
			Permissions map[string]string `yaml:"permissions"`
			Environment yaml.Node         `yaml:"environment"`
			Steps       []step            `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var crons []string
	for _, s := range doc.On.Schedule {
		crons = append(crons, s.Cron)
	}
	if !slices.Contains(crons, "41 5 * * 1,4") || !slices.Contains(crons, "23 */6 * * *") {
		t.Errorf("pages.yml schedules %v; want the twice-weekly run and the six-hourly one", crons)
	}
	if !strings.Contains(string(b), `[ "$SCHEDULE" = '23 */6 * * *' ]`) {
		t.Error("the when job does not name the six-hourly cron as pages.yml schedules it")
	}
	build := doc.Jobs["build"]
	if len(build.Permissions) != 1 || build.Permissions["contents"] != "read" || build.Environment.Kind != 0 {
		t.Errorf("the build job must only read contents, with no environment: %v", build.Permissions)
	}
	for _, j := range []string{"build", "repos"} {
		if doc.Jobs[j].Needs.Value != "when" || !strings.HasPrefix(doc.Jobs[j].If, "needs.when.outputs.run == 'true'") {
			t.Errorf("the %s job does not wait for the when job's answer", j)
		}
	}
	copied, lists, upload := -1, -1, -1
	for i, s := range build.Steps {
		switch {
		case strings.Contains(s.Run, `cp -R site "$RUNNER_TEMP/pages"`):
			copied = i
		case strings.Contains(s.Run, ".github/scripts/learn-lists.py"):
			lists = i
			if s.Run != `python3 -I .github/scripts/learn-lists.py --out "$RUNNER_TEMP/pages/learn"` {
				t.Errorf("the badge lists step runs %q", s.Run)
			}
			for k, v := range s.Env {
				if strings.Contains(v, "secrets.") {
					t.Errorf("the badge lists step reads a secret in %s", k)
				}
			}
		case strings.HasPrefix(s.Uses, "actions/upload-artifact@"):
			upload = i
		}
	}
	if copied < 0 || lists < 0 || upload < 0 || !(copied < lists && lists < upload) {
		t.Errorf("pages.yml build steps: site copied at %d, badge lists at %d, upload at %d; want them in that order", copied, lists, upload)
	}
}
