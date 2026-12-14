package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wkitcheah/dmarcstep/internal/dns"
	"github.com/wkitcheah/dmarcstep/internal/dnstest"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type harness struct {
	dir   string
	scope string
	res   *dnstest.Resolver
}

func newHarness(t *testing.T) *harness {
	dir := t.TempDir()
	return &harness{
		dir:   dir,
		scope: writeFile(t, dir, "scope.json", `{"allowlist":["example.com"]}`),
		res: &dnstest.Resolver{Records: map[string][]string{
			"TXT example.com":        {"v=spf1 include:_spf.google.com ~all"},
			"TXT _spf.google.com":    {"v=spf1 ip4:1.2.3.0/24 -all"},
			"TXT _dmarc.example.com": {"v=DMARC1; p=none"},
			"MX example.com":         {"1 aspmx.l.google.com."},
		}},
	}
}

func (h *harness) run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, func() (dns.Resolver, error) { return h.res, nil })
	return code, out.String(), errb.String()
}

func TestRunTableOutput(t *testing.T) {
	h := newHarness(t)
	code, out, errs := h.run("--scope", h.scope, "--domain", "Example.com")
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, errs)
	}
	for _, want := range []string{"dmarcstep report for example.com", "v=spf1 include:_spf.google.com ~all", "DMARC004", "DMARC003", "1 of 10 DNS lookups used"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestRunJSONOutput(t *testing.T) {
	h := newHarness(t)
	code, out, _ := h.run("--scope", h.scope, "--domain", "example.com", "--json")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var rep Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if rep.Domain != "example.com" || len(rep.Findings) == 0 || rep.Drift == nil || rep.Errors == nil {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if strings.Contains(out, "null") {
		t.Errorf("JSON contains null (want empty arrays):\n%s", out)
	}
}

func TestUsageAndScopeErrorsQueryNothing(t *testing.T) {
	cases := map[string][]string{
		"no args":          {},
		"no domain":        {"--scope", "x"},
		"missing policy":   {"--scope", "/nonexistent.json", "--domain", "example.com"},
		"out of scope":     {"--scope", "SCOPE", "--domain", "other.com"},
		"ip target":        {"--scope", "SCOPE", "--domain", "203.0.113.5"},
		"bad fail-on":      {"--scope", "SCOPE", "--domain", "example.com", "--fail-on", "urgent"},
		"drift needs base": {"--scope", "SCOPE", "--domain", "example.com", "--fail-on-drift"},
		"bad selector":     {"--scope", "SCOPE", "--domain", "example.com", "--selectors", "a b"},
		"huge timeout":     {"--scope", "SCOPE", "--domain", "example.com", "--timeout", "1h"},
		"missing baseline": {"--scope", "SCOPE", "--domain", "example.com", "--baseline", "/nonexistent.json"},
		"unknown flag":     {"--scope", "SCOPE", "--domain", "example.com", "--nope"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			for i, a := range args {
				if a == "SCOPE" {
					args[i] = h.scope
				}
			}
			code, out, _ := h.run(args...)
			if code != 2 {
				t.Fatalf("exit %d, want 2", code)
			}
			if len(h.res.Queries) != 0 {
				t.Fatalf("queried before failing: %v", h.res.Queries)
			}
			if out != "" {
				t.Fatalf("unexpected stdout: %q", out)
			}
		})
	}
}

func TestEmptyAndMalformedPolicyFailClosed(t *testing.T) {
	for name, content := range map[string]string{"empty": ``, "no allowlist": `{}`, "unknown field": `{"allowlist":["example.com"],"x":1}`} {
		h := newHarness(t)
		p := writeFile(t, h.dir, "bad.json", content)
		if code, _, _ := h.run("--scope", p, "--domain", "example.com"); code != 2 || len(h.res.Queries) != 0 {
			t.Errorf("%s: exit %d queries %v", name, code, h.res.Queries)
		}
	}
}

func TestFailOn(t *testing.T) {
	h := newHarness(t)
	if code, _, _ := h.run("--scope", h.scope, "--domain", "example.com", "--fail-on", "high"); code != 3 {
		t.Fatalf("DMARC004 is high: exit %d, want 3", code)
	}
	h = newHarness(t)
	h.res.Records["TXT _dmarc.example.com"] = []string{"v=DMARC1; p=reject; rua=mailto:d@example.com"}
	if code, _, _ := h.run("--scope", h.scope, "--domain", "example.com", "--fail-on", "high"); code != 0 {
		t.Fatalf("no high findings: exit %d, want 0", code)
	}
}

func TestPartialFailureExit1AndNoSnapshot(t *testing.T) {
	h := newHarness(t)
	h.res.Errors = map[string]error{"TXT _dmarc.example.com": errors.New("servfail")}
	out := filepath.Join(h.dir, "snap.json")
	code, stdout, stderr := h.run("--scope", h.scope, "--domain", "example.com", "--snapshot-out", out)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("partial snapshot was written")
	}
	if !strings.Contains(stderr, "not writing --snapshot-out") || !strings.Contains(stdout, "ERRORS (") {
		t.Fatalf("failure not surfaced:\n%s\n%s", stdout, stderr)
	}
	if strings.Contains(stdout, "DMARC001") {
		t.Fatal("failed lookup reported as missing DMARC record")
	}
}

func TestBaselineDriftWorkflow(t *testing.T) {
	h := newHarness(t)
	snap := filepath.Join(h.dir, "base.json")
	if code, _, errs := h.run("--scope", h.scope, "--domain", "example.com", "--snapshot-out", snap); code != 0 {
		t.Fatalf("baseline run exit %d: %s", code, errs)
	}

	// Unchanged: no drift, exit 0 even with --fail-on-drift.
	code, out, _ := h.run("--scope", h.scope, "--domain", "example.com", "--baseline", snap, "--fail-on-drift")
	if code != 0 || !strings.Contains(out, "DRIFT vs baseline (0 changed)") {
		t.Fatalf("unchanged: exit %d\n%s", code, out)
	}

	// Marketing adds a sender.
	h.res.Records["TXT example.com"] = []string{"v=spf1 include:_spf.google.com include:servers.mcsv.net ~all"}
	code, out, _ = h.run("--scope", h.scope, "--domain", "example.com", "--baseline", snap, "--fail-on-drift")
	if code != 3 || !strings.Contains(out, "+ v=spf1 include:_spf.google.com include:servers.mcsv.net ~all") || !strings.Contains(out, "- v=spf1 include:_spf.google.com ~all") {
		t.Fatalf("drift: exit %d\n%s", code, out)
	}
	// Without --fail-on-drift the same drift is only reported.
	if code, _, _ = h.run("--scope", h.scope, "--domain", "example.com", "--baseline", snap); code != 0 {
		t.Fatalf("exit %d without --fail-on-drift", code)
	}

	// Baseline for another domain is a usage error.
	other := writeFile(t, h.dir, "other.json", `{"version":1,"domain":"other.com"}`)
	if code, _, _ = h.run("--scope", h.scope, "--domain", "example.com", "--baseline", other); code != 2 {
		t.Fatalf("mismatched baseline: exit %d", code)
	}
}

func TestFailedLookupIsNotDrift(t *testing.T) {
	h := newHarness(t)
	snap := filepath.Join(h.dir, "base.json")
	h.run("--scope", h.scope, "--domain", "example.com", "--snapshot-out", snap)
	h.res.Errors = map[string]error{"TXT _dmarc.example.com": errors.New("timeout")}
	code, out, _ := h.run("--scope", h.scope, "--domain", "example.com", "--baseline", snap, "--fail-on-drift")
	if code != 1 || !strings.Contains(out, "DRIFT vs baseline (0 changed)") {
		t.Fatalf("outage reported as drift: exit %d\n%s", code, out)
	}
}

func TestSelectorsFlag(t *testing.T) {
	h := newHarness(t)
	h.res.Records["TXT acme._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p="}
	if code, out, _ := h.run("--scope", h.scope, "--domain", "example.com", "--selectors", "ACME", "--no-default-selectors"); code != 0 || !strings.Contains(out, "acme:") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var dkimQueries int
	for _, q := range h.res.Queries {
		if strings.Contains(q, "_domainkey") {
			dkimQueries++
		}
	}
	if dkimQueries != 1 {
		t.Fatalf("--no-default-selectors probed %d selectors, want 1", dkimQueries)
	}
}

func TestVersion(t *testing.T) {
	h := newHarness(t)
	if code, out, _ := h.run("--version"); code != 0 || !strings.HasPrefix(out, "dmarcstep ") {
		t.Fatalf("exit %d out %q", code, out)
	}
}
