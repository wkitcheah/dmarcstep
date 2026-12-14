package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wkitcheah/dmarcstep/internal/dns"
)

var fixedNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// dailyReports writes `days` one-day reports ending yesterday, each with the given rows.
func dailyReports(t *testing.T, dir string, days int, rows string) {
	t.Helper()
	for i := 1; i <= days; i++ {
		end := fixedNow.AddDate(0, 0, -(i - 1)).Add(-12 * time.Hour)
		begin := end.Add(-24 * time.Hour)
		doc := fmt.Sprintf(`<?xml version="1.0"?><feedback><report_metadata><org_name>google.com</org_name><report_id>r%d</report_id><date_range><begin>%d</begin><end>%d</end></date_range></report_metadata><policy_published><domain>example.com</domain><p>none</p><pct>100</pct></policy_published>%s</feedback>`,
			i, begin.Unix(), end.Unix(), rows)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("r%02d.xml", i)), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

const ownRow = `<record><row><source_ip>209.85.1.1</source_ip><count>20</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>example.com</header_from></identifiers><auth_results><dkim><domain>example.com</domain><result>pass</result></dkim><spf><domain>example.com</domain><result>pass</result></spf></auth_results></record>`

const mailchimpRow = `<record><row><source_ip>198.51.100.7</source_ip><count>5</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>example.com</header_from></identifiers><auth_results><dkim><domain>mcsv.net</domain><result>pass</result></dkim></auth_results></record>`

func (h *harness) advise(args ...string) (int, string, string) {
	adviseNow = func() time.Time { return fixedNow }
	var out, errb bytes.Buffer
	code := runAdvise(args, &out, &errb, func() (dns.Resolver, error) { return h.res, nil })
	return code, out.String(), errb.String()
}

func TestAdviseReady(t *testing.T) {
	h := newHarness(t)
	h.res.Records["TXT _dmarc.example.com"] = []string{"v=DMARC1; p=none; rua=mailto:d@example.com"}
	reports := filepath.Join(h.dir, "reports")
	os.Mkdir(reports, 0o700)
	dailyReports(t, reports, 16, ownRow)

	code, out, errs := h.advise("--scope", h.scope, "--domain", "example.com", reports)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	for _, want := range []string{"VERDICT: READY", "NEXT STEP", "_dmarc.example.com", "v=DMARC1; p=quarantine; pct=10; rua=mailto:d@example.com", "16 reports"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if code, _, _ := h.advise("--scope", h.scope, "--domain", "example.com", "--fail-unless-ready", reports); code != 0 {
		t.Fatalf("--fail-unless-ready on a ready verdict exited %d", code)
	}
}

func TestAdviseNotReadyListsBlockerAndFix(t *testing.T) {
	h := newHarness(t)
	h.res.Records["TXT _dmarc.example.com"] = []string{"v=DMARC1; p=none; rua=mailto:d@example.com"}
	reports := filepath.Join(h.dir, "reports")
	os.Mkdir(reports, 0o700)
	dailyReports(t, reports, 16, ownRow+mailchimpRow)

	code, out, _ := h.advise("--scope", h.scope, "--domain", "example.com", "--fail-unless-ready", reports)
	if code != 3 {
		t.Fatalf("exit %d, want 3", code)
	}
	for _, want := range []string{"VERDICT: NOT READY", "mcsv.net (dkim)", "d=example.com", "198.51.100.7"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "NEXT STEP") {
		t.Error("next step shown while blocked")
	}
	// Without the flag the same verdict still exits 0.
	if code, _, _ := h.advise("--scope", h.scope, "--domain", "example.com", reports); code != 0 {
		t.Fatalf("exit %d without --fail-unless-ready", code)
	}
}

func TestAdviseInsufficientData(t *testing.T) {
	h := newHarness(t)
	h.res.Records["TXT _dmarc.example.com"] = []string{"v=DMARC1; p=none; rua=mailto:d@example.com"}
	reports := filepath.Join(h.dir, "reports")
	os.Mkdir(reports, 0o700)
	dailyReports(t, reports, 3, ownRow)
	code, out, _ := h.advise("--scope", h.scope, "--domain", "example.com", "--fail-unless-ready", reports)
	if code != 3 || !strings.Contains(out, "INSUFFICIENT DATA") || strings.Contains(out, "NEXT STEP") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	// Lowering the bar changes the verdict, proving the thresholds are what gated it.
	code, out, _ = h.advise("--scope", h.scope, "--domain", "example.com", "--min-days", "1", "--min-messages", "10", reports)
	if code != 0 || !strings.Contains(out, "VERDICT: READY") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestAdviseJSONAndPartialReadFailure(t *testing.T) {
	h := newHarness(t)
	h.res.Records["TXT _dmarc.example.com"] = []string{"v=DMARC1; p=none; rua=mailto:d@example.com"}
	reports := filepath.Join(h.dir, "reports")
	os.Mkdir(reports, 0o700)
	dailyReports(t, reports, 16, ownRow)
	os.WriteFile(filepath.Join(reports, "zzz-broken.xml"), []byte("<feedback>"), 0o600)

	code, out, _ := h.advise("--scope", h.scope, "--domain", "example.com", "--json", reports)
	if code != 1 {
		t.Fatalf("exit %d, want 1 (one unreadable report)", code)
	}
	var rep AdviseReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("bad JSON: %v\n%s", err, out)
	}
	if rep.Verdict.Status != "ready" || len(rep.Errors) != 1 || rep.Evidence.Reports != 16 || rep.Verdict.Next == nil {
		t.Fatalf("%+v", rep)
	}
	if strings.Contains(out, "null") {
		t.Errorf("JSON contains null:\n%s", out)
	}
}

func TestAdviseNoRecordAndMultipleRecords(t *testing.T) {
	h := newHarness(t)
	reports := filepath.Join(h.dir, "reports")
	os.Mkdir(reports, 0o700)
	dailyReports(t, reports, 16, ownRow)
	delete(h.res.Records, "TXT _dmarc.example.com")
	if code, out, _ := h.advise("--scope", h.scope, "--domain", "example.com", reports); code != 0 || !strings.Contains(out, "NO POLICY") || !strings.Contains(out, "No DMARC record is published") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	h.res.Records["TXT _dmarc.example.com"] = []string{"v=DMARC1; p=none", "v=DMARC1; p=reject"}
	if code, out, _ := h.advise("--scope", h.scope, "--domain", "example.com", reports); code != 0 || !strings.Contains(out, "2 DMARC records") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestAdviseFailedLookupIsNotNoRecord(t *testing.T) {
	h := newHarness(t)
	reports := filepath.Join(h.dir, "reports")
	os.Mkdir(reports, 0o700)
	dailyReports(t, reports, 16, ownRow)
	h.res.Errors = map[string]error{"TXT _dmarc.example.com": errors.New("servfail")}
	code, out, errs := h.advise("--scope", h.scope, "--domain", "example.com", reports)
	if code != 1 || strings.Contains(out, "No DMARC record") || !strings.Contains(errs, "cannot read the live DMARC record") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out, errs)
	}
}

func TestAdviseUsageErrorsQueryNothing(t *testing.T) {
	cases := map[string][]string{
		"no paths":       {"--scope", "SCOPE", "--domain", "example.com"},
		"no domain":      {"--scope", "SCOPE", "PATH"},
		"out of scope":   {"--scope", "SCOPE", "--domain", "other.com", "PATH"},
		"missing policy": {"--scope", "/nonexistent.json", "--domain", "example.com", "PATH"},
		"negative days":  {"--scope", "SCOPE", "--domain", "example.com", "--min-days", "-1", "PATH"},
		"huge timeout":   {"--scope", "SCOPE", "--domain", "example.com", "--timeout", "1h", "PATH"},
		"unknown flag":   {"--scope", "SCOPE", "--domain", "example.com", "--nope", "PATH"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			for i, a := range args {
				switch a {
				case "SCOPE":
					args[i] = h.scope
				case "PATH":
					args[i] = h.dir
				}
			}
			code, out, _ := h.advise(args...)
			if code != 2 || len(h.res.Queries) != 0 || out != "" {
				t.Fatalf("exit %d queries %v out %q", code, h.res.Queries, out)
			}
		})
	}
}

func TestAdviseRejectsOverbroadReportsForOtherDomains(t *testing.T) {
	h := newHarness(t)
	h.res.Records["TXT _dmarc.example.com"] = []string{"v=DMARC1; p=none; rua=mailto:d@example.com"}
	reports := filepath.Join(h.dir, "reports")
	os.Mkdir(reports, 0o700)
	dailyReports(t, reports, 16, ownRow)
	// Rewrite every report to claim another domain: none may count toward example.com.
	entries, _ := os.ReadDir(reports)
	for _, e := range entries {
		p := filepath.Join(reports, e.Name())
		b, _ := os.ReadFile(p)
		os.WriteFile(p, []byte(strings.Replace(string(b), "<domain>example.com</domain>", "<domain>other.com</domain>", 1)), 0o600)
	}
	code, out, _ := h.advise("--scope", h.scope, "--domain", "example.com", reports)
	if code != 0 || !strings.Contains(out, "INSUFFICIENT DATA") || !strings.Contains(out, "16 other-domain") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}
