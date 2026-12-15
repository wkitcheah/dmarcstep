package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every key in the advise JSON is lower snake_case, including the nested
// latest_policy object.
func TestAdviseJSONKeysAreLowerCase(t *testing.T) {
	h := newHarness(t)
	h.res.Records["TXT _dmarc.example.com"] = []string{"v=DMARC1; p=none; rua=mailto:d@example.com"}
	reports := filepath.Join(h.dir, "reports")
	os.Mkdir(reports, 0o700)
	dailyReports(t, reports, 16, ownRow)

	code, out, errs := h.advise("--scope", h.scope, "--domain", "example.com", "--json", reports)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var doc struct {
		Evidence map[string]json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	var latest map[string]any
	if err := json.Unmarshal(doc.Evidence["latest_policy"], &latest); err != nil {
		t.Fatalf("latest_policy: %v", err)
	}
	for _, key := range []string{"p", "sp", "adkim", "aspf", "pct"} {
		if _, ok := latest[key]; !ok {
			t.Errorf("latest_policy lacks key %q: %v", key, latest)
		}
	}
	for key := range latest {
		if key != strings.ToLower(key) {
			t.Errorf("latest_policy key %q is not lower case", key)
		}
	}
	if latest["p"] != "none" || latest["pct"] != float64(100) {
		t.Errorf("unexpected values: %v", latest)
	}
}
