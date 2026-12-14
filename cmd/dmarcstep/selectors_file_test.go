package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestLoadSelectorsFile(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		content string
		want    []string
		wantErr string
	}{
		{"basic", "acme\nmailer\n", []string{"acme", "mailer"}, ""},
		{"comments blanks case crlf", "# header\r\n\r\nACME  # trailing\r\n  Mailer \r\n", []string{"acme", "mailer"}, ""},
		{"empty file", "", nil, ""},
		{"bad selector", "ok\na b\n", nil, "line 2"},
		{"url-like", "https://evil.example/x\n", nil, "invalid DKIM selector"},
		{"hostname with slash", "a/b\n", nil, "invalid DKIM selector"},
		{"too many", strings.Repeat("s\n", maxFileSelectors+1), nil, "more than"},
		{"too big", strings.Repeat("# padding padding padding\n", maxSelectorsFileBytes/20), nil, "exceeds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeFile(t, dir, "sel.txt", tc.content)
			got, err := loadSelectorsFile(p)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	if _, err := loadSelectorsFile(dir + "/missing.txt"); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestSelectorsFromFlag(t *testing.T) {
	h := newHarness(t)
	h.res.Records["TXT acme._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p="}
	p := writeFile(t, h.dir, "sel.txt", "# mine\nacme\nmailer\nacme\n")
	code, out, _ := h.run("--scope", h.scope, "--domain", "example.com", "--selectors-from", p, "--selectors", "extra", "--no-default-selectors")
	if code != 0 || !strings.Contains(out, "acme:") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var dkim []string
	for _, q := range h.res.Queries {
		if strings.Contains(q, "_domainkey") {
			dkim = append(dkim, q)
		}
	}
	if len(dkim) != 3 { // acme (deduped), mailer, extra
		t.Fatalf("probed %v, want 3 distinct selectors", dkim)
	}
}

func TestBadSelectorsFileQueriesNothing(t *testing.T) {
	for name, content := range map[string]string{"invalid": "good\nbad one\n", "missing": ""} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			p := h.dir + "/nope.txt"
			if name == "invalid" {
				p = writeFile(t, h.dir, "sel.txt", content)
			}
			code, out, _ := h.run("--scope", h.scope, "--domain", "example.com", "--selectors-from", p)
			if code != 2 || out != "" || len(h.res.Queries) != 0 {
				t.Fatalf("exit %d, stdout %q, queries %v", code, out, h.res.Queries)
			}
		})
	}
}
