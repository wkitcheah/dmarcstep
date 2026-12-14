package rua

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// row describes one <record> for the XML builder.
type row struct {
	ip         string
	count      int64
	dkimEval   string // policy_evaluated dkim
	spfEval    string
	dkimDomain string // raw auth_results dkim domain ("" = none)
	dkimResult string
	spfDomain  string
	spfResult  string
}

func xmlReport(org, id string, begin, end int64, domain, p string, pct int, rows ...row) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<?xml version="1.0"?><feedback><report_metadata><org_name>%s</org_name><report_id>%s</report_id><date_range><begin>%d</begin><end>%d</end></date_range></report_metadata>`, org, id, begin, end)
	fmt.Fprintf(&b, `<policy_published><domain>%s</domain><p>%s</p><pct>%d</pct></policy_published>`, domain, p, pct)
	for _, r := range rows {
		fmt.Fprintf(&b, `<record><row><source_ip>%s</source_ip><count>%d</count><policy_evaluated><disposition>none</disposition><dkim>%s</dkim><spf>%s</spf></policy_evaluated></row><identifiers><header_from>%s</header_from></identifiers><auth_results>`, r.ip, r.count, r.dkimEval, r.spfEval, domain)
		if r.dkimDomain != "" {
			fmt.Fprintf(&b, `<dkim><domain>%s</domain><result>%s</result></dkim>`, r.dkimDomain, r.dkimResult)
		}
		if r.spfDomain != "" {
			fmt.Fprintf(&b, `<spf><domain>%s</domain><result>%s</result></spf>`, r.spfDomain, r.spfResult)
		}
		b.WriteString(`</auth_results></record>`)
	}
	b.WriteString(`</feedback>`)
	return b.String()
}

func goodRow() row {
	return row{ip: "203.0.113.5", count: 10, dkimEval: "pass", spfEval: "pass", dkimDomain: "example.com", dkimResult: "pass", spfDomain: "example.com", spfResult: "pass"}
}

const day = int64(86400)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write([]byte(s))
	w.Close()
	return buf.Bytes()
}

func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, data := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		f.Write(data)
	}
	w.Close()
	return buf.Bytes()
}

func TestParseRealFormatFixture(t *testing.T) {
	reps, err := LoadFile("../../testdata/rua/google_example.xml")
	if err != nil || len(reps) != 1 {
		t.Fatalf("%v %d", err, len(reps))
	}
	r := reps[0]
	if r.Org != "google.com" || r.ID != "13560447291466329114" || r.Domain != "example.com" ||
		r.Published.P != "none" || r.Published.SP != "none" || r.Published.Pct != 100 ||
		r.End.Sub(r.Begin) != time.Duration(86399)*time.Second || len(r.Records) != 3 {
		t.Fatalf("unexpected: %+v", r)
	}
	if !r.Records[0].Pass() || r.Records[1].Pass() || r.Records[1].DKIM[0].Domain != "mcsv.net" {
		t.Fatalf("records wrong: %+v", r.Records)
	}
	if r.Records[2].SourceIP != "2001:db8::1" {
		t.Fatalf("ipv6: %q", r.Records[2].SourceIP)
	}
}

func TestParseRejectsHostileOrBrokenReports(t *testing.T) {
	good := xmlReport("o", "1", 1000, 1000+day, "example.com", "none", 100, goodRow())
	bad := map[string]string{
		"doctype":          `<?xml version="1.0"?><!DOCTYPE feedback><feedback/>`,
		"entity decl":      `<?xml version="1.0"?><!DOCTYPE feedback [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><feedback><report_metadata><org_name>&b;</org_name></report_metadata></feedback>`,
		"wrong root":       `<report/>`,
		"empty":            ``,
		"not xml":          `hello`,
		"truncated":        good[:len(good)/2],
		"no domain":        strings.Replace(good, "<domain>example.com</domain>", "<domain></domain>", 1),
		"no date range":    strings.Replace(good, "<begin>1000</begin>", "<begin>0</begin>", 1),
		"end before":       xmlReport("o", "1", 5000, 4000, "example.com", "none", 100, goodRow()),
		"range too long":   xmlReport("o", "1", 1000, 1000+40*day, "example.com", "none", 100, goodRow()),
		"negative count":   strings.Replace(good, "<count>10</count>", "<count>-5</count>", 1),
		"absurd count":     strings.Replace(good, "<count>10</count>", "<count>99999999999</count>", 1),
		"non numeric":      strings.Replace(good, "<count>10</count>", "<count>lots</count>", 1),
		"undefined entity": strings.Replace(good, "<org_name>o</org_name>", "<org_name>&xxe;</org_name>", 1),
	}
	for name, doc := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := decode([]byte(doc), true); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, err := decode([]byte(good), true); err != nil {
		t.Fatalf("control report rejected: %v", err)
	}
}

func TestDecodeFormatsBySniffingContent(t *testing.T) {
	doc := xmlReport("o", "1", 1000, 1000+day, "example.com", "none", 100, goodRow())
	dir := t.TempDir()
	// File names lie on purpose: content decides.
	files := map[string][]byte{
		"a.txt":   []byte(doc),
		"b.xml":   gz(t, doc),
		"c.gz":    zipOf(t, map[string][]byte{"inner.xml": []byte(doc), "inner2.xml.gz": gz(t, strings.Replace(doc, `>1<`, `>2<`, 1))}),
		"d.zip.x": []byte(doc),
	}
	for n, d := range files {
		os.WriteFile(filepath.Join(dir, n), d, 0o600)
	}
	reps, errs := LoadPaths([]string{dir})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(reps) != 5 { // a, b, two zip members, d
		t.Fatalf("got %d reports, want 5", len(reps))
	}
}

func TestZipPartialFailureKeepsGoodMembers(t *testing.T) {
	doc := xmlReport("o", "1", 1000, 1000+day, "example.com", "none", 100, goodRow())
	p := filepath.Join(t.TempDir(), "r.zip")
	os.WriteFile(p, zipOf(t, map[string][]byte{"good.xml": []byte(doc), "bad.xml": []byte("junk")}), 0o600)
	reps, err := LoadFile(p)
	if len(reps) != 1 || err == nil || !strings.Contains(err.Error(), "bad.xml") {
		t.Fatalf("reps=%d err=%v", len(reps), err)
	}
}

func TestNestedArchivesAreNotOpened(t *testing.T) {
	doc := xmlReport("o", "1", 1000, 1000+day, "example.com", "none", 100, goodRow())
	inner := zipOf(t, map[string][]byte{"x.xml": []byte(doc)})
	p := filepath.Join(t.TempDir(), "outer.zip")
	os.WriteFile(p, zipOf(t, map[string][]byte{"inner.zip": inner}), 0o600)
	reps, err := LoadFile(p)
	if len(reps) != 0 || err == nil {
		t.Fatalf("nested zip was opened: reps=%d err=%v", len(reps), err)
	}
}

func withLimits(t *testing.T, file, report, expand int64, entries, files int) {
	t.Helper()
	of, or, oe, oz, ofs := maxFileBytes, maxReportBytes, maxFileExpand, maxZipEntries, maxFiles
	maxFileBytes, maxReportBytes, maxFileExpand, maxZipEntries, maxFiles = file, report, expand, entries, files
	t.Cleanup(func() { maxFileBytes, maxReportBytes, maxFileExpand, maxZipEntries, maxFiles = of, or, oe, oz, ofs })
}

func TestSizeLimits(t *testing.T) {
	doc := xmlReport("o", "1", 1000, 1000+day, "example.com", "none", 100, goodRow())
	dir := t.TempDir()

	t.Run("gzip bomb stops at the decompressed cap", func(t *testing.T) {
		withLimits(t, 50<<20, 1<<20, 200<<20, 100, 5000)
		bomb := gz(t, `<feedback>`+strings.Repeat("A", 8<<20)) // compresses to a few KB
		if len(bomb) > 100<<10 {
			t.Fatalf("test bomb not small: %d", len(bomb))
		}
		if _, err := decode(bomb, true); err == nil || !strings.Contains(err.Error(), "limit") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("plain xml over cap", func(t *testing.T) {
		withLimits(t, 50<<20, 100, 200<<20, 100, 5000)
		if _, err := decode([]byte(doc), true); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("file over cap on disk", func(t *testing.T) {
		withLimits(t, 100, 50<<20, 200<<20, 100, 5000)
		p := filepath.Join(dir, "big.xml")
		os.WriteFile(p, []byte(doc), 0o600)
		if _, err := LoadFile(p); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("zip total expansion budget", func(t *testing.T) {
		withLimits(t, 50<<20, 50<<20, int64(len(doc))+10, 100, 5000)
		z := zipOf(t, map[string][]byte{"a.xml": []byte(doc), "b.xml": []byte(doc), "c.xml": []byte(doc)})
		reps, err := decode(z, true)
		if err == nil || len(reps) > 1 {
			t.Fatalf("budget not enforced: reps=%d err=%v", len(reps), err)
		}
	})
	t.Run("zip entry count", func(t *testing.T) {
		withLimits(t, 50<<20, 50<<20, 200<<20, 2, 5000)
		z := zipOf(t, map[string][]byte{"a.xml": []byte(doc), "b.xml": []byte(doc), "c.xml": []byte(doc)})
		if _, err := decode(z, true); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("file count", func(t *testing.T) {
		withLimits(t, 50<<20, 50<<20, 200<<20, 100, 2)
		d := t.TempDir()
		for _, n := range []string{"a", "b", "c", "d"} {
			os.WriteFile(filepath.Join(d, n+".xml"), []byte(doc), 0o600)
		}
		reps, errs := LoadPaths([]string{d})
		if len(reps) != 2 || len(errs) != 1 {
			t.Fatalf("reps=%d errs=%v", len(reps), errs)
		}
	})
}

func TestLoadPathsSkipsSymlinksAndDotfilesAndReportsMissing(t *testing.T) {
	doc := xmlReport("o", "1", 1000, 1000+day, "example.com", "none", 100, goodRow())
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "real.xml"), []byte(doc), 0o600)
	os.WriteFile(filepath.Join(dir, ".hidden.xml"), []byte(doc), 0o600)
	os.Symlink("/etc/passwd", filepath.Join(dir, "link.xml"))
	os.Mkdir(filepath.Join(dir, "sub"), 0o700)
	os.WriteFile(filepath.Join(dir, "sub", "nested.xml"), []byte(doc), 0o600)
	reps, errs := LoadPaths([]string{dir, filepath.Join(dir, "missing.xml")})
	if len(reps) != 1 || len(errs) != 1 {
		t.Fatalf("reps=%d errs=%v", len(reps), errs)
	}
}

func rep(org, id string, begin, end int64, domain, p string, rows ...row) Report {
	r, err := parseXML([]byte(xmlReport(org, id, begin, end, domain, p, 100, rows...)))
	if err != nil {
		panic(err)
	}
	return r
}

func TestSummarize(t *testing.T) {
	now := time.Unix(100*day, 0)
	google := row{ip: "209.85.1.1", count: 100, dkimEval: "pass", spfEval: "pass", dkimDomain: "example.com", dkimResult: "pass", spfDomain: "example.com", spfResult: "pass"}
	mailchimp := row{ip: "198.51.100.7", count: 30, dkimEval: "fail", spfEval: "fail", dkimDomain: "mcsv.net", dkimResult: "pass", spfDomain: "mail.mcsv.net", spfResult: "pass"}
	spoof1 := row{ip: "192.0.2.1", count: 7, dkimEval: "fail", spfEval: "fail", spfDomain: "example.com", spfResult: "fail"}
	spoof2 := row{ip: "192.0.2.1", count: 3, dkimEval: "fail", spfEval: "fail", spfDomain: "example.com", spfResult: "fail"}
	spoof3 := row{ip: "192.0.2.9", count: 5, dkimEval: "fail", spfEval: "fail"}

	reports := []Report{
		rep("google.com", "a", 90*day, 91*day, "example.com", "none", google, mailchimp),
		rep("google.com", "b", 91*day, 92*day, "example.com", "none", google),                      // adjoins a
		rep("google.com", "b", 91*day, 92*day, "example.com", "none", google),                      // duplicate
		rep("yahoo.com", "y", 95*day, 96*day, "example.com", "quarantine", spoof1, spoof2, spoof3), // gap before it
		rep("google.com", "c", 90*day, 91*day, "other.com", "none", google),                        // wrong domain
		rep("google.com", "old", 10*day, 11*day, "example.com", "none", google),                    // too old
	}
	agg := Summarize(reports, Options{Domain: "example.com", Now: now, MaxAgeDays: 45})

	if agg.Reports != 3 || agg.Skipped != (Skipped{WrongDomain: 1, TooOld: 1, Duplicate: 1}) {
		t.Fatalf("counts: %+v", agg)
	}
	if !reflect.DeepEqual(agg.Reporters, []string{"google.com", "yahoo.com"}) {
		t.Fatalf("reporters %v", agg.Reporters)
	}
	if agg.DaysCovered != 3 { // a+b merge to 2 days, yahoo adds 1, the gap is not counted
		t.Fatalf("days covered = %v", agg.DaysCovered)
	}
	if agg.Total != 100+30+100+7+3+5 || agg.Pass != 200 {
		t.Fatalf("totals: total=%d pass=%d", agg.Total, agg.Pass)
	}
	if agg.Latest.P != "quarantine" {
		t.Fatalf("latest policy = %+v", agg.Latest)
	}
	byKey := map[string]Sender{}
	for _, s := range agg.Senders {
		byKey[s.Kind+":"+s.Identity] = s
	}
	if s := byKey["dkim:example.com"]; s.Total != 200 || s.Failing() != 0 {
		t.Errorf("own sender: %+v", s)
	}
	if s := byKey["dkim:mcsv.net"]; s.Total != 30 || s.Failing() != 30 {
		t.Errorf("mailchimp: %+v", s)
	}
	if s := byKey["ip:192.0.2.9"]; s.Total != 5 {
		t.Errorf("ip sender: %+v", s)
	}
	// spoof rows have SPF *fail*, so they group by IP, not by the spf domain.
	if s := byKey["ip:192.0.2.1"]; s.Total != 10 || len(s.TopIPs) != 1 {
		t.Errorf("spoof ip sender: %+v", s)
	}
	if agg.Senders[0].Total < agg.Senders[1].Total {
		t.Errorf("senders not sorted by volume")
	}
}

func TestSummarizeEmpty(t *testing.T) {
	agg := Summarize(nil, Options{Domain: "example.com"})
	if agg.Reports != 0 || agg.Total != 0 || agg.DaysCovered != 0 || agg.Senders == nil || agg.Reporters == nil {
		t.Fatalf("%+v", agg)
	}
	if !strings.Contains(agg.String(), "0 reports") {
		t.Fatal(agg.String())
	}
}
