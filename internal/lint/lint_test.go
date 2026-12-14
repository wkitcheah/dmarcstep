package lint

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"

	"github.com/wkitcheah/dmarcstep/internal/snapshot"
)

func ids(fs []Finding) map[string]Severity {
	m := map[string]Severity{}
	for _, f := range fs {
		if cur, ok := m[f.ID]; !ok || f.Severity > cur {
			m[f.ID] = f.Severity
		}
	}
	return m
}

func snap(spf, dmarc string) snapshot.Snapshot {
	s := snapshot.New("example.com")
	if spf != "" {
		s.SPF = []string{spf}
	}
	if dmarc != "" {
		s.DMARC = []string{dmarc}
	}
	s.MTASTS = []string{"v=STSv1; id=1"}
	return s
}

func TestEvaluate(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want map[string]Severity
		not  []string
	}{
		{"nothing published", Input{Snapshot: snap("", ""), SelectorsProbed: 20},
			map[string]Severity{"SPF001": Medium, "DMARC001": High, "DKIM001": Info}, nil},
		{"healthy enforced", Input{Snapshot: snap("v=spf1 include:_spf.google.com -all", "v=DMARC1; p=reject; rua=mailto:d@example.com"), SPFLookups: 3},
			map[string]Severity{}, []string{"SPF001", "DMARC001", "DMARC003", "DMARC004", "SPF005"}},
		{"p=none no rua", Input{Snapshot: snap("v=spf1 -all", "v=DMARC1; p=none")},
			map[string]Severity{"DMARC004": High, "DMARC003": Medium}, nil},
		{"p=none with rua", Input{Snapshot: snap("v=spf1 -all", "v=DMARC1; p=none; rua=mailto:d@example.com")},
			map[string]Severity{"DMARC003": Medium}, []string{"DMARC004"}},
		{"enforced no rua", Input{Snapshot: snap("v=spf1 -all", "v=DMARC1; p=quarantine")},
			map[string]Severity{"DMARC004": Medium}, []string{"DMARC003"}},
		{"partial pct and weak sp", Input{Snapshot: snap("v=spf1 -all", "v=DMARC1; p=reject; sp=none; pct=20; rua=mailto:d@example.com")},
			map[string]Severity{"DMARC005": Low, "DMARC006": Medium}, nil},
		{"rua not mailto", Input{Snapshot: snap("v=spf1 -all", "v=DMARC1; p=reject; rua=d@example.com")},
			map[string]Severity{"DMARC008": Low}, nil},
		{"bad dmarc syntax", Input{Snapshot: snap("v=spf1 -all", "v=DMARC1; p=maybe")},
			map[string]Severity{"DMARC007": Medium}, nil},
		{"duplicate records", Input{Snapshot: func() snapshot.Snapshot {
			s := snap("v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@example.com")
			s.SPF = append(s.SPF, "v=spf1 ~all")
			s.DMARC = append(s.DMARC, "v=DMARC1; p=none")
			return s
		}()}, map[string]Severity{"SPF002": High, "DMARC002": High}, nil},
		{"plus all", Input{Snapshot: snap("v=spf1 +all", "v=DMARC1; p=reject; rua=mailto:d@example.com")},
			map[string]Severity{"SPF003": High}, nil},
		{"neutral all", Input{Snapshot: snap("v=spf1 ?all", "v=DMARC1; p=reject; rua=mailto:d@example.com")},
			map[string]Severity{"SPF003": Medium}, nil},
		{"no all", Input{Snapshot: snap("v=spf1 include:x.example", "v=DMARC1; p=reject; rua=mailto:d@example.com")},
			map[string]Severity{"SPF003": Medium}, nil},
		{"softfail info only", Input{Snapshot: snap("v=spf1 ~all", "v=DMARC1; p=reject; rua=mailto:d@example.com")},
			map[string]Severity{"SPF004": Info}, []string{"SPF003"}},
		{"ptr and syntax", Input{Snapshot: snap("v=spf1 ptr bogus -all", "v=DMARC1; p=reject; rua=mailto:d@example.com")},
			map[string]Severity{"SPF006": Medium, "SPF007": Medium}, nil},
		{"lookups over limit", Input{Snapshot: snap("v=spf1 -all", ""), SPFLookups: 11},
			map[string]Severity{"SPF005": High}, nil},
		{"lookups near limit", Input{Snapshot: snap("v=spf1 -all", ""), SPFLookups: 9},
			map[string]Severity{"SPF005": Medium}, nil},
		{"lookups fine", Input{Snapshot: snap("v=spf1 -all", ""), SPFLookups: 7},
			map[string]Severity{}, []string{"SPF005"}},
		// A failed lookup must never be reported as a missing record.
		{"failed lookups suppress missing", Input{Snapshot: snap("", ""), Failed: map[string]bool{"spf": true, "dmarc": true, "mta-sts": true}, SelectorsProbed: 5},
			map[string]Severity{"DKIM001": Info}, []string{"SPF001", "DMARC001", "MTASTS001"}},
		{"failed dkim suppresses dkim001", Input{Snapshot: snap("v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@example.com"), Failed: map[string]bool{"dkim:google": true}, SelectorsProbed: 5},
			map[string]Severity{}, []string{"DKIM001"}},
		{"no mta-sts", Input{Snapshot: func() snapshot.Snapshot {
			s := snap("v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@example.com")
			s.MTASTS = nil
			return s
		}()},
			map[string]Severity{"MTASTS001": Info}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ids(Evaluate(tc.in))
			for id, sev := range tc.want {
				if g, ok := got[id]; !ok || g != sev {
					t.Errorf("%s: got %v (present=%v), want %v; all: %v", id, g, ok, sev, got)
				}
			}
			for _, id := range tc.not {
				if _, ok := got[id]; ok {
					t.Errorf("%s must not be reported; all: %v", id, got)
				}
			}
		})
	}
}

func TestDKIMFindings(t *testing.T) {
	mk := func(bits int) string {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		return base64.StdEncoding.EncodeToString(der)
	}
	s := snap("v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@example.com")
	s.DKIM["weak"] = []string{"v=DKIM1; p=" + mk(768)}
	s.DKIM["mid"] = []string{"v=DKIM1; p=" + mk(1024) + "; t=y"}
	s.DKIM["gone"] = []string{"v=DKIM1; p="}
	s.DKIM["broken"] = []string{"v=DKIM1; k=rsa"}
	fs := Evaluate(Input{Snapshot: s})
	byRecord := map[string]map[string]Severity{}
	for _, f := range fs {
		if byRecord[f.Record] == nil {
			byRecord[f.Record] = map[string]Severity{}
		}
		byRecord[f.Record][f.ID] = f.Severity
	}
	check := func(rec, id string, sev Severity) {
		if g, ok := byRecord[rec][id]; !ok || g != sev {
			t.Errorf("%s %s: got %v present=%v want %v", rec, id, g, ok, sev)
		}
	}
	check("dkim:weak", "DKIM002", High)
	check("dkim:mid", "DKIM002", Medium)
	check("dkim:mid", "DKIM004", Low)
	check("dkim:gone", "DKIM003", Info)
	check("dkim:broken", "DKIM005", Medium)
}

func TestSortedAndNeverNil(t *testing.T) {
	fs := Evaluate(Input{Snapshot: snap("", "")})
	for i := 1; i < len(fs); i++ {
		if fs[i].Severity > fs[i-1].Severity {
			t.Fatalf("not sorted by severity: %+v", fs)
		}
	}
	healthy := snap("v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@example.com")
	healthy.DKIM["google"] = []string{"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="}
	if got := Evaluate(Input{Snapshot: healthy}); got == nil || len(got) != 0 {
		t.Fatalf("want empty non-nil slice, got %#v", got)
	}
}

func TestParseSeverity(t *testing.T) {
	if s, ok := ParseSeverity("HIGH"); !ok || s != High {
		t.Fatal("ParseSeverity(HIGH)")
	}
	if _, ok := ParseSeverity("urgent"); ok {
		t.Fatal("unknown severity accepted")
	}
}
