package records

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"reflect"
	"testing"
)

func TestParseSPF(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		all       string
		redirect  string
		terms     int
		errs      int
		mechNames []string
	}{
		{"typical", "v=spf1 include:_spf.google.com include:mailchimp.example ip4:203.0.113.0/24 ~all", "~all", "", 2, 0, []string{"include", "include", "ip4", "all"}},
		{"hard fail", "v=spf1 mx a -all", "-all", "", 2, 0, []string{"mx", "a", "all"}},
		{"plus all", "v=spf1 +all", "+all", "", 0, 0, []string{"all"}},
		{"bare all", "v=spf1 all", "+all", "", 0, 0, []string{"all"}},
		{"redirect", "V=SPF1 redirect=_spf.Example.com", "", "_spf.example.com", 1, 0, nil},
		{"cidr on a/mx", "v=spf1 a/24 mx:mail.example.com/24 -all", "-all", "", 2, 0, []string{"a", "mx", "all"}},
		{"ptr", "v=spf1 ptr -all", "-all", "", 1, 0, []string{"ptr", "all"}},
		{"unknown mech", "v=spf1 bogus:x -all", "-all", "", 0, 1, []string{"all"}},
		{"empty include", "v=spf1 include: -all", "-all", "", 0, 1, []string{"all"}},
		{"not spf", "v=spf10 -all", "", "", 0, 1, nil},
		{"exp ignored", "v=spf1 exp=explain.example.com -all", "-all", "", 0, 0, []string{"all"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := ParseSPF(tc.raw)
			if s.All != tc.all || s.Redirect != tc.redirect || s.LookupTerms() != tc.terms || len(s.Errors) != tc.errs {
				t.Fatalf("got all=%q redirect=%q terms=%d errs=%v", s.All, s.Redirect, s.LookupTerms(), s.Errors)
			}
			var names []string
			for _, m := range s.Mechanisms {
				names = append(names, m.Name)
			}
			if !reflect.DeepEqual(names, tc.mechNames) {
				t.Fatalf("mechanisms %v, want %v", names, tc.mechNames)
			}
		})
	}
}

func TestIsSPF(t *testing.T) {
	for raw, want := range map[string]bool{
		"v=spf1 -all": true, "v=spf1": true, "V=SPF1 a": true,
		"v=spf10 -all": false, "google-site-verification=x": false, "": false,
	} {
		if got := IsSPF(raw); got != want {
			t.Errorf("IsSPF(%q) = %v", raw, got)
		}
	}
}

func TestParseDMARC(t *testing.T) {
	d := ParseDMARC("v=DMARC1; p=Quarantine; sp=none; pct=25; rua=mailto:a@example.com, mailto:b@example.net; adkim=s")
	if d.Policy != "quarantine" || d.SubPolicy != "none" || d.Pct != 25 || d.ADKIM != "s" || len(d.RUA) != 2 || len(d.Errors) != 0 {
		t.Fatalf("unexpected parse: %+v", d)
	}
	bad := map[string]int{
		"v=DMARC1":                  1, // missing p
		"v=DMARC1; p=maybe":         1,
		"v=DMARC1; p=none; pct=300": 1,
		"v=DMARC1; p=none; pct=abc": 1,
		"v=DMARC1; p=none; junk":    1,
		"p=none; v=DMARC1":          1, // v must be first
		"v=DMARC1; p=none; sp=nope": 1,
	}
	for raw, wantErrs := range bad {
		if got := len(ParseDMARC(raw).Errors); got != wantErrs {
			t.Errorf("%q: %d errors, want %d", raw, got, wantErrs)
		}
	}
	if ParseDMARC("v=DMARC1; p=none").Pct != 100 {
		t.Error("pct default must be 100")
	}
}

func TestStrength(t *testing.T) {
	if !(Strength("none") < Strength("quarantine") && Strength("quarantine") < Strength("reject") && Strength("x") < 0) {
		t.Fatal("strength ordering wrong")
	}
}

func TestParseDKIM(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	p := base64.StdEncoding.EncodeToString(der)

	d := ParseDKIM("v=DKIM1; k=rsa; t=y; p=" + p)
	if d.Bits != 1024 || !d.TestMode || d.Revoked || len(d.Errors) != 0 {
		t.Fatalf("unexpected: %+v", d)
	}
	if r := ParseDKIM("v=DKIM1; p="); !r.Revoked {
		t.Error("empty p= must be revoked")
	}
	if r := ParseDKIM("v=DKIM1; p=%%%"); len(r.Errors) != 1 {
		t.Errorf("bad base64: %+v", r)
	}
	if r := ParseDKIM("v=DKIM1; k=rsa"); len(r.Errors) != 1 {
		t.Errorf("missing p: %+v", r)
	}
	if r := ParseDKIM("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="); len(r.Errors) != 0 || r.Bits != 0 {
		t.Errorf("ed25519: %+v", r)
	}
}

func TestIsDKIM(t *testing.T) {
	for raw, want := range map[string]bool{
		"v=DKIM1; k=rsa; p=AAAA": true, "k=rsa; p=AAAA": true, "p=AAAA": true,
		"v=spf1 -all": false, "google-site-verification=x": false,
	} {
		if got := IsDKIM(raw); got != want {
			t.Errorf("IsDKIM(%q) = %v", raw, got)
		}
	}
}

func TestIsDMARC(t *testing.T) {
	for raw, want := range map[string]bool{
		"v=DMARC1; p=none": true, " v=dmarc1;p=none": true, "v=DMARC10; p=none": false, "p=none; v=DMARC1": false, "": false,
	} {
		if got := IsDMARC(raw); got != want {
			t.Errorf("IsDMARC(%q) = %v", raw, got)
		}
	}
}
