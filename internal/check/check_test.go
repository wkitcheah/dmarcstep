package check

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/wkitcheah/dmarcstep/internal/dnstest"
	"github.com/wkitcheah/dmarcstep/internal/scope"
)

func domain(t *testing.T, name string) scope.ValidatedDomain {
	t.Helper()
	p, err := scope.ParsePolicy([]byte(fmt.Sprintf(`{"allowlist":[%q]}`, name)))
	if err != nil {
		t.Fatal(err)
	}
	d, err := scope.NewValidatedDomain(name, p)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRunCollectsSnapshot(t *testing.T) {
	res := &dnstest.Resolver{Records: map[string][]string{
		"TXT example.com":                   {"v=spf1 include:_spf.google.com -all", "google-site-verification=abc"},
		"TXT _dmarc.example.com":            {"v=DMARC1; p=none; rua=mailto:d@example.com"},
		"MX example.com":                    {"1 aspmx.l.google.com."},
		"TXT _mta-sts.example.com":          {"v=STSv1; id=1"},
		"TXT google._domainkey.example.com": {"v=DKIM1; k=rsa; p=AAAA"},
		"TXT k1._domainkey.example.com":     {"unrelated txt"},
		"TXT _spf.google.com":               {"v=spf1 ip4:1.2.3.0/24 ~all"},
	}}
	r := Run(context.Background(), res, domain(t, "example.com"), []string{"google", "k1", "GOOGLE", " ", "nope"})
	if len(r.Errors) != 0 || len(r.Failed) != 0 {
		t.Fatalf("unexpected errors: %v %v", r.Errors, r.Failed)
	}
	s := r.Snapshot
	if !reflect.DeepEqual(s.SPF, []string{"v=spf1 include:_spf.google.com -all"}) ||
		!reflect.DeepEqual(s.DMARC, []string{"v=DMARC1; p=none; rua=mailto:d@example.com"}) ||
		!reflect.DeepEqual(s.MX, []string{"1 aspmx.l.google.com."}) ||
		!reflect.DeepEqual(s.MTASTS, []string{"v=STSv1; id=1"}) {
		t.Fatalf("snapshot wrong: %+v", s)
	}
	if len(s.DKIM) != 1 || s.DKIM["google"] == nil {
		t.Fatalf("dkim wrong (unrelated TXT must be filtered, selectors deduped): %+v", s.DKIM)
	}
	if r.SelectorsProbed != 3 { // google, k1, nope
		t.Fatalf("SelectorsProbed = %d", r.SelectorsProbed)
	}
	if r.SPFLookups != 1 || r.SPFLookupsLowerBound {
		t.Fatalf("SPFLookups = %d lb=%v", r.SPFLookups, r.SPFLookupsLowerBound)
	}
}

func TestRunRecordsFailuresWithoutLosingTheRest(t *testing.T) {
	res := &dnstest.Resolver{
		Records: map[string][]string{"TXT example.com": {"v=spf1 -all"}},
		Errors:  map[string]error{"TXT _dmarc.example.com": errors.New("servfail")},
	}
	r := Run(context.Background(), res, domain(t, "example.com"), nil)
	if !r.Failed["dmarc"] || len(r.Errors) != 1 {
		t.Fatalf("failure not recorded: %v %v", r.Failed, r.Errors)
	}
	if len(r.Snapshot.SPF) != 1 {
		t.Fatal("other records lost")
	}
}

func TestRunRejectsZeroDomain(t *testing.T) {
	res := &dnstest.Resolver{}
	r := Run(context.Background(), res, scope.ValidatedDomain{}, nil)
	if len(r.Errors) == 0 || len(res.Queries) != 0 {
		t.Fatalf("zero domain must error and query nothing; queries=%v", res.Queries)
	}
}

func TestRunOnlyQueriesNamesUnderTargetOrItsSPFChain(t *testing.T) {
	res := &dnstest.Resolver{Records: map[string][]string{
		"TXT example.com":      {"v=spf1 include:mail.vendor.test a:evil.test -all"},
		"TXT mail.vendor.test": {"v=spf1 include:deeper.vendor.test -all"},
	}}
	Run(context.Background(), res, domain(t, "example.com"), []string{"s1"})
	for _, q := range res.Queries {
		name := q[strings.Index(q, " ")+1:]
		ok := strings.HasSuffix(name, "example.com") || name == "mail.vendor.test" || name == "deeper.vendor.test"
		if !ok {
			t.Errorf("unexpected query %q", q)
		}
	}
	for _, q := range res.Queries {
		if strings.Contains(q, "evil.test") {
			t.Errorf("a:/ip mechanisms must not be resolved: %q", q)
		}
	}
}

func TestSPFLookupCounting(t *testing.T) {
	tests := []struct {
		name   string
		recs   map[string][]string
		want   int
		lbound bool
	}{
		{"flat", map[string][]string{"TXT example.com": {"v=spf1 ip4:1.2.3.4 -all"}}, 0, false},
		{"nested", map[string][]string{
			"TXT example.com": {"v=spf1 include:a.test mx -all"},
			"TXT a.test":      {"v=spf1 include:b.test a -all"},
			"TXT b.test":      {"v=spf1 ip4:1.2.3.4 -all"},
		}, 4, false}, // include a, mx, include b, a
		{"same include twice counts twice", map[string][]string{
			"TXT example.com": {"v=spf1 include:a.test include:a.test -all"},
			"TXT a.test":      {"v=spf1 mx -all"},
		}, 4, false},
		{"redirect followed", map[string][]string{
			"TXT example.com": {"v=spf1 redirect=a.test"},
			"TXT a.test":      {"v=spf1 include:b.test -all"},
			"TXT b.test":      {"v=spf1 -all"},
		}, 2 + 0, false}, // redirect + include (b has none) = 2
		{"loop terminates", map[string][]string{
			"TXT example.com": {"v=spf1 include:a.test -all"},
			"TXT a.test":      {"v=spf1 include:b.test -all"},
			"TXT b.test":      {"v=spf1 include:a.test -all"},
		}, 3, false},
		{"over limit stops early", map[string][]string{
			"TXT example.com": {"v=spf1 a mx include:a.test -all"},
			"TXT a.test":      {"v=spf1 a a a a a a a a include:b.test -all"},
			"TXT b.test":      {"v=spf1 a a a a -all"},
		}, 12, true},
		{"missing include record still counts", map[string][]string{
			"TXT example.com": {"v=spf1 include:gone.test -all"},
		}, 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Run(context.Background(), &dnstest.Resolver{Records: tc.recs}, domain(t, "example.com"), nil)
			if r.SPFLookups != tc.want || r.SPFLookupsLowerBound != tc.lbound {
				t.Fatalf("got %d lb=%v, want %d lb=%v", r.SPFLookups, r.SPFLookupsLowerBound, tc.want, tc.lbound)
			}
		})
	}
}

func TestSPFChainLookupFailureIsReported(t *testing.T) {
	res := &dnstest.Resolver{
		Records: map[string][]string{"TXT example.com": {"v=spf1 include:flaky.test -all"}},
		Errors:  map[string]error{"TXT flaky.test": errors.New("timeout")},
	}
	r := Run(context.Background(), res, domain(t, "example.com"), nil)
	if len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Error(), "spf chain") {
		t.Fatalf("errors: %v", r.Errors)
	}
}

func TestCancelledContextStopsQuerying(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := &dnstest.Resolver{}
	r := Run(ctx, res, domain(t, "example.com"), DefaultSelectors)
	if len(res.Queries) != 0 || !r.Failed["spf"] {
		t.Fatalf("queries after cancel: %v", res.Queries)
	}
}
