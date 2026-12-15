package check

import (
	"context"
	"strings"
	"testing"

	"github.com/wkitcheah/dmarcstep/internal/dnstest"
)

// cancelAfter wraps a fake resolver and cancels the run's context right after
// the lookup named by `on` ("TYPE name") has returned normally. That models
// the time limit expiring BETWEEN two lookups, when no lookup itself fails.
type cancelAfter struct {
	inner  *dnstest.Resolver
	on     string
	cancel context.CancelFunc
}

func (c *cancelAfter) Lookup(ctx context.Context, name, qtype string) ([]string, error) {
	out, err := c.inner.Lookup(ctx, name, qtype)
	if qtype+" "+name == c.on {
		c.cancel()
	}
	return out, err
}

func runWithCancelAfter(t *testing.T, spf, on string) Result {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res := &cancelAfter{
		inner: &dnstest.Resolver{Records: map[string][]string{
			"TXT example.com":        {spf},
			"TXT _spf.example.org":   {"v=spf1 ip4:192.0.2.0/24 -all"},
			"TXT _dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:d@example.com"},
		}},
		on: on, cancel: cancel,
	}
	return Run(ctx, res, domain(t, "example.com"), []string{"acme", "mail"})
}

func TestDeadlineBetweenLookupsIsReportedAsIncomplete(t *testing.T) {
	// The limit passes after the first lookup. Every later lookup is skipped.
	r := runWithCancelAfter(t, "v=spf1 -all", "TXT example.com")
	if !r.Failed["dmarc"] || !r.Failed["mx"] || !r.Failed["mta-sts"] || !r.Failed["dkim:acme"] {
		t.Fatalf("skipped lookups not marked failed: %v", r.Failed)
	}
	if len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Error(), "run stopped before every lookup was made") {
		t.Fatalf("want exactly one explanatory error (not one per skipped lookup), got %v", r.Errors)
	}
}

func TestDeadlineDuringSPFChainMarksCountAsLowerBound(t *testing.T) {
	// Every fixed lookup and selector succeeded; the limit passes after the
	// last one, before the SPF include chain is followed.
	r := runWithCancelAfter(t, "v=spf1 include:_spf.example.org -all", "TXT mail._domainkey.example.com")
	if !r.SPFLookupsLowerBound {
		t.Fatalf("a count cut short by the deadline must be a lower bound (got %d)", r.SPFLookups)
	}
	if len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Error(), "spf chain: count stopped early") {
		t.Fatalf("errors = %v", r.Errors)
	}
	if len(r.Failed) != 0 {
		t.Fatalf("no lookup was skipped, but Failed = %v", r.Failed)
	}
}

func TestDeadlineAfterEverythingFinishedIsNotAnError(t *testing.T) {
	// The limit passes after the last lookup, and there is nothing left to
	// follow: the result is complete and must not be flagged.
	r := runWithCancelAfter(t, "v=spf1 -all", "TXT mail._domainkey.example.com")
	if len(r.Errors) != 0 || len(r.Failed) != 0 || r.SPFLookupsLowerBound {
		t.Fatalf("complete run flagged: errors=%v failed=%v lowerBound=%v", r.Errors, r.Failed, r.SPFLookupsLowerBound)
	}
}
