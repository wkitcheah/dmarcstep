package advise

import (
	"strings"
	"testing"
	"time"

	"github.com/wkitcheah/dmarcstep/internal/records"
	"github.com/wkitcheah/dmarcstep/internal/rua"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// agg builds an Aggregate with healthy coverage unless overridden by the caller.
func agg(senders ...rua.Sender) rua.Aggregate {
	a := rua.Aggregate{
		Domain: "example.com", Reports: 20, Reporters: []string{"google.com"},
		Begin: now.AddDate(0, 0, -20), End: now.AddDate(0, 0, -1), DaysCovered: 19,
		Latest:  rua.Policy{P: "none", Pct: 100},
		Senders: senders,
	}
	for _, s := range senders {
		a.Total += s.Total
		a.Pass += s.Pass
	}
	return a
}

func own(n int64) rua.Sender {
	return rua.Sender{Kind: "dkim", Identity: "example.com", Total: n, Pass: n}
}

func cur(raw string) records.DMARC { return records.ParseDMARC(raw) }

func TestEvaluateStatuses(t *testing.T) {
	th := DefaultThresholds()
	none := "v=DMARC1; p=none; rua=mailto:d@example.com"
	tests := []struct {
		name       string
		record     string
		agg        rua.Aggregate
		want       Status
		wantNext   string // substring of the next record, if ready
		wantReason string
	}{
		{"clean data is ready", none, agg(own(1000)), StatusReady, "v=DMARC1; p=quarantine; pct=10; rua=mailto:d@example.com", ""},
		{"no reports", none, rua.Aggregate{Domain: "example.com"}, StatusInsufficient, "", "No usable aggregate reports"},
		{"too few days", none, func() rua.Aggregate { a := agg(own(1000)); a.DaysCovered = 6; return a }(), StatusInsufficient, "", "6.0 days"},
		{"too few messages", none, agg(own(50)), StatusInsufficient, "", "Only 50 messages"},
		{"stale reports", none, func() rua.Aggregate { a := agg(own(1000)); a.End = now.AddDate(0, 0, -30); return a }(), StatusInsufficient, "", "ended 30 days ago"},
		{"unaligned authenticating sender blocks",
			none, agg(own(900), rua.Sender{Kind: "dkim", Identity: "mcsv.net", Total: 100, Pass: 0}), StatusNotReady, "", "authenticate but fail"},
		{"tiny unaligned sender below the share threshold is ignored",
			none, agg(own(1000), rua.Sender{Kind: "dkim", Identity: "mcsv.net", Total: 3, Pass: 0}), StatusReady, "p=quarantine", ""},
		{"lots of unauthenticated failing mail needs review",
			none, agg(own(900), rua.Sender{Kind: "ip", Identity: "192.0.2.1", Total: 100, Pass: 0}), StatusReview, "", "fails every authentication"},
		{"a little spoofing is fine",
			none, agg(own(1000), rua.Sender{Kind: "ip", Identity: "192.0.2.1", Total: 10, Pass: 0}), StatusReady, "p=quarantine", ""},
		{"already at reject 100", "v=DMARC1; p=reject; rua=mailto:d@example.com", agg(own(1000)), StatusDone, "", "already p=reject"},
		{"invalid record", "v=DMARC1; p=maybe", agg(own(1000)), StatusNoPolicy, "", "invalid"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := Evaluate(cur(tc.record), "example.com", tc.agg, now, th)
			if v.Status != tc.want {
				t.Fatalf("status = %s, want %s\nreasons: %v", v.Status, tc.want, v.Reasons)
			}
			if tc.want == StatusReady {
				if v.Next == nil || !strings.Contains(v.Next.Record, tc.wantNext) || v.Next.Host != "_dmarc.example.com" {
					t.Fatalf("next = %+v", v.Next)
				}
			} else if v.Next != nil {
				t.Fatalf("next record offered when status is %s: %+v", v.Status, v.Next)
			}
			if tc.wantReason != "" && !strings.Contains(strings.Join(v.Reasons, " | "), tc.wantReason) {
				t.Fatalf("reasons %v missing %q", v.Reasons, tc.wantReason)
			}
		})
	}
}

func TestBlockerContent(t *testing.T) {
	a := agg(own(900),
		rua.Sender{Kind: "dkim", Identity: "mcsv.net", Total: 100, Pass: 0, TopIPs: []string{"198.51.100.7"}},
		rua.Sender{Kind: "spf", Identity: "bounce.crm.example", Total: 60, Pass: 0})
	v := Evaluate(cur("v=DMARC1; p=none; rua=mailto:d@example.com"), "example.com", a, now, DefaultThresholds())
	if len(v.Blockers) != 2 || v.Blockers[0].Identity != "mcsv.net" {
		t.Fatalf("blockers: %+v", v.Blockers)
	}
	b := v.Blockers[0]
	if !strings.Contains(b.Fix, "d=example.com") || b.IPs[0] != "198.51.100.7" || b.Share < 0.09 || b.Share > 0.1 {
		t.Fatalf("blocker: %+v", b)
	}
	if !strings.Contains(v.Blockers[1].Fix, "return-path") {
		t.Fatalf("spf fix: %+v", v.Blockers[1])
	}
}

func TestBlockersWhileAlreadyRejecting(t *testing.T) {
	a := agg(own(900), rua.Sender{Kind: "dkim", Identity: "mcsv.net", Total: 100, Pass: 0})
	v := Evaluate(cur("v=DMARC1; p=reject; rua=mailto:d@example.com"), "example.com", a, now, DefaultThresholds())
	if v.Status != StatusDone || len(v.Warnings) == 0 || !strings.Contains(v.Warnings[0], "being rejected") {
		t.Fatalf("%+v", v)
	}
}

func TestStaleEvidenceWarning(t *testing.T) {
	a := agg(own(1000))
	a.Latest = rua.Policy{P: "none", Pct: 100}
	v := Evaluate(cur("v=DMARC1; p=quarantine; pct=10; rua=mailto:d@example.com"), "example.com", a, now, DefaultThresholds())
	if v.Status != StatusReady || len(v.Warnings) == 0 || !strings.Contains(v.Warnings[0], "predate") {
		t.Fatalf("%+v", v)
	}
}

func TestWeakSubdomainPolicyWarning(t *testing.T) {
	v := Evaluate(cur("v=DMARC1; p=none; sp=none; rua=mailto:d@example.com"), "example.com", agg(own(1000)), now, DefaultThresholds())
	found := false
	for _, w := range v.Warnings {
		found = found || strings.Contains(w, "sp=none")
	}
	if v.Status != StatusReady || !found {
		t.Fatalf("%+v", v)
	}
}

func TestNextRecordRamp(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"v=DMARC1; p=none; rua=mailto:d@example.com", "v=DMARC1; p=quarantine; pct=10; rua=mailto:d@example.com"},
		{"v=DMARC1; p=none; pct=50; rua=mailto:d@example.com", "v=DMARC1; p=quarantine; pct=10; rua=mailto:d@example.com"},
		{"v=DMARC1; p=quarantine; pct=10; rua=mailto:d@example.com", "v=DMARC1; p=quarantine; pct=50; rua=mailto:d@example.com"},
		{"v=DMARC1; p=quarantine; pct=0; rua=mailto:d@example.com", "v=DMARC1; p=quarantine; pct=10; rua=mailto:d@example.com"},
		{"v=DMARC1; p=quarantine; pct=50; rua=mailto:d@example.com", "v=DMARC1; p=quarantine; rua=mailto:d@example.com"},
		{"v=DMARC1; p=quarantine; rua=mailto:d@example.com", "v=DMARC1; p=reject; pct=10; rua=mailto:d@example.com"},
		{"v=DMARC1; p=reject; pct=10; rua=mailto:d@example.com", "v=DMARC1; p=reject; pct=50; rua=mailto:d@example.com"},
		{"v=DMARC1; p=reject; pct=50; rua=mailto:d@example.com", "v=DMARC1; p=reject; rua=mailto:d@example.com"},
	}
	for _, tc := range tests {
		step, ok := NextRecord(cur(tc.in), "example.com")
		if !ok || step.Record != tc.want {
			t.Errorf("%q\n got %q (ok=%v)\nwant %q", tc.in, step.Record, ok, tc.want)
		}
	}
	if _, ok := NextRecord(cur("v=DMARC1; p=reject; rua=mailto:d@example.com"), "example.com"); ok {
		t.Error("p=reject pct=100 must have no next step")
	}
}

func TestNextRecordPreservesOtherTagsInStableOrder(t *testing.T) {
	in := "v=DMARC1; ri=86400; custom=x; aspf=s; adkim=r; ruf=mailto:f@example.com; rua=mailto:d@example.com,mailto:e@example.net; sp=reject; fo=1; p=none"
	step, _ := NextRecord(cur(in), "example.com")
	want := "v=DMARC1; p=quarantine; sp=reject; pct=10; rua=mailto:d@example.com,mailto:e@example.net; ruf=mailto:f@example.com; adkim=r; aspf=s; fo=1; ri=86400; custom=x"
	if step.Record != want {
		t.Fatalf("\n got %q\nwant %q", step.Record, want)
	}
	// The produced record must itself parse cleanly and carry the intended policy.
	d := records.ParseDMARC(step.Record)
	if len(d.Errors) != 0 || d.Policy != "quarantine" || d.Pct != 10 || len(d.RUA) != 2 {
		t.Fatalf("round trip: %+v", d)
	}
}

func TestReviewListIsCappedAndSorted(t *testing.T) {
	var ss []rua.Sender
	ss = append(ss, own(500))
	for i := 0; i < 8; i++ {
		ss = append(ss, rua.Sender{Kind: "ip", Identity: "192.0.2." + string(rune('1'+i)), Total: int64(20 + i), Pass: 0})
	}
	v := Evaluate(cur("v=DMARC1; p=none; rua=mailto:d@example.com"), "example.com", agg(ss...), now, DefaultThresholds())
	if v.Status != StatusReview || len(v.Review) != 5 || v.Review[0].Messages < v.Review[4].Messages {
		t.Fatalf("%+v", v.Review)
	}
}
