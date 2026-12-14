// Package advise decides whether a domain's DMARC policy can safely be
// tightened, from the live record plus aggregate-report evidence, and builds
// the exact next TXT record. It is pure: no I/O, no network.
//
// DNS alone cannot show that enforcing is safe; only reports from receivers
// can. The verdict is therefore evidence-based and conservative: it never
// says "ready" without enough days and messages of data, and it refuses while
// any sender that authenticates but does not align is still failing.
package advise

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wkitcheah/dmarcstep/internal/records"
	"github.com/wkitcheah/dmarcstep/internal/rua"
)

// Status is the overall verdict.
type Status string

// Verdict statuses.
const (
	StatusReady        Status = "ready"             // safe to publish the next step
	StatusNotReady     Status = "not-ready"         // legitimate-looking senders would be blocked
	StatusReview       Status = "needs-review"      // lots of unauthenticated failing mail: a human must look
	StatusInsufficient Status = "insufficient-data" // not enough reports to judge
	StatusDone         Status = "done"              // already p=reject at 100%
	StatusNoPolicy     Status = "no-policy"         // no usable DMARC record to advance from
)

// Thresholds tune how much evidence is required.
type Thresholds struct {
	MinDays             float64 // days of report coverage needed
	MinMessages         int64   // messages needed
	MaxStaleDays        float64 // newest report must end within this many days of now
	MinSenderShare      float64 // an unaligned authenticating sender blocks at this share of all mail
	MaxUnknownFailShare float64 // unauthenticated failing mail above this share needs human review
}

// DefaultThresholds are conservative defaults for a small business.
func DefaultThresholds() Thresholds {
	return Thresholds{MinDays: 14, MinMessages: 200, MaxStaleDays: 14, MinSenderShare: 0.005, MaxUnknownFailShare: 0.02}
}

// Issue is one sender that needs attention.
type Issue struct {
	Kind     string   `json:"kind"` // dkim, spf or ip
	Identity string   `json:"identity"`
	Messages int64    `json:"failing_messages"`
	Share    float64  `json:"share"` // of all messages
	IPs      []string `json:"top_ips,omitempty"`
	Problem  string   `json:"problem"`
	Fix      string   `json:"fix,omitempty"`
}

// Step is the record to publish next.
type Step struct {
	Host    string `json:"host"`
	Record  string `json:"record"`
	Summary string `json:"summary"`
}

// Verdict is the result of Evaluate.
type Verdict struct {
	Status   Status   `json:"status"`
	Domain   string   `json:"domain"`
	Current  string   `json:"current_record"`
	Reasons  []string `json:"reasons"`
	Warnings []string `json:"warnings"`
	Blockers []Issue  `json:"blockers"`
	Review   []Issue  `json:"review"`
	Next     *Step    `json:"next,omitempty"`
}

var ramp = []int{10, 50, 100}

// Evaluate judges whether cur can move to its next step.
func Evaluate(cur records.DMARC, domain string, agg rua.Aggregate, now time.Time, th Thresholds) Verdict {
	v := Verdict{Domain: domain, Current: cur.Raw, Reasons: []string{}, Warnings: []string{}, Blockers: []Issue{}, Review: []Issue{}}
	if len(cur.Errors) > 0 || records.Strength(cur.Policy) < 0 {
		v.Status = StatusNoPolicy
		v.Reasons = append(v.Reasons, "The published DMARC record is invalid; fix it first (run `dmarcstep` without `advise` for details).")
		return v
	}

	if agg.Total > 0 {
		v.Blockers, v.Review = analyze(agg, th)
	}

	if cur.Policy == "reject" && cur.Pct == 100 {
		v.Status = StatusDone
		v.Reasons = append(v.Reasons, "Policy is already p=reject at 100% of mail; there is no stricter step.")
		if len(v.Blockers) > 0 {
			v.Warnings = append(v.Warnings, "Senders that authenticate but do not align with your domain are failing now, so their mail is being rejected. Fix them (see blockers).")
		}
		return v
	}

	if reasons := insufficient(agg, now, th); len(reasons) > 0 {
		v.Status = StatusInsufficient
		v.Reasons = append(v.Reasons, reasons...)
		return v
	}

	if agg.Latest.P != cur.Policy || agg.Latest.Pct != cur.Pct {
		v.Warnings = append(v.Warnings, fmt.Sprintf(
			"The newest report was produced under p=%s pct=%d but the live record is p=%s pct=%d; the evidence may predate your last change.",
			agg.Latest.P, agg.Latest.Pct, cur.Policy, cur.Pct))
	}

	switch {
	case len(v.Blockers) > 0:
		v.Status = StatusNotReady
		v.Reasons = append(v.Reasons, fmt.Sprintf("%d sender(s) authenticate but fail DMARC alignment; enforcing would block legitimate mail.", len(v.Blockers)))
		return v
	case len(v.Review) > 0:
		v.Status = StatusReview
		v.Reasons = append(v.Reasons, fmt.Sprintf(
			"%.1f%% of mail fails every authentication check. That is usually spoofing or forwarding, but confirm it is not a legitimate sender with no SPF/DKIM set up at all.",
			unknownShare(v.Review, agg.Total)*100))
		return v
	}

	step, ok := NextRecord(cur, domain)
	if !ok { // unreachable: Done handled above
		v.Status = StatusDone
		return v
	}
	v.Status = StatusReady
	v.Next = &step
	v.Reasons = append(v.Reasons,
		fmt.Sprintf("%.1f days of reports (%d messages) show every authenticating sender aligned with your domain.", agg.DaysCovered, agg.Total))
	if sp := records.Strength(cur.SubPolicy); cur.SubPolicy != "" && sp >= 0 && sp < nextStrength(cur) {
		v.Warnings = append(v.Warnings, fmt.Sprintf("sp=%s is weaker than the new policy and leaves subdomains unprotected; remove sp= or raise it.", cur.SubPolicy))
	}
	return v
}

func nextStrength(cur records.DMARC) int {
	if cur.Policy == "none" {
		return 1
	}
	if cur.Pct < 100 {
		return records.Strength(cur.Policy)
	}
	return 2
}

func insufficient(agg rua.Aggregate, now time.Time, th Thresholds) []string {
	var out []string
	if agg.Reports == 0 || agg.Total == 0 {
		return []string{"No usable aggregate reports for this domain were found."}
	}
	if agg.DaysCovered < th.MinDays {
		out = append(out, fmt.Sprintf("Reports cover %.1f days; at least %.0f are needed so weekly and monthly senders show up.", agg.DaysCovered, th.MinDays))
	}
	if agg.Total < th.MinMessages {
		out = append(out, fmt.Sprintf("Only %d messages seen; at least %d are needed.", agg.Total, th.MinMessages))
	}
	if !now.IsZero() {
		if age := now.Sub(agg.End).Hours() / 24; age > th.MaxStaleDays {
			out = append(out, fmt.Sprintf("The newest report ended %.0f days ago; check that your rua= mailbox is still receiving reports.", age))
		}
	}
	return out
}

func analyze(agg rua.Aggregate, th Thresholds) (blockers, review []Issue) {
	total := float64(agg.Total)
	blockers, review = []Issue{}, []Issue{}
	for _, s := range agg.Senders {
		failing := s.Failing()
		if failing <= 0 {
			continue
		}
		share := float64(failing) / total
		switch s.Kind {
		case "dkim", "spf":
			if share < th.MinSenderShare {
				continue
			}
			blockers = append(blockers, Issue{
				Kind: s.Kind, Identity: s.Identity, Messages: failing, Share: share, IPs: s.TopIPs,
				Problem: problemFor(s),
				Fix:     fixFor(s, agg.Domain),
			})
		default:
			review = append(review, Issue{
				Kind: "ip", Identity: s.Identity, Messages: failing, Share: share, IPs: s.TopIPs,
				Problem: "Fails SPF and DKIM entirely.",
			})
		}
	}
	if unknownShare(review, agg.Total) <= th.MaxUnknownFailShare {
		review = []Issue{}
	} else {
		sort.Slice(review, func(i, j int) bool { return review[i].Messages > review[j].Messages })
		if len(review) > 5 {
			review = review[:5]
		}
	}
	sort.Slice(blockers, func(i, j int) bool { return blockers[i].Messages > blockers[j].Messages })
	return blockers, review
}

func unknownShare(review []Issue, total int64) float64 {
	if total == 0 {
		return 0
	}
	var n int64
	for _, r := range review {
		n += r.Messages
	}
	return float64(n) / float64(total)
}

func problemFor(s rua.Sender) string {
	switch s.Kind {
	case "dkim":
		return fmt.Sprintf("DKIM passes for %s, but that is not your domain, so it does not align.", s.Identity)
	default:
		return fmt.Sprintf("SPF passes for %s (the envelope sender), but that is not your domain, so it does not align.", s.Identity)
	}
}

func fixFor(s rua.Sender, domain string) string {
	if s.Kind == "dkim" {
		return fmt.Sprintf("In the service that sends as %s, enable custom-domain DKIM so it signs as d=%s, and publish the DNS records it gives you.", s.Identity, domain)
	}
	return fmt.Sprintf("In the service using %s as its envelope domain, set a custom return-path on your domain, or enable custom-domain DKIM so it signs as d=%s.", s.Identity, domain)
}

// NextRecord returns the record to publish after cur. ok is false at p=reject, pct=100.
// All existing tags (rua, ruf, adkim, aspf, ...) are preserved.
func NextRecord(cur records.DMARC, domain string) (Step, bool) {
	p, pct := cur.Policy, cur.Pct
	var summary string
	switch {
	case p == "none":
		p, pct = "quarantine", ramp[0]
		summary = fmt.Sprintf("Move from p=none to p=quarantine for %d%% of mail.", pct)
	case pct < 100:
		pct = nextRamp(pct)
		summary = fmt.Sprintf("Raise pct from %d to %d (p=%s).", cur.Pct, pct, p)
	case p == "quarantine":
		p, pct = "reject", ramp[0]
		summary = fmt.Sprintf("Move from p=quarantine to p=reject for %d%% of mail (the rest stays quarantined).", pct)
	default:
		return Step{}, false
	}
	return Step{Host: "_dmarc." + domain, Record: build(cur, p, pct), Summary: summary}, true
}

func nextRamp(pct int) int {
	for _, r := range ramp {
		if r > pct {
			return r
		}
	}
	return 100
}

// build renders a record with a stable tag order, replacing p and pct.
func build(cur records.DMARC, p string, pct int) string {
	tags := map[string]string{}
	for k, v := range cur.Tags {
		tags[k] = v
	}
	tags["p"] = p
	if pct >= 100 {
		delete(tags, "pct")
	} else {
		tags["pct"] = strconv.Itoa(pct)
	}
	delete(tags, "v")
	order := []string{"p", "sp", "pct", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri"}
	parts := []string{"v=DMARC1"}
	used := map[string]bool{}
	for _, k := range order {
		if v, ok := tags[k]; ok {
			parts = append(parts, k+"="+v)
			used[k] = true
		}
	}
	var rest []string
	for k := range tags {
		if !used[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		parts = append(parts, k+"="+tags[k])
	}
	return strings.Join(parts, "; ")
}
