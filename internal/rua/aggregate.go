package rua

import (
	"fmt"
	"sort"
	"time"
)

// Options controls which reports are summarized.
type Options struct {
	Domain     string    // only reports for this domain are used
	Now        time.Time // reference time for MaxAgeDays
	MaxAgeDays int       // ignore reports that ended longer ago than this; 0 = no limit
}

// Skipped counts reports left out of a summary, by reason.
type Skipped struct {
	WrongDomain int `json:"wrong_domain"`
	TooOld      int `json:"too_old"`
	Duplicate   int `json:"duplicate"`
}

// Sender groups messages by the identity that authenticated them: the DKIM
// signing domain if a DKIM check passed, else the SPF domain if SPF passed,
// else the source IP (no authentication passed at all).
type Sender struct {
	Kind     string   `json:"kind"` // dkim, spf or ip
	Identity string   `json:"identity"`
	Total    int64    `json:"messages"`
	Pass     int64    `json:"dmarc_pass"`
	TopIPs   []string `json:"top_ips,omitempty"`
}

// Failing returns the messages from this sender that failed DMARC.
func (s Sender) Failing() int64 { return s.Total - s.Pass }

// Aggregate is the combined view of many reports for one domain.
type Aggregate struct {
	Domain       string           `json:"domain"`
	Reports      int              `json:"reports"`
	Skipped      Skipped          `json:"skipped"`
	Reporters    []string         `json:"reporters"`
	Begin        time.Time        `json:"begin"`
	End          time.Time        `json:"end"`
	DaysCovered  float64          `json:"days_covered"` // union of report windows; gaps do not count
	Total        int64            `json:"messages"`
	Pass         int64            `json:"dmarc_pass"`
	Dispositions map[string]int64 `json:"dispositions"`
	Latest       Policy           `json:"latest_policy"` // policy in the newest report
	Senders      []Sender         `json:"senders"`       // by volume, highest first
}

type senderAcc struct {
	Sender
	ips map[string]int64
}

type interval struct{ b, e time.Time }

// Summarize combines reports. Reports for other domains, older than
// MaxAgeDays, or repeating an (org, report id) already seen are skipped.
func Summarize(reports []Report, opt Options) Aggregate {
	agg := Aggregate{Domain: opt.Domain, Dispositions: map[string]int64{}, Reporters: []string{}, Senders: []Sender{}}
	seen := map[string]bool{}
	reporters := map[string]bool{}
	senders := map[string]*senderAcc{}
	var ivs []interval
	var newest time.Time

	for _, r := range reports {
		if r.Domain != opt.Domain {
			agg.Skipped.WrongDomain++
			continue
		}
		if opt.MaxAgeDays > 0 && !opt.Now.IsZero() && r.End.Before(opt.Now.AddDate(0, 0, -opt.MaxAgeDays)) {
			agg.Skipped.TooOld++
			continue
		}
		key := r.Org + "|" + r.ID
		if seen[key] {
			agg.Skipped.Duplicate++
			continue
		}
		seen[key] = true
		agg.Reports++
		if r.Org != "" {
			reporters[r.Org] = true
		}
		ivs = append(ivs, interval{r.Begin, r.End})
		if r.End.After(newest) {
			newest = r.End
			agg.Latest = r.Published
		}
		for _, rec := range r.Records {
			agg.Total += rec.Count
			if rec.Pass() {
				agg.Pass += rec.Count
			}
			if rec.Disposition != "" {
				agg.Dispositions[rec.Disposition] += rec.Count
			}
			kind, id := identity(rec)
			k := kind + ":" + id
			s := senders[k]
			if s == nil {
				s = &senderAcc{Sender: Sender{Kind: kind, Identity: id}, ips: map[string]int64{}}
				senders[k] = s
			}
			s.Total += rec.Count
			if rec.Pass() {
				s.Pass += rec.Count
			}
			s.ips[rec.SourceIP] += rec.Count
		}
	}

	for o := range reporters {
		agg.Reporters = append(agg.Reporters, o)
	}
	sort.Strings(agg.Reporters)
	agg.Begin, agg.End, agg.DaysCovered = coverage(ivs)

	for _, s := range senders {
		s.TopIPs = topIPs(s.ips, 5)
		agg.Senders = append(agg.Senders, s.Sender)
	}
	sort.Slice(agg.Senders, func(i, j int) bool {
		a, b := agg.Senders[i], agg.Senders[j]
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		return a.Kind+a.Identity < b.Kind+b.Identity
	})
	return agg
}

// identity picks the grouping key for a record.
func identity(r Record) (kind, id string) {
	for _, a := range r.DKIM {
		if a.Result == "pass" && a.Domain != "" {
			return "dkim", a.Domain
		}
	}
	for _, a := range r.SPF {
		if a.Result == "pass" && a.Domain != "" {
			return "spf", a.Domain
		}
	}
	return "ip", r.SourceIP
}

// coverage returns the overall span and the length of the union of intervals.
func coverage(ivs []interval) (begin, end time.Time, days float64) {
	if len(ivs) == 0 {
		return time.Time{}, time.Time{}, 0
	}
	sort.Slice(ivs, func(i, j int) bool { return ivs[i].b.Before(ivs[j].b) })
	begin, end = ivs[0].b, ivs[0].e
	cur := ivs[0]
	var total time.Duration
	for _, iv := range ivs[1:] {
		if iv.e.After(end) {
			end = iv.e
		}
		if !iv.b.After(cur.e) {
			if iv.e.After(cur.e) {
				cur.e = iv.e
			}
			continue
		}
		total += cur.e.Sub(cur.b)
		cur = iv
	}
	total += cur.e.Sub(cur.b)
	return begin, end, total.Hours() / 24
}

func topIPs(m map[string]int64, n int) []string {
	type kv struct {
		ip string
		n  int64
	}
	all := make([]kv, 0, len(m))
	for ip, c := range m {
		all = append(all, kv{ip, c})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].n != all[j].n {
			return all[i].n > all[j].n
		}
		return all[i].ip < all[j].ip
	})
	var out []string
	for i := 0; i < len(all) && i < n; i++ {
		out = append(out, all[i].ip)
	}
	return out
}

// String summarizes the aggregate in one line (for logs and tests).
func (a Aggregate) String() string {
	return fmt.Sprintf("%s: %d reports, %.1f days, %d messages, %d pass", a.Domain, a.Reports, a.DaysCovered, a.Total, a.Pass)
}
