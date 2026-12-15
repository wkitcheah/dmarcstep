// Package check gathers a domain's email-auth DNS records through a
// dns.Resolver and counts the SPF lookup chain. It accepts only a
// scope.ValidatedDomain as its target.
//
// Resolver queries are limited to: the target's apex (TXT, MX), _dmarc.,
// _mta-sts. and <selector>._domainkey. names under the target, and TXT
// lookups of the names in the target's own SPF include:/redirect= chain
// (needed to count the RFC 7208 10-lookup limit). All of those go to the DoH
// resolver; nothing here ever connects to a name found in a record.
package check

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/wkitcheah/dmarcstep/internal/dns"
	"github.com/wkitcheah/dmarcstep/internal/records"
	"github.com/wkitcheah/dmarcstep/internal/scope"
	"github.com/wkitcheah/dmarcstep/internal/snapshot"
)

// DefaultSelectors are common DKIM selector names probed by default. DKIM
// selectors cannot be enumerated from DNS, so this is a best-effort list
// covering Google Workspace, Microsoft 365, Mailchimp/Mandrill, SendGrid,
// Zoho, Proton and generic names.
var DefaultSelectors = []string{
	"default", "google", "selector1", "selector2", "k1", "k2", "k3",
	"s1", "s2", "mandrill", "mxvault", "dkim", "mail", "smtp", "zoho",
	"protonmail", "protonmail2", "protonmail3", "mte1", "pm",
}

const (
	maxSPFDepth = 10
	// spfLookupLimit is the RFC 7208 §4.6.4 limit. Counting stops once it is exceeded.
	spfLookupLimit = 10
)

// Result is the outcome of one run.
type Result struct {
	Snapshot             snapshot.Snapshot
	SPFLookups           int
	SPFLookupsLowerBound bool
	SelectorsProbed      int
	// Failed holds record keys (spf, dmarc, mx, mta-sts, dkim:<sel>) whose lookup failed.
	Failed map[string]bool
	Errors []error
}

// Run collects the snapshot. Lookup failures are recorded in Failed and
// Errors; the run carries on so one flaky query does not hide everything else.
func Run(ctx context.Context, res dns.Resolver, d scope.ValidatedDomain, selectors []string) Result {
	r := Result{Failed: map[string]bool{}}
	if d.IsZero() {
		r.Errors = append(r.Errors, fmt.Errorf("check: zero-value domain"))
		return r
	}
	name := d.String()
	snap := snapshot.New(name)
	skipNoted := false // the "run stopped" error is recorded once, not per skipped lookup

	lookup := func(key, qname, qtype string) []string {
		if err := ctx.Err(); err != nil {
			// The time limit passed before this lookup started. Mark it failed
			// AND record why (once), so the run is reported as incomplete: exit 1,
			// no --snapshot-out, rather than looking like a clean run.
			r.Failed[key] = true
			if !skipNoted {
				skipNoted = true
				r.Errors = append(r.Errors, fmt.Errorf("run stopped before every lookup was made: %w", err))
			}
			return nil
		}
		out, err := res.Lookup(ctx, qname, qtype)
		if err != nil {
			r.Failed[key] = true
			r.Errors = append(r.Errors, err)
			return nil
		}
		return out
	}

	var spf []string
	for _, t := range lookup("spf", name, "TXT") {
		if records.IsSPF(t) {
			spf = append(spf, t)
		}
	}
	snap.SPF = nonNil(spf)

	var dmarc []string
	for _, t := range lookup("dmarc", "_dmarc."+name, "TXT") {
		if records.IsDMARC(t) {
			dmarc = append(dmarc, t)
		}
	}
	snap.DMARC = nonNil(dmarc)

	snap.MX = nonNil(lookup("mx", name, "MX"))

	var sts []string
	for _, t := range lookup("mta-sts", "_mta-sts."+name, "TXT") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=stsv1") {
			sts = append(sts, t)
		}
	}
	snap.MTASTS = nonNil(sts)

	seen := map[string]bool{}
	for _, sel := range selectors {
		sel = strings.ToLower(strings.TrimSpace(sel))
		if sel == "" || seen[sel] {
			continue
		}
		seen[sel] = true
		r.SelectorsProbed++
		snap.Probed = append(snap.Probed, sel)
		var keys []string
		for _, t := range lookup("dkim:"+sel, sel+"._domainkey."+name, "TXT") {
			if records.IsDKIM(t) {
				keys = append(keys, t)
			}
		}
		if len(keys) > 0 {
			snap.DKIM[sel] = keys
		}
	}

	sort.Strings(snap.Probed)
	r.Snapshot = snap
	if len(spf) > 0 && !r.Failed["spf"] {
		r.SPFLookups, r.SPFLookupsLowerBound = countSPF(ctx, res, name, spf[0], &r)
	}
	return r
}

// countSPF walks the include/redirect chain of root and returns the number of
// lookup-costing terms. When the count exceeds the limit it stops early and
// reports lowerBound=true, which also bounds the number of DNS queries.
// Includes that fail to resolve are recorded as errors and counted as present.
func countSPF(ctx context.Context, res dns.Resolver, self, root string, r *Result) (n int, lowerBound bool) {
	cache := map[string]*records.SPF{} // nil value = no SPF record at that name
	onStack := map[string]bool{self: true}

	fetch := func(name string) *records.SPF {
		if s, ok := cache[name]; ok {
			return s
		}
		var found *records.SPF
		txts, err := res.Lookup(ctx, name, "TXT")
		if err != nil {
			r.Errors = append(r.Errors, fmt.Errorf("spf chain: %w", err))
		}
		for _, t := range txts {
			if records.IsSPF(t) {
				p := records.ParseSPF(t)
				found = &p
				break
			}
		}
		cache[name] = found
		return found
	}

	var walk func(s records.SPF, depth int)
	walk = func(s records.SPF, depth int) {
		n += s.LookupTerms()
		if n > spfLookupLimit {
			lowerBound = true
			return
		}
		if depth >= maxSPFDepth {
			return
		}
		var targets []string
		for _, m := range s.Mechanisms {
			if m.Name == "include" {
				targets = append(targets, m.Value)
			}
		}
		if s.Redirect != "" {
			targets = append(targets, s.Redirect)
		}
		sort.Strings(targets)
		if len(targets) > 0 {
			if err := ctx.Err(); err != nil {
				// The time limit passed with includes still to follow, so the
				// count may be too low. Say so rather than report a smaller
				// number as if it were exact.
				r.Errors = append(r.Errors, fmt.Errorf("spf chain: count stopped early: %w", err))
				lowerBound = true
				return
			}
		}
		for _, t := range targets {
			if onStack[t] { // include loop: the receiver would error, we just stop descending
				continue
			}
			child := fetch(t)
			if child == nil {
				continue
			}
			onStack[t] = true
			walk(*child, depth+1)
			delete(onStack, t)
			if lowerBound {
				return
			}
		}
	}
	walk(records.ParseSPF(root), 0)
	return n, lowerBound
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
