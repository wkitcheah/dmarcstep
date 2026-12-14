// Command dmarcstep checks a domain's SPF, DKIM, DMARC and MTA-STS DNS
// records through a public DNS-over-HTTPS resolver, lints them, and reports
// drift against a saved baseline. It refuses to run outside an explicit scope
// policy.
//
// Exit codes: 0 clean run; 1 partial failure (some lookups failed); 2 usage,
// policy or scope error (nothing is queried); 3 findings at or above
// --fail-on, or drift with --fail-on-drift (3 takes precedence over 1).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/wkitcheah/dmarcstep/internal/buildinfo"
	"github.com/wkitcheah/dmarcstep/internal/check"
	"github.com/wkitcheah/dmarcstep/internal/dns"
	"github.com/wkitcheah/dmarcstep/internal/lint"
	"github.com/wkitcheah/dmarcstep/internal/scope"
	"github.com/wkitcheah/dmarcstep/internal/snapshot"
)

const (
	exitOK       = 0
	exitPartial  = 1
	exitUsage    = 2
	exitFindings = 3

	defaultTimeout = 2 * time.Minute
	maxTimeout     = 10 * time.Minute
)

var selectorRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`)

// Report is the JSON output.
type Report struct {
	Domain               string            `json:"domain"`
	Snapshot             snapshot.Snapshot `json:"snapshot"`
	SPFLookups           int               `json:"spf_lookups"`
	SPFLookupsLowerBound bool              `json:"spf_lookups_lower_bound,omitempty"`
	Findings             []lint.Finding    `json:"findings"`
	Drift                []snapshot.Change `json:"drift"`
	Errors               []string          `json:"errors"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, func() (dns.Resolver, error) {
		return dns.NewDoH(dns.Options{})
	}))
}

func run(args []string, stdout, stderr io.Writer, newResolver func() (dns.Resolver, error)) int {
	if len(args) > 0 && args[0] == "advise" {
		return runAdvise(args[1:], stdout, stderr, newResolver)
	}
	fs := flag.NewFlagSet("dmarcstep", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		scopePath   = fs.String("scope", "", "path to the scope policy JSON (required)")
		target      = fs.String("domain", "", "domain to check (required)")
		asJSON      = fs.Bool("json", false, "emit JSON instead of a table")
		selectors   = fs.String("selectors", "", "extra DKIM selectors to probe, comma-separated")
		selectorsIn = fs.String("selectors-from", "", "file of extra DKIM selectors, one per line ('#' comments)")
		noDefault   = fs.Bool("no-default-selectors", false, "probe only the selectors given with --selectors/--selectors-from")
		baseline    = fs.String("baseline", "", "snapshot file to compare against (drift report)")
		snapshotOut = fs.String("snapshot-out", "", "write this run's snapshot to a file (refused if any lookup failed)")
		failOn      = fs.String("fail-on", "", "exit 3 when a finding at or above this severity exists: info, low, medium, high")
		failDrift   = fs.Bool("fail-on-drift", false, "exit 3 when drift against --baseline is found")
		timeout     = fs.Duration("timeout", defaultTimeout, "overall time limit for the run (max 10m)")
		version     = fs.Bool("version", false, "print the version and exit")
	)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: dmarcstep --scope policy.json --domain example.com [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitUsage
	}
	if *version {
		fmt.Fprintln(stdout, "dmarcstep", buildinfo.Version())
		return exitOK
	}
	usage := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "dmarcstep: "+format+"\n", a...)
		return exitUsage
	}
	if *scopePath == "" || *target == "" {
		fs.Usage()
		return exitUsage
	}
	if *timeout <= 0 || *timeout > maxTimeout {
		return usage("--timeout must be between 1ns and %s", maxTimeout)
	}
	var threshold lint.Severity
	if *failOn != "" {
		sev, ok := lint.ParseSeverity(*failOn)
		if !ok {
			return usage("--fail-on must be one of info, low, medium, high")
		}
		threshold = sev
	}
	if *failDrift && *baseline == "" {
		return usage("--fail-on-drift needs --baseline")
	}

	sels, err := selectorList(*selectors, !*noDefault)
	if err != nil {
		return usage("%v", err)
	}
	if *selectorsIn != "" {
		fromFile, err := loadSelectorsFile(*selectorsIn)
		if err != nil {
			return usage("%v", err)
		}
		sels = append(sels, fromFile...)
	}

	// Everything that can fail on input happens before the first DNS query.
	policy, err := scope.LoadPolicy(*scopePath)
	if err != nil {
		return usage("%v", err)
	}
	domain, err := scope.NewValidatedDomain(*target, policy)
	if err != nil {
		return usage("%v", err)
	}
	var base *snapshot.Snapshot
	if *baseline != "" {
		b, err := snapshot.Load(*baseline)
		if err != nil {
			return usage("%v", err)
		}
		if b.Domain != domain.String() {
			return usage("baseline is for %s, not %s", b.Domain, domain)
		}
		base = &b
	}
	res, err := newResolver()
	if err != nil {
		return usage("%v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	r := check.Run(ctx, res, domain, sels)
	r.Snapshot.Taken = time.Now().UTC().Format(time.RFC3339)

	findings := lint.Evaluate(lint.Input{
		Snapshot:             r.Snapshot,
		SPFLookups:           r.SPFLookups,
		SPFLookupsLowerBound: r.SPFLookupsLowerBound,
		SelectorsProbed:      r.SelectorsProbed,
		Failed:               r.Failed,
	})
	rep := Report{
		Domain: domain.String(), Snapshot: r.Snapshot,
		SPFLookups: r.SPFLookups, SPFLookupsLowerBound: r.SPFLookupsLowerBound,
		Findings: findings, Drift: []snapshot.Change{}, Errors: []string{},
	}
	for _, e := range r.Errors {
		rep.Errors = append(rep.Errors, e.Error())
	}
	if base != nil {
		if d := snapshot.Diff(*base, r.Snapshot, r.Failed); d != nil {
			rep.Drift = d
		}
	}

	if *snapshotOut != "" {
		if len(r.Errors) > 0 {
			fmt.Fprintln(stderr, "dmarcstep: not writing --snapshot-out: some lookups failed, and a partial snapshot would poison the next baseline")
		} else if err := r.Snapshot.Write(*snapshotOut); err != nil {
			fmt.Fprintf(stderr, "dmarcstep: writing snapshot: %v\n", err)
			rep.Errors = append(rep.Errors, "snapshot write failed: "+err.Error())
			r.Errors = append(r.Errors, err)
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		printTable(stdout, rep, base != nil)
	}

	code := exitOK
	if len(r.Errors) > 0 {
		code = exitPartial
	}
	if *failOn != "" {
		for _, f := range findings {
			if f.Severity >= threshold {
				code = exitFindings
				break
			}
		}
	}
	if *failDrift && len(rep.Drift) > 0 {
		code = exitFindings
	}
	return code
}

func selectorList(extra string, withDefaults bool) ([]string, error) {
	var out []string
	if withDefaults {
		out = append(out, check.DefaultSelectors...)
	}
	for _, s := range strings.Split(extra, ",") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if !selectorRe.MatchString(s) {
			return nil, fmt.Errorf("invalid DKIM selector %q", s)
		}
		out = append(out, s)
	}
	return out, nil
}

func printTable(w io.Writer, rep Report, hasBaseline bool) {
	fmt.Fprintf(w, "dmarcstep report for %s\n\n", rep.Domain)
	row := func(label string, vals []string) {
		if len(vals) == 0 {
			fmt.Fprintf(w, "%-9s (none)\n", label)
			return
		}
		for i, v := range vals {
			if i > 0 {
				label = ""
			}
			fmt.Fprintf(w, "%-9s %s\n", label, v)
		}
	}
	row("SPF", rep.Snapshot.SPF)
	if rep.SPFLookups > 0 {
		lb := ""
		if rep.SPFLookupsLowerBound {
			lb = "+"
		}
		fmt.Fprintf(w, "%-9s %d%s of 10 DNS lookups used\n", "", rep.SPFLookups, lb)
	}
	row("DMARC", rep.Snapshot.DMARC)
	row("MX", rep.Snapshot.MX)
	row("MTA-STS", rep.Snapshot.MTASTS)
	if len(rep.Snapshot.DKIM) == 0 {
		fmt.Fprintf(w, "%-9s (no probed selector found)\n", "DKIM")
	}
	for _, sel := range sortedKeys(rep.Snapshot.DKIM) {
		fmt.Fprintf(w, "%-9s %s: %s\n", "DKIM", sel, truncate(rep.Snapshot.DKIM[sel][0], 90))
	}

	fmt.Fprintf(w, "\nFINDINGS (%d)\n", len(rep.Findings))
	for _, f := range rep.Findings {
		fmt.Fprintf(w, "[%-6s] %-9s %-12s %s\n", strings.ToUpper(f.Severity.String()), f.ID, f.Record, f.Message)
		if f.Fix != "" {
			fmt.Fprintf(w, "%32s fix: %s\n", "", f.Fix)
		}
	}
	if hasBaseline {
		fmt.Fprintf(w, "\nDRIFT vs baseline (%d changed)\n", len(rep.Drift))
		for _, c := range rep.Drift {
			fmt.Fprintf(w, "  %s\n", c.Record)
			for _, v := range c.Removed {
				fmt.Fprintf(w, "    - %s\n", v)
			}
			for _, v := range c.Added {
				fmt.Fprintf(w, "    + %s\n", v)
			}
		}
	}
	if len(rep.Errors) > 0 {
		fmt.Fprintf(w, "\nERRORS (%d) - results above are incomplete\n", len(rep.Errors))
		for _, e := range rep.Errors {
			fmt.Fprintf(w, "  %s\n", e)
		}
	}
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
