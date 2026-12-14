package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/wkitcheah/dmarcstep/internal/advise"
	"github.com/wkitcheah/dmarcstep/internal/dns"
	"github.com/wkitcheah/dmarcstep/internal/records"
	"github.com/wkitcheah/dmarcstep/internal/rua"
	"github.com/wkitcheah/dmarcstep/internal/scope"
)

// adviseNow is replaced in tests.
var adviseNow = time.Now

// AdviseReport is the JSON output of `dmarcstep advise`.
type AdviseReport struct {
	Verdict  advise.Verdict `json:"verdict"`
	Evidence rua.Aggregate  `json:"evidence"`
	Errors   []string       `json:"errors"`
}

// runAdvise implements `dmarcstep advise [flags] REPORT_FILE_OR_DIR...`.
// Exit codes: 0 analysis completed; 1 partial failure (unreadable report
// files or a failed lookup); 2 usage, policy or scope error (nothing is
// queried); 3 with --fail-unless-ready when the verdict is not ready/done.
func runAdvise(args []string, stdout, stderr io.Writer, newResolver func() (dns.Resolver, error)) int {
	fs := flag.NewFlagSet("dmarcstep advise", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		scopePath   = fs.String("scope", "", "path to the scope policy JSON (required)")
		target      = fs.String("domain", "", "domain to advise on (required)")
		asJSON      = fs.Bool("json", false, "emit JSON instead of text")
		minDays     = fs.Float64("min-days", advise.DefaultThresholds().MinDays, "days of report coverage required")
		minMessages = fs.Int64("min-messages", advise.DefaultThresholds().MinMessages, "messages required")
		maxAge      = fs.Int("max-age-days", 45, "ignore reports that ended longer ago than this (0 = no limit)")
		failUnless  = fs.Bool("fail-unless-ready", false, "exit 3 unless the verdict is ready or done")
		timeout     = fs.Duration("timeout", time.Minute, "time limit for the DNS lookup (max 10m)")
	)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: dmarcstep advise --scope policy.json --domain example.com [flags] REPORT_FILE_OR_DIR...")
		fmt.Fprintln(stderr, "Reports may be .xml, .xml.gz or .zip files, or directories of them. Flags must come before the paths.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitUsage
	}
	usage := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "dmarcstep advise: "+format+"\n", a...)
		return exitUsage
	}
	paths := fs.Args()
	if *scopePath == "" || *target == "" || len(paths) == 0 {
		fs.Usage()
		return exitUsage
	}
	if *timeout <= 0 || *timeout > maxTimeout {
		return usage("--timeout must be between 1ns and %s", maxTimeout)
	}
	if *minDays < 0 || *minMessages < 0 || *maxAge < 0 {
		return usage("--min-days, --min-messages and --max-age-days must not be negative")
	}

	// All local validation and file reading happens before the first DNS query.
	policy, err := scope.LoadPolicy(*scopePath)
	if err != nil {
		return usage("%v", err)
	}
	domain, err := scope.NewValidatedDomain(*target, policy)
	if err != nil {
		return usage("%v", err)
	}
	reports, loadErrs := rua.LoadPaths(paths)
	now := adviseNow()
	agg := rua.Summarize(reports, rua.Options{Domain: domain.String(), Now: now, MaxAgeDays: *maxAge})
	var errTexts []string
	for _, e := range loadErrs {
		errTexts = append(errTexts, e.Error())
	}

	res, err := newResolver()
	if err != nil {
		return usage("%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	txts, lookupErr := res.Lookup(ctx, "_dmarc."+domain.String(), "TXT")
	if lookupErr != nil {
		// A failed lookup must not be reported as "no DMARC record".
		fmt.Fprintf(stderr, "dmarcstep advise: cannot read the live DMARC record: %v\n", lookupErr)
		return exitPartial
	}
	var dmarcRecs []string
	for _, t := range txts {
		if records.IsDMARC(t) {
			dmarcRecs = append(dmarcRecs, t)
		}
	}

	var verdict advise.Verdict
	switch len(dmarcRecs) {
	case 1:
		verdict = advise.Evaluate(records.ParseDMARC(dmarcRecs[0]), domain.String(), agg, now, advise.Thresholds{
			MinDays: *minDays, MinMessages: *minMessages,
			MaxStaleDays:        advise.DefaultThresholds().MaxStaleDays,
			MinSenderShare:      advise.DefaultThresholds().MinSenderShare,
			MaxUnknownFailShare: advise.DefaultThresholds().MaxUnknownFailShare,
		})
	case 0:
		verdict = advise.Verdict{Status: advise.StatusNoPolicy, Domain: domain.String(), Reasons: []string{
			fmt.Sprintf("No DMARC record is published. Publish TXT at _dmarc.%s: \"v=DMARC1; p=none; rua=mailto:<a mailbox you read>\", collect reports, then run advise again.", domain)},
			Warnings: []string{}, Blockers: []advise.Issue{}, Review: []advise.Issue{}}
	default:
		verdict = advise.Verdict{Status: advise.StatusNoPolicy, Domain: domain.String(), Reasons: []string{
			fmt.Sprintf("%d DMARC records are published; receivers ignore DMARC when there is more than one. Keep a single record.", len(dmarcRecs))},
			Warnings: []string{}, Blockers: []advise.Issue{}, Review: []advise.Issue{}}
	}

	rep := AdviseReport{Verdict: verdict, Evidence: agg, Errors: append([]string{}, errTexts...)}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		printAdvise(stdout, rep)
	}

	code := exitOK
	if len(loadErrs) > 0 {
		code = exitPartial
	}
	if *failUnless && verdict.Status != advise.StatusReady && verdict.Status != advise.StatusDone {
		code = exitFindings
	}
	return code
}

func printAdvise(w io.Writer, rep AdviseReport) {
	v, e := rep.Verdict, rep.Evidence
	fmt.Fprintf(w, "dmarcstep advise for %s\n\n", v.Domain)
	if v.Current != "" {
		fmt.Fprintf(w, "%-10s %s\n", "Current", v.Current)
	}
	pct := 0.0
	if e.Total > 0 {
		pct = float64(e.Pass) / float64(e.Total) * 100
	}
	fmt.Fprintf(w, "%-10s %d reports from %d reporter(s), %.1f days covered, %d messages, %.1f%% pass DMARC\n",
		"Evidence", e.Reports, len(e.Reporters), e.DaysCovered, e.Total, pct)
	if s := e.Skipped; s.WrongDomain+s.TooOld+s.Duplicate > 0 {
		fmt.Fprintf(w, "%-10s skipped %d other-domain, %d too-old, %d duplicate report(s)\n", "", s.WrongDomain, s.TooOld, s.Duplicate)
	}
	fmt.Fprintf(w, "\nVERDICT: %s\n", strings.ToUpper(strings.ReplaceAll(string(v.Status), "-", " ")))
	for _, r := range v.Reasons {
		fmt.Fprintf(w, "  %s\n", r)
	}
	for _, x := range v.Warnings {
		fmt.Fprintf(w, "  warning: %s\n", x)
	}
	issues := func(title string, list []advise.Issue) {
		if len(list) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s\n", title)
		for _, i := range list {
			fmt.Fprintf(w, "  %s (%s)  %d failing messages, %.1f%% of all mail\n", i.Identity, i.Kind, i.Messages, i.Share*100)
			fmt.Fprintf(w, "    %s\n", i.Problem)
			if len(i.IPs) > 0 {
				fmt.Fprintf(w, "    seen from: %s\n", strings.Join(i.IPs, ", "))
			}
			if i.Fix != "" {
				fmt.Fprintf(w, "    fix: %s\n", i.Fix)
			}
		}
	}
	issues("BLOCKERS - authenticating senders that fail alignment", v.Blockers)
	issues("REVIEW - top unauthenticated failing sources", v.Review)
	if v.Next != nil {
		fmt.Fprintf(w, "\nNEXT STEP: %s\n  Publish TXT at %s:\n    %s\n", v.Next.Summary, v.Next.Host, v.Next.Record)
		fmt.Fprintln(w, "  Then collect at least 7 days of new reports before running advise again.")
	}
	if len(rep.Errors) > 0 {
		fmt.Fprintf(w, "\nERRORS (%d) - some report files could not be read\n", len(rep.Errors))
		for _, x := range rep.Errors {
			fmt.Fprintf(w, "  %s\n", x)
		}
	}
}
