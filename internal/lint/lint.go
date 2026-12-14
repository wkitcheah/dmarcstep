// Package lint evaluates a snapshot against email-authentication best
// practice and returns findings, each with a concrete fix where one exists.
package lint

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/wkitcheah/dmarcstep/internal/records"
	"github.com/wkitcheah/dmarcstep/internal/snapshot"
)

// Severity ranks a finding.
type Severity int

// Severities, lowest to highest.
const (
	Info Severity = iota
	Low
	Medium
	High
)

var severityNames = [...]string{"info", "low", "medium", "high"}

func (s Severity) String() string { return severityNames[s] }

// MarshalJSON renders the severity as its name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// ParseSeverity converts a name such as "high" to a Severity.
func ParseSeverity(name string) (Severity, bool) {
	for i, n := range severityNames {
		if strings.EqualFold(name, n) {
			return Severity(i), true
		}
	}
	return 0, false
}

// Finding is one problem or observation.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Record   string   `json:"record"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix,omitempty"`
}

// Input is everything Evaluate needs.
type Input struct {
	Snapshot             snapshot.Snapshot
	SPFLookups           int  // DNS-lookup terms in the SPF chain
	SPFLookupsLowerBound bool // the count stopped early: the true number is at least SPFLookups
	SelectorsProbed      int
	// Failed holds record keys (spf, dmarc, mx, mta-sts, dkim:<sel>) whose
	// lookup failed this run. "Missing" findings are suppressed for them.
	Failed map[string]bool
}

// Evaluate returns findings sorted by severity (highest first), then ID.
func Evaluate(in Input) []Finding {
	var out []Finding
	out = append(out, spf(in)...)
	out = append(out, dmarc(in)...)
	out = append(out, dkim(in)...)
	if len(in.Snapshot.MTASTS) == 0 && !in.Failed["mta-sts"] {
		out = append(out, Finding{ID: "MTASTS001", Severity: Info, Record: "mta-sts",
			Message: "No MTA-STS policy published; inbound mail to this domain can be downgraded to plaintext in transit."})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].ID < out[j].ID
	})
	if out == nil {
		out = []Finding{}
	}
	return out
}

func spf(in Input) []Finding {
	var out []Finding
	recs := in.Snapshot.SPF
	if len(recs) == 0 {
		if !in.Failed["spf"] {
			out = append(out, Finding{ID: "SPF001", Severity: Medium, Record: "spf",
				Message: "No SPF record published.",
				Fix:     `Publish a TXT record at the domain apex listing your senders, e.g. "v=spf1 include:<your-mail-provider> ~all". A domain that sends no mail should publish "v=spf1 -all".`})
		}
		return out
	}
	if len(recs) > 1 {
		out = append(out, Finding{ID: "SPF002", Severity: High, Record: "spf",
			Message: fmt.Sprintf("%d SPF records published; receivers treat this as a permanent error and SPF fails for every message.", len(recs)),
			Fix:     "Merge them into a single v=spf1 record and delete the others."})
	}
	s := records.ParseSPF(recs[0])
	for _, e := range s.Errors {
		out = append(out, Finding{ID: "SPF007", Severity: Medium, Record: "spf", Message: "SPF syntax problem: " + e + "."})
	}
	switch {
	case s.All == "+all":
		out = append(out, Finding{ID: "SPF003", Severity: High, Record: "spf",
			Message: `"+all" authorizes every server on the internet to send as this domain.`,
			Fix:     `Replace with "~all" now and "-all" once every sender is listed.`})
	case s.All == "?all":
		out = append(out, Finding{ID: "SPF003", Severity: Medium, Record: "spf",
			Message: `"?all" is neutral: SPF gives receivers no signal.`,
			Fix:     `Use "~all" (or "-all" once every sender is listed).`})
	case s.All == "" && s.Redirect == "":
		out = append(out, Finding{ID: "SPF003", Severity: Medium, Record: "spf",
			Message: "No terminal all mechanism or redirect; unlisted senders get a neutral result.",
			Fix:     `End the record with "~all" (or "-all").`})
	case s.All == "~all":
		out = append(out, Finding{ID: "SPF004", Severity: Info, Record: "spf",
			Message: `"~all" (softfail) is acceptable while DMARC enforces; "-all" is stricter once your sender inventory is complete.`})
	}
	if s.Has("ptr") {
		out = append(out, Finding{ID: "SPF006", Severity: Medium, Record: "spf",
			Message: `The "ptr" mechanism is deprecated (RFC 7208), slow and unreliable.`,
			Fix:     "Replace it with explicit ip4:/ip6: or include: entries."})
	}
	if in.SPFLookups > 0 {
		count := fmt.Sprint(in.SPFLookups)
		if in.SPFLookupsLowerBound {
			count = "more than 10"
		}
		switch {
		case in.SPFLookups > 10:
			out = append(out, Finding{ID: "SPF005", Severity: High, Record: "spf",
				Message: fmt.Sprintf("SPF needs %s DNS lookups; the limit is 10, so SPF returns a permanent error.", count),
				Fix:     "Remove unused include: entries, or replace rarely-changing includes with ip4:/ip6: ranges (SPF flattening)."})
		case in.SPFLookups >= 8:
			out = append(out, Finding{ID: "SPF005", Severity: Medium, Record: "spf",
				Message: fmt.Sprintf("SPF uses %d of 10 allowed DNS lookups; adding one more marketing or CRM sender can break it.", in.SPFLookups),
				Fix:     "Remove unused include: entries now, before the next sender is added."})
		}
	}
	return out
}

func dmarc(in Input) []Finding {
	var out []Finding
	recs := in.Snapshot.DMARC
	domain := in.Snapshot.Domain
	if len(recs) == 0 {
		if !in.Failed["dmarc"] {
			out = append(out, Finding{ID: "DMARC001", Severity: High, Record: "dmarc",
				Message: "No DMARC record published; anyone can spoof this domain and receivers have no policy to apply.",
				Fix:     fmt.Sprintf(`Publish TXT at _dmarc.%s: "v=DMARC1; p=none; rua=mailto:<a mailbox you read>". Start at p=none to collect reports; do not enforce yet.`, domain)})
		}
		return out
	}
	if len(recs) > 1 {
		out = append(out, Finding{ID: "DMARC002", Severity: High, Record: "dmarc",
			Message: fmt.Sprintf("%d DMARC records published; receivers ignore DMARC entirely when there is more than one.", len(recs)),
			Fix:     "Keep a single v=DMARC1 record."})
	}
	d := records.ParseDMARC(recs[0])
	for _, e := range d.Errors {
		out = append(out, Finding{ID: "DMARC007", Severity: Medium, Record: "dmarc", Message: "DMARC syntax problem: " + e + "."})
	}
	switch {
	case d.Policy == "none" && len(d.RUA) == 0:
		out = append(out, Finding{ID: "DMARC004", Severity: High, Record: "dmarc",
			Message: "p=none with no rua= address: monitor mode that collects nothing, so you can never tell when enforcing is safe.",
			Fix:     fmt.Sprintf(`Add rua=mailto:<a mailbox you read> to the record at _dmarc.%s.`, domain)})
		fallthrough
	case d.Policy == "none":
		out = append(out, Finding{ID: "DMARC003", Severity: Medium, Record: "dmarc",
			Message: "p=none does not stop spoofed mail. It is the right starting point, not a destination.",
			Fix:     "Review aggregate (rua) reports until every legitimate sender passes, then move to p=quarantine."})
	case records.Strength(d.Policy) > 0 && len(d.RUA) == 0:
		out = append(out, Finding{ID: "DMARC004", Severity: Medium, Record: "dmarc",
			Message: "Enforcing policy but no rua= address: you will not see legitimate mail being rejected.",
			Fix:     "Add rua=mailto:<a mailbox you read>."})
	}
	if records.Strength(d.Policy) > 0 && d.Pct < 100 {
		out = append(out, Finding{ID: "DMARC005", Severity: Low, Record: "dmarc",
			Message: fmt.Sprintf("Policy applies to only %d%% of mail (pct=%d).", d.Pct, d.Pct),
			Fix:     "Raise pct to 100 once reports stay clean."})
	}
	if sp, p := records.Strength(d.SubPolicy), records.Strength(d.Policy); d.SubPolicy != "" && sp >= 0 && p >= 0 && sp < p {
		out = append(out, Finding{ID: "DMARC006", Severity: Medium, Record: "dmarc",
			Message: fmt.Sprintf("Subdomain policy sp=%s is weaker than p=%s; attackers can spoof non-existent subdomains.", d.SubPolicy, d.Policy),
			Fix:     "Remove sp= or set it at least as strict as p=."})
	}
	for _, r := range d.RUA {
		if !strings.HasPrefix(strings.ToLower(r), "mailto:") {
			out = append(out, Finding{ID: "DMARC008", Severity: Low, Record: "dmarc",
				Message: fmt.Sprintf("rua= entry %q is not a mailto: URI; receivers will ignore it.", r)})
		}
	}
	return out
}

func dkim(in Input) []Finding {
	var out []Finding
	sels := make([]string, 0, len(in.Snapshot.DKIM))
	for s := range in.Snapshot.DKIM {
		sels = append(sels, s)
	}
	sort.Strings(sels)
	if len(sels) == 0 {
		anyFailed := false
		for k := range in.Failed {
			if strings.HasPrefix(k, "dkim:") {
				anyFailed = true
			}
		}
		if !anyFailed && in.SelectorsProbed > 0 {
			out = append(out, Finding{ID: "DKIM001", Severity: Info, Record: "dkim",
				Message: fmt.Sprintf("None of the %d probed selectors exist. DKIM selectors cannot be listed from DNS, so this is not proof of absence.", in.SelectorsProbed),
				Fix:     "Find your mail provider's selector name and pass it with --selectors."})
		}
		return out
	}
	for _, sel := range sels {
		recs := in.Snapshot.DKIM[sel]
		if len(recs) == 0 {
			continue
		}
		key := "dkim:" + sel
		d := records.ParseDKIM(recs[0])
		for _, e := range d.Errors {
			out = append(out, Finding{ID: "DKIM005", Severity: Medium, Record: key, Message: "DKIM key problem: " + e + "."})
		}
		switch {
		case d.Revoked:
			out = append(out, Finding{ID: "DKIM003", Severity: Info, Record: key, Message: "Key is revoked (empty p=); mail signed with this selector will fail DKIM."})
		case d.KeyType == "rsa" && d.Bits > 0 && d.Bits < 1024:
			out = append(out, Finding{ID: "DKIM002", Severity: High, Record: key,
				Message: fmt.Sprintf("RSA key is only %d bits and can be factored.", d.Bits), Fix: "Rotate to a 2048-bit key."})
		case d.KeyType == "rsa" && d.Bits > 0 && d.Bits < 2048:
			out = append(out, Finding{ID: "DKIM002", Severity: Medium, Record: key,
				Message: fmt.Sprintf("RSA key is %d bits; 2048 is the current recommendation.", d.Bits), Fix: "Rotate to a 2048-bit key."})
		}
		if d.TestMode {
			out = append(out, Finding{ID: "DKIM004", Severity: Low, Record: key,
				Message: "Key is in test mode (t=y); some receivers ignore signatures from it.", Fix: "Remove t=y once signing is verified."})
		}
	}
	return out
}
