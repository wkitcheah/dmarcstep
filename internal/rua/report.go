// Package rua reads DMARC aggregate (rua) reports from files on disk and
// summarizes them. It is fully offline: it never touches the network and
// never writes anything. Input is treated as hostile: sizes are capped,
// DOCTYPE/entity declarations are rejected, and archive member names are never
// used as file paths.
package rua

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// maxRangeDays rejects reports claiming an absurd coverage window, which
// would otherwise let one forged file satisfy the "enough days of data" check.
const maxRangeDays = 31

// Report is one parsed aggregate report.
type Report struct {
	Org       string
	ID        string
	Begin     time.Time
	End       time.Time
	Domain    string // policy_published domain, lowercased
	Published Policy
	Records   []Record
}

// Policy is the DMARC policy the receiver says it applied.
type Policy struct {
	P     string `json:"p"`
	SP    string `json:"sp"`
	ADKIM string `json:"adkim"`
	ASPF  string `json:"aspf"`
	Pct   int    `json:"pct"` // 100 when absent
}

// Record is one row: messages from one source IP with one evaluation result.
type Record struct {
	SourceIP    string
	Count       int64
	Disposition string // none, quarantine, reject
	DKIMAligned bool   // policy_evaluated/dkim == pass (aligned pass)
	SPFAligned  bool   // policy_evaluated/spf == pass (aligned pass)
	HeaderFrom  string
	DKIM        []Auth // raw DKIM results, aligned or not
	SPF         []Auth // raw SPF results, aligned or not
}

// Auth is one raw authentication result.
type Auth struct {
	Domain   string
	Selector string
	Result   string
}

// Pass reports whether the record passed DMARC (either mechanism aligned).
func (r Record) Pass() bool { return r.DKIMAligned || r.SPFAligned }

type xmlFeedback struct {
	Meta struct {
		Org   string `xml:"org_name"`
		ID    string `xml:"report_id"`
		Range struct {
			Begin int64 `xml:"begin"`
			End   int64 `xml:"end"`
		} `xml:"date_range"`
	} `xml:"report_metadata"`
	Policy struct {
		Domain string `xml:"domain"`
		ADKIM  string `xml:"adkim"`
		ASPF   string `xml:"aspf"`
		P      string `xml:"p"`
		SP     string `xml:"sp"`
		Pct    string `xml:"pct"`
	} `xml:"policy_published"`
	Records []struct {
		Row struct {
			SourceIP string `xml:"source_ip"`
			Count    int64  `xml:"count"`
			Eval     struct {
				Disposition string `xml:"disposition"`
				DKIM        string `xml:"dkim"`
				SPF         string `xml:"spf"`
			} `xml:"policy_evaluated"`
		} `xml:"row"`
		Identifiers struct {
			HeaderFrom string `xml:"header_from"`
		} `xml:"identifiers"`
		Auth struct {
			DKIM []xmlAuth `xml:"dkim"`
			SPF  []xmlAuth `xml:"spf"`
		} `xml:"auth_results"`
	} `xml:"record"`
}

type xmlAuth struct {
	Domain   string `xml:"domain"`
	Selector string `xml:"selector"`
	Result   string `xml:"result"`
}

// parseXML parses one report document. A DOCTYPE or entity declaration is an
// error: legitimate reporters never send one.
func parseXML(data []byte) (Report, error) {
	dec := xml.NewDecoder(bytesReader(data))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return Report{}, errors.New("no <feedback> element")
		}
		if err != nil {
			return Report{}, fmt.Errorf("invalid XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return Report{}, errors.New("DOCTYPE/entity declarations are not allowed in reports")
		case xml.StartElement:
			if t.Name.Local != "feedback" {
				return Report{}, fmt.Errorf("root element is <%s>, want <feedback>", t.Name.Local)
			}
			var fb xmlFeedback
			if err := dec.DecodeElement(&fb, &t); err != nil {
				return Report{}, fmt.Errorf("invalid report: %w", err)
			}
			return convert(fb)
		}
	}
}

func convert(fb xmlFeedback) (Report, error) {
	r := Report{
		Org:    strings.TrimSpace(fb.Meta.Org),
		ID:     strings.TrimSpace(fb.Meta.ID),
		Domain: strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fb.Policy.Domain)), "."),
		Published: Policy{
			P:     strings.ToLower(strings.TrimSpace(fb.Policy.P)),
			SP:    strings.ToLower(strings.TrimSpace(fb.Policy.SP)),
			ADKIM: strings.ToLower(strings.TrimSpace(fb.Policy.ADKIM)),
			ASPF:  strings.ToLower(strings.TrimSpace(fb.Policy.ASPF)),
			Pct:   100,
		},
	}
	if n, err := strconv.Atoi(strings.TrimSpace(fb.Policy.Pct)); err == nil && n >= 0 && n <= 100 {
		r.Published.Pct = n
	}
	if r.Domain == "" {
		return Report{}, errors.New("missing policy_published/domain")
	}
	b, e := fb.Meta.Range.Begin, fb.Meta.Range.End
	if b <= 0 || e < b {
		return Report{}, errors.New("missing or invalid date_range")
	}
	if time.Duration(e-b)*time.Second > maxRangeDays*24*time.Hour {
		return Report{}, fmt.Errorf("date_range longer than %d days", maxRangeDays)
	}
	r.Begin, r.End = time.Unix(b, 0).UTC(), time.Unix(e, 0).UTC()
	if r.ID == "" {
		r.ID = fmt.Sprintf("%d-%d", b, e)
	}
	for _, x := range fb.Records {
		if x.Row.Count < 0 || x.Row.Count > 1_000_000_000 {
			return Report{}, fmt.Errorf("record count %d out of range", x.Row.Count)
		}
		ip := strings.TrimSpace(x.Row.SourceIP)
		if a, err := netip.ParseAddr(ip); err == nil {
			ip = a.Unmap().String()
		} else {
			ip = "unknown"
		}
		rec := Record{
			SourceIP:    ip,
			Count:       x.Row.Count,
			Disposition: strings.ToLower(strings.TrimSpace(x.Row.Eval.Disposition)),
			DKIMAligned: strings.EqualFold(strings.TrimSpace(x.Row.Eval.DKIM), "pass"),
			SPFAligned:  strings.EqualFold(strings.TrimSpace(x.Row.Eval.SPF), "pass"),
			HeaderFrom:  strings.ToLower(strings.TrimSpace(x.Identifiers.HeaderFrom)),
		}
		for _, a := range x.Auth.DKIM {
			rec.DKIM = append(rec.DKIM, normAuth(a))
		}
		for _, a := range x.Auth.SPF {
			rec.SPF = append(rec.SPF, normAuth(a))
		}
		r.Records = append(r.Records, rec)
	}
	return r, nil
}

func normAuth(a xmlAuth) Auth {
	return Auth{
		Domain:   strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Domain)), "."),
		Selector: strings.ToLower(strings.TrimSpace(a.Selector)),
		Result:   strings.ToLower(strings.TrimSpace(a.Result)),
	}
}
