package records

import (
	"strconv"
	"strings"
)

// DMARC is a parsed DMARC record.
type DMARC struct {
	Raw       string
	Tags      map[string]string
	Policy    string // p=, lowercased
	SubPolicy string // sp=, lowercased; empty when absent
	Pct       int    // 100 when absent
	RUA       []string
	RUF       []string
	ADKIM     string
	ASPF      string
	Errors    []string
}

// IsDMARC reports whether raw starts with a v=DMARC1 tag.
func IsDMARC(raw string) bool {
	first, _, _ := strings.Cut(strings.TrimSpace(raw), ";")
	k, v, ok := strings.Cut(first, "=")
	return ok && strings.EqualFold(strings.TrimSpace(k), "v") && strings.EqualFold(strings.TrimSpace(v), "DMARC1")
}

// Strength orders policies: none < quarantine < reject. Unknown returns -1.
func Strength(p string) int {
	switch p {
	case "none":
		return 0
	case "quarantine":
		return 1
	case "reject":
		return 2
	}
	return -1
}

// ParseDMARC parses a record.
func ParseDMARC(raw string) DMARC {
	d := DMARC{Raw: raw, Tags: map[string]string{}, Pct: 100}
	if !IsDMARC(raw) {
		d.Errors = append(d.Errors, "not a DMARC record (v=DMARC1 must be the first tag)")
		return d
	}
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			d.Errors = append(d.Errors, "malformed tag "+quote(part))
			continue
		}
		d.Tags[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	d.Policy = strings.ToLower(d.Tags["p"])
	d.SubPolicy = strings.ToLower(d.Tags["sp"])
	d.ADKIM = strings.ToLower(d.Tags["adkim"])
	d.ASPF = strings.ToLower(d.Tags["aspf"])
	d.RUA = splitList(d.Tags["rua"])
	d.RUF = splitList(d.Tags["ruf"])
	if Strength(d.Policy) < 0 {
		if d.Policy == "" {
			d.Errors = append(d.Errors, "missing required p= tag")
		} else {
			d.Errors = append(d.Errors, "invalid p= value "+quote(d.Policy))
		}
	}
	if d.SubPolicy != "" && Strength(d.SubPolicy) < 0 {
		d.Errors = append(d.Errors, "invalid sp= value "+quote(d.SubPolicy))
	}
	if v, ok := d.Tags["pct"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 100 {
			d.Errors = append(d.Errors, "invalid pct= value "+quote(v))
		} else {
			d.Pct = n
		}
	}
	return d
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
