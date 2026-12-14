// Package records parses SPF, DMARC and DKIM TXT records. Parsers never
// fail outright: problems are collected in Errors so lint can report them.
package records

import "strings"

// Mechanism is one SPF term such as "-all" or "include:_spf.example.net".
type Mechanism struct {
	Qualifier byte // '+', '-', '~' or '?'
	Name      string
	Value     string
}

// SPF is a parsed SPF record.
type SPF struct {
	Raw        string
	Mechanisms []Mechanism
	All        string // e.g. "-all", "~all", "+all"; empty when absent
	Redirect   string
	Errors     []string
}

// IsSPF reports whether raw is an SPF record (v=spf1 followed by space or end).
func IsSPF(raw string) bool {
	f := strings.Fields(raw)
	return len(f) > 0 && strings.EqualFold(f[0], "v=spf1")
}

var knownMechanisms = map[string]bool{
	"all": true, "include": true, "a": true, "mx": true, "ptr": true,
	"ip4": true, "ip6": true, "exists": true,
}

// ParseSPF parses a record. Unknown mechanisms are reported (RFC 7208 treats them as permerror).
func ParseSPF(raw string) SPF {
	s := SPF{Raw: raw}
	fields := strings.Fields(raw)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "v=spf1") {
		s.Errors = append(s.Errors, "not an SPF record")
		return s
	}
	for _, f := range fields[1:] {
		if i := strings.IndexByte(f, '='); i > 0 && !strings.ContainsAny(f[:i], ":/") {
			if strings.EqualFold(f[:i], "redirect") {
				s.Redirect = strings.ToLower(f[i+1:])
			}
			continue // exp= and unknown modifiers are ignorable
		}
		q := byte('+')
		if strings.IndexByte("+-~?", f[0]) >= 0 {
			q, f = f[0], f[1:]
		}
		name, val := f, ""
		if i := strings.IndexAny(f, ":/"); i >= 0 {
			name = f[:i]
			if f[i] == ':' {
				val = f[i+1:]
			}
		}
		name = strings.ToLower(name)
		if !knownMechanisms[name] {
			s.Errors = append(s.Errors, "unknown mechanism "+quote(f))
			continue
		}
		if (name == "include" || name == "exists") && val == "" {
			s.Errors = append(s.Errors, name+" needs a domain")
			continue
		}
		if name == "all" {
			s.All = string(q) + "all"
		}
		s.Mechanisms = append(s.Mechanisms, Mechanism{Qualifier: q, Name: name, Value: strings.ToLower(val)})
	}
	return s
}

// LookupTerms counts the terms that cost a DNS lookup under RFC 7208 §4.6.4
// (include, a, mx, ptr, exists, redirect), not counting nested records.
func (s SPF) LookupTerms() int {
	n := 0
	for _, m := range s.Mechanisms {
		switch m.Name {
		case "include", "a", "mx", "ptr", "exists":
			n++
		}
	}
	if s.Redirect != "" {
		n++
	}
	return n
}

// Has reports whether the record uses the named mechanism.
func (s SPF) Has(name string) bool {
	for _, m := range s.Mechanisms {
		if m.Name == name {
			return true
		}
	}
	return false
}

func quote(s string) string { return `"` + s + `"` }
