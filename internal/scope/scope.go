// Package scope is dmarcstep's scope guardrail. A ValidatedDomain can only be
// obtained from NewValidatedDomain, which canonicalizes the raw input and
// checks it against an explicit allowlist and denylist (denylist wins).
// The checker accepts only ValidatedDomain, never a raw string.
package scope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"unicode"
)

var (
	// ErrPolicy is wrapped by every policy loading/validation failure (fail closed).
	ErrPolicy = errors.New("invalid scope policy")
	// ErrOutOfScope is returned when a domain is not allowed by the policy.
	ErrOutOfScope = errors.New("domain out of scope")
	// ErrInvalidDomain is returned when raw input cannot be canonicalized.
	ErrInvalidDomain = errors.New("invalid domain")
)

type rule struct {
	domain   string // exact domain, or the suffix without "*." for wildcards
	wildcard bool   // "*.domain": strict subdomains only, not the apex
	raw      string
}

func (r rule) matches(host string) bool {
	if r.wildcard {
		// Require the dot boundary so "evil-example.com" never matches "*.example.com".
		return strings.HasSuffix(host, "."+r.domain)
	}
	return host == r.domain
}

// Policy is a compiled scope policy. The zero value has no rules and rejects everything.
type Policy struct {
	allow []rule
	deny  []rule
}

type policyFile struct {
	Allowlist []string `json:"allowlist"`
	Denylist  []string `json:"denylist"`
}

// LoadPolicy reads and compiles a policy file.
func LoadPolicy(path string) (Policy, error) {
	if strings.TrimSpace(path) == "" {
		return Policy{}, fmt.Errorf("%w: no policy path given", ErrPolicy)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	return ParsePolicy(data)
}

// ParsePolicy compiles policy JSON. Unknown fields, an empty allowlist and
// malformed entries are all errors.
func ParsePolicy(data []byte) (Policy, error) {
	var pf policyFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pf); err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	if dec.More() {
		return Policy{}, fmt.Errorf("%w: trailing data after policy object", ErrPolicy)
	}
	if len(pf.Allowlist) == 0 {
		return Policy{}, fmt.Errorf("%w: allowlist is empty", ErrPolicy)
	}
	var p Policy
	var err error
	if p.allow, err = compile(pf.Allowlist); err != nil {
		return Policy{}, fmt.Errorf("%w: allowlist: %v", ErrPolicy, err)
	}
	if p.deny, err = compile(pf.Denylist); err != nil {
		return Policy{}, fmt.Errorf("%w: denylist: %v", ErrPolicy, err)
	}
	return p, nil
}

func compile(entries []string) ([]rule, error) {
	out := make([]rule, 0, len(entries))
	for _, e := range entries {
		raw := e
		e = strings.ToLower(strings.TrimSpace(e))
		wild := strings.HasPrefix(e, "*.")
		if wild {
			e = e[2:]
		}
		if _, err := netip.ParsePrefix(e); err == nil {
			return nil, fmt.Errorf("%q: IP and CIDR entries are not supported (dmarcstep checks domains)", raw)
		}
		if strings.Contains(e, "://") || strings.ContainsAny(e, "/?#") {
			return nil, fmt.Errorf("%q: entries are domain names, not URLs", raw)
		}
		if err := validateName(e); err != nil {
			return nil, fmt.Errorf("%q: %v", raw, err)
		}
		if wild && !strings.Contains(e, ".") {
			return nil, fmt.Errorf("%q: bare-TLD wildcards are not allowed", raw)
		}
		out = append(out, rule{domain: e, wildcard: wild, raw: raw})
	}
	return out, nil
}

// Canonicalize trims, lowercases and strips scheme, userinfo, path, port and
// one trailing dot. Unicode names must be supplied as punycode.
func Canonicalize(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	if _, err := netip.ParseAddr(s); err == nil {
		return "", fmt.Errorf("%w: IP addresses are not supported", ErrInvalidDomain)
	}
	if err := validateName(s); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidDomain, err)
	}
	if !strings.Contains(s, ".") {
		return "", fmt.Errorf("%w: need a registrable domain, not a bare label", ErrInvalidDomain)
	}
	return s, nil
}

func validateName(s string) error {
	if s == "" {
		return errors.New("empty name")
	}
	if len(s) > 253 {
		return errors.New("name too long")
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return errors.New("empty or oversize label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("label starts or ends with '-'")
		}
		for _, c := range label { // runes, so a non-ASCII character is reported whole
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' {
				continue
			}
			if c > unicode.MaxASCII {
				return fmt.Errorf("invalid character %q (use punycode for unicode names)", c)
			}
			return fmt.Errorf("invalid character %q", c)
		}
	}
	return nil
}

// ValidatedDomain is a canonical domain that passed the scope policy. Its
// field is unexported, so it cannot be built outside this package.
type ValidatedDomain struct{ name string }

// String returns the canonical domain.
func (v ValidatedDomain) String() string { return v.name }

// IsZero reports whether v was not produced by NewValidatedDomain.
func (v ValidatedDomain) IsZero() bool { return v.name == "" }

// NewValidatedDomain canonicalizes raw and enforces the policy: the denylist
// always wins, and anything not explicitly allowed is out of scope.
func NewValidatedDomain(raw string, p Policy) (ValidatedDomain, error) {
	if len(p.allow) == 0 {
		return ValidatedDomain{}, fmt.Errorf("%w: policy has no allowlist", ErrPolicy)
	}
	host, err := Canonicalize(raw)
	if err != nil {
		return ValidatedDomain{}, err
	}
	for _, r := range p.deny {
		if r.matches(host) {
			return ValidatedDomain{}, fmt.Errorf("%w: %s is denylisted", ErrOutOfScope, host)
		}
	}
	for _, r := range p.allow {
		if r.matches(host) {
			return ValidatedDomain{name: host}, nil
		}
	}
	return ValidatedDomain{}, fmt.Errorf("%w: %s is not in the allowlist", ErrOutOfScope, host)
}
