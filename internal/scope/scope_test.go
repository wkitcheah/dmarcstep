package scope

import (
	"errors"
	"testing"
)

func mustPolicy(t *testing.T, js string) Policy {
	t.Helper()
	p, err := ParsePolicy([]byte(js))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	return p
}

func TestParsePolicyFailsClosed(t *testing.T) {
	bad := map[string]string{
		"empty":            ``,
		"not json":         `nope`,
		"empty object":     `{}`,
		"empty allowlist":  `{"allowlist":[]}`,
		"unknown field":    `{"allowlist":["example.com"],"extra":1}`,
		"cidr":             `{"allowlist":["203.0.113.0/24"]}`,
		"bare tld wild":    `{"allowlist":["*.com"]}`,
		"bad char":         `{"allowlist":["exa mple.com"]}`,
		"unicode":          `{"allowlist":["bücher.example"]}`,
		"bad denylist":     `{"allowlist":["example.com"],"denylist":["-x.com"]}`,
		"trailing garbage": `{"allowlist":["example.com"]} {}`,
	}
	for name, js := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := ParsePolicy([]byte(js))
			if !errors.Is(err, ErrPolicy) {
				t.Fatalf("want ErrPolicy, got %v", err)
			}
		})
	}
}

func TestZeroPolicyRejects(t *testing.T) {
	if _, err := NewValidatedDomain("example.com", Policy{}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("want ErrPolicy, got %v", err)
	}
}

func TestNewValidatedDomain(t *testing.T) {
	p := mustPolicy(t, `{"allowlist":["example.com","*.corp.example.org"],"denylist":["bad.corp.example.org","example.com.evil.test"]}`)
	tests := []struct {
		in      string
		want    string
		wantErr error
	}{
		{"example.com", "example.com", nil},
		{"EXAMPLE.COM", "example.com", nil},
		{"example.com.", "example.com", nil},
		{"https://user:pw@Example.com:8443/path?q=1#f", "example.com", nil},
		{"  example.com  ", "example.com", nil},
		{"a.corp.example.org", "a.corp.example.org", nil},
		{"corp.example.org", "", ErrOutOfScope},      // wildcard excludes apex
		{"bad.corp.example.org", "", ErrOutOfScope},  // denylist wins
		{"evil-example.com", "", ErrOutOfScope},      // suffix trick
		{"example.com.evil.test", "", ErrOutOfScope}, // prefix trick / denylisted
		{"notexample.com", "", ErrOutOfScope},
		{"sub.example.com", "", ErrOutOfScope}, // exact rule, not wildcard
		{"203.0.113.5", "", ErrInvalidDomain},
		{"[::1]", "", ErrInvalidDomain},
		{"localhost", "", ErrInvalidDomain},
		{"", "", ErrInvalidDomain},
		{"example..com", "", ErrInvalidDomain},
		{"example.com..", "", ErrInvalidDomain},
		{"bücher.example", "", ErrInvalidDomain},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got, err := NewValidatedDomain(tc.in, p)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("want %v, got %v", tc.wantErr, err)
				}
				if !got.IsZero() {
					t.Fatalf("error path returned non-zero domain %q", got)
				}
				return
			}
			if err != nil || got.String() != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}
