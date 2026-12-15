package scope

import (
	"strings"
	"testing"
)

func TestInvalidCharacterMessages(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    []string // all must appear
		notWant []string // none may appear
	}{
		{"non-ASCII is shown whole, with the punycode hint", "bücher.example",
			[]string{`invalid character 'ü'`, "use punycode"}, []string{"Ã"}},
		{"CJK character", "例え.example",
			[]string{`invalid character '例'`, "use punycode"}, nil},
		{"space gets no punycode hint", "exa mple.com",
			[]string{`invalid character ' '`}, []string{"punycode"}},
		{"underscore gets no punycode hint", "a_b.example.com",
			[]string{`invalid character '_'`}, []string{"punycode"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Canonicalize(tc.raw)
			if err == nil {
				t.Fatal("accepted")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("%q missing %q", err, w)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(err.Error(), w) {
					t.Errorf("%q must not contain %q", err, w)
				}
			}
		})
	}
}

func TestURLStyleAllowlistEntriesGetAClearMessage(t *testing.T) {
	for _, entry := range []string{"https://example.com", "example.com/path", "example.com?x=1", "example.com#top"} {
		_, err := ParsePolicy([]byte(`{"allowlist":["` + entry + `"]}`))
		if err == nil || !strings.Contains(err.Error(), "entries are domain names, not URLs") {
			t.Errorf("%q: got %v", entry, err)
		}
		if err != nil && strings.Contains(err.Error(), "punycode") {
			t.Errorf("%q: misleading punycode hint in %v", entry, err)
		}
	}
	// A port is not a URL path; it keeps the plain invalid-character message.
	if _, err := ParsePolicy([]byte(`{"allowlist":["example.com:443"]}`)); err == nil || !strings.Contains(err.Error(), `invalid character ':'`) {
		t.Errorf("port entry: got %v", err)
	}
	// Valid entries are untouched, and CIDR entries keep their own message.
	if _, err := ParsePolicy([]byte(`{"allowlist":["example.com","*.example.com"]}`)); err != nil {
		t.Errorf("valid policy rejected: %v", err)
	}
	if _, err := ParsePolicy([]byte(`{"allowlist":["203.0.113.0/24"]}`)); err == nil || !strings.Contains(err.Error(), "IP and CIDR entries are not supported") {
		t.Errorf("CIDR entry: got %v", err)
	}
}
