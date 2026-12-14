package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// maxSelectorsFileBytes bounds the file read; a selector list is tiny.
	maxSelectorsFileBytes = 64 << 10
	// maxFileSelectors bounds the DNS queries a list can cause (one TXT
	// lookup per selector).
	maxFileSelectors = 500
)

// loadSelectorsFile reads DKIM selectors from a local file: one per line,
// blank lines ignored, '#' starts a comment (whole line or trailing). Every
// selector is validated here, before any DNS query. The file is local input
// only; nothing in it is ever used as a host to contact.
func loadSelectorsFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("selectors file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSelectorsFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("selectors file: %w", err)
	}
	if len(data) > maxSelectorsFileBytes {
		return nil, fmt.Errorf("selectors file %s exceeds %d bytes", path, maxSelectorsFileBytes)
	}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		s := strings.ToLower(strings.TrimSpace(line))
		if s == "" {
			continue
		}
		if !selectorRe.MatchString(s) {
			return nil, fmt.Errorf("selectors file %s line %d: invalid DKIM selector %q", path, n, s)
		}
		out = append(out, s)
		if len(out) > maxFileSelectors {
			return nil, fmt.Errorf("selectors file %s has more than %d selectors", path, maxFileSelectors)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("selectors file: %w", err)
	}
	return out, nil
}
