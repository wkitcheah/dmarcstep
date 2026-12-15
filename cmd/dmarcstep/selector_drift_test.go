package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Changing which DKIM selectors are probed between the baseline and a later
// run must not look like DNS drift, in either direction.
func TestChangingSelectorSetIsNotDrift(t *testing.T) {
	run := func(h *harness, extra ...string) (int, string) {
		args := append([]string{"--scope", h.scope, "--domain", "example.com"}, extra...)
		code, out, _ := h.run(args...)
		return code, out
	}

	t.Run("baseline had an extra selector, later run does not", func(t *testing.T) {
		h := newHarness(t)
		h.res.Records["TXT acme._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p="}
		snap := filepath.Join(h.dir, "b.json")
		if code, _ := run(h, "--selectors", "acme", "--snapshot-out", snap); code != 0 {
			t.Fatalf("baseline exit %d", code)
		}
		code, out := run(h, "--baseline", snap, "--fail-on-drift")
		if code != 0 || !strings.Contains(out, "DRIFT vs baseline (0 changed)") {
			t.Fatalf("selector set change reported as drift: exit %d\n%s", code, out)
		}
	})

	t.Run("later run adds a selector the baseline did not probe", func(t *testing.T) {
		h := newHarness(t)
		h.res.Records["TXT acme._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p="}
		snap := filepath.Join(h.dir, "b.json")
		if code, _ := run(h, "--snapshot-out", snap); code != 0 {
			t.Fatalf("baseline exit %d", code)
		}
		code, out := run(h, "--selectors", "acme", "--baseline", snap, "--fail-on-drift")
		if code != 0 || !strings.Contains(out, "DRIFT vs baseline (0 changed)") {
			t.Fatalf("newly probed selector reported as drift: exit %d\n%s", code, out)
		}
	})

	t.Run("a probed selector that really changes is still drift", func(t *testing.T) {
		h := newHarness(t)
		h.res.Records["TXT acme._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=AAAA"}
		snap := filepath.Join(h.dir, "b.json")
		if code, _ := run(h, "--selectors", "acme", "--snapshot-out", snap); code != 0 {
			t.Fatalf("baseline exit %d", code)
		}
		delete(h.res.Records, "TXT acme._domainkey.example.com")
		code, out := run(h, "--selectors", "acme", "--baseline", snap, "--fail-on-drift")
		if code != 3 || !strings.Contains(out, "dkim:acme") {
			t.Fatalf("real removal not reported: exit %d\n%s", code, out)
		}
	})
}
