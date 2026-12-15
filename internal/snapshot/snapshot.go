// Package snapshot holds the DNS state dmarcstep observed for a domain, and
// diffs two snapshots to report drift.
package snapshot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// CurrentVersion is the snapshot file format version.
const CurrentVersion = 1

// Snapshot is the observed email-auth DNS state of one domain.
type Snapshot struct {
	Version int                 `json:"version"`
	Domain  string              `json:"domain"`
	Taken   string              `json:"taken,omitempty"`
	SPF     []string            `json:"spf"`
	DMARC   []string            `json:"dmarc"`
	MX      []string            `json:"mx"`
	MTASTS  []string            `json:"mta_sts"`
	DKIM    map[string][]string `json:"dkim"` // selector -> records
	// Probed lists the DKIM selectors that were looked up. Absence of a
	// selector from DKIM only means something if it was probed, so Diff
	// compares a selector only when both snapshots probed it. Empty means
	// unknown (a snapshot written before this field existed).
	Probed []string `json:"probed_selectors,omitempty"`
}

// New returns an empty snapshot with non-nil slices and maps, so JSON never has nulls.
func New(domain string) Snapshot {
	return Snapshot{Version: CurrentVersion, Domain: domain,
		SPF: []string{}, DMARC: []string{}, MX: []string{}, MTASTS: []string{}, DKIM: map[string][]string{}}
}

// Load reads a snapshot file, rejecting unknown fields and versions.
func Load(path string) (Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Snapshot{}, err
	}
	var s Snapshot
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Snapshot{}, fmt.Errorf("snapshot %s: %w", path, err)
	}
	if s.Version != CurrentVersion {
		return Snapshot{}, fmt.Errorf("snapshot %s: unsupported version %d", path, s.Version)
	}
	if s.Domain == "" {
		return Snapshot{}, fmt.Errorf("snapshot %s: no domain", path)
	}
	return s, nil
}

// Write saves the snapshot as indented JSON.
func (s Snapshot) Write(path string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// Change is one record type whose values differ between two snapshots.
type Change struct {
	Record  string   `json:"record"` // spf, dmarc, mx, mta-sts, or dkim:<selector>
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
}

func (s Snapshot) flatten() map[string][]string {
	m := map[string][]string{"spf": s.SPF, "dmarc": s.DMARC, "mx": s.MX, "mta-sts": s.MTASTS}
	for sel, recs := range s.DKIM {
		m["dkim:"+sel] = recs
	}
	return m
}

// Diff reports records that changed from old to cur, sorted by record name.
// Record keys listed in skip are ignored: use it for lookups that failed in
// this run, so an outage is never reported as "record removed".
//
// A DKIM selector is also ignored unless both snapshots probed it, so
// running with a different selector set than the baseline never looks like
// a key appearing or disappearing. A snapshot with no Probed list (written
// by an older version) is treated as having probed everything, which keeps
// the old behaviour for it.
func Diff(old, cur Snapshot, skip map[string]bool) []Change {
	a, b := old.flatten(), cur.flatten()
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	oldProbed, curProbed := probedSet(old), probedSet(cur)
	var names []string
	for k := range keys {
		if skip[k] {
			continue
		}
		if sel, ok := strings.CutPrefix(k, "dkim:"); ok {
			if (oldProbed != nil && !oldProbed[sel]) || (curProbed != nil && !curProbed[sel]) {
				continue
			}
		}
		names = append(names, k)
	}
	sort.Strings(names)
	var out []Change
	for _, k := range names {
		added, removed := setDiff(b[k], a[k]), setDiff(a[k], b[k])
		if len(added)+len(removed) > 0 {
			out = append(out, Change{Record: k, Added: added, Removed: removed})
		}
	}
	return out
}

// probedSet returns the probed selectors as a set, or nil when the snapshot
// does not say (meaning: assume every selector was probed).
func probedSet(s Snapshot) map[string]bool {
	if len(s.Probed) == 0 {
		return nil
	}
	m := make(map[string]bool, len(s.Probed))
	for _, p := range s.Probed {
		m[p] = true
	}
	return m
}

// setDiff returns the sorted elements of x that are not in y.
func setDiff(x, y []string) []string {
	in := make(map[string]bool, len(y))
	for _, v := range y {
		in[v] = true
	}
	var out []string
	for _, v := range x {
		if !in[v] {
			out = append(out, v)
			in[v] = true
		}
	}
	sort.Strings(out)
	return out
}
