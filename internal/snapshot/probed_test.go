package snapshot

import (
	"path/filepath"
	"reflect"
	"testing"
)

func withDKIM(probed []string, dkim map[string][]string) Snapshot {
	s := New("example.com")
	s.SPF = []string{"v=spf1 -all"}
	s.Probed = probed
	for k, v := range dkim {
		s.DKIM[k] = v
	}
	return s
}

func TestDiffComparesOnlySelectorsProbedByBothRuns(t *testing.T) {
	key := []string{"v=DKIM1; k=rsa; p=AAAA"}
	changed := []string{"v=DKIM1; k=rsa; p=BBBB"}
	cases := []struct {
		name     string
		old, cur Snapshot
		want     []Change
	}{
		{"baseline probed an extra selector, this run did not",
			withDKIM([]string{"acme", "default"}, map[string][]string{"acme": key}),
			withDKIM([]string{"default"}, nil),
			nil},
		{"this run probed an extra selector the baseline did not",
			withDKIM([]string{"default"}, nil),
			withDKIM([]string{"acme", "default"}, map[string][]string{"acme": key}),
			nil},
		{"both probed, key removed is real drift",
			withDKIM([]string{"acme"}, map[string][]string{"acme": key}),
			withDKIM([]string{"acme"}, nil),
			[]Change{{Record: "dkim:acme", Removed: key}}},
		{"both probed, key added is real drift",
			withDKIM([]string{"acme"}, nil),
			withDKIM([]string{"acme"}, map[string][]string{"acme": key}),
			[]Change{{Record: "dkim:acme", Added: key}}},
		{"both probed, key changed is real drift",
			withDKIM([]string{"acme"}, map[string][]string{"acme": key}),
			withDKIM([]string{"acme"}, map[string][]string{"acme": changed}),
			[]Change{{Record: "dkim:acme", Added: changed, Removed: key}}},
		{"legacy baseline (no list): selector not probed now is not drift",
			withDKIM(nil, map[string][]string{"acme": key}),
			withDKIM([]string{"default"}, nil),
			nil},
		{"legacy baseline (no list): selector probed now and gone is drift",
			withDKIM(nil, map[string][]string{"acme": key}),
			withDKIM([]string{"acme", "default"}, nil),
			[]Change{{Record: "dkim:acme", Removed: key}}},
		{"non-DKIM records are compared whatever was probed",
			withDKIM([]string{"a"}, nil),
			func() Snapshot { s := withDKIM([]string{"b"}, nil); s.SPF = []string{"v=spf1 ~all"}; return s }(),
			[]Change{{Record: "spf", Added: []string{"v=spf1 ~all"}, Removed: []string{"v=spf1 -all"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Diff(tc.old, tc.cur, nil); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestProbedSurvivesWriteAndLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	s := withDKIM([]string{"acme", "default"}, nil)
	if err := s.Write(p); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || !reflect.DeepEqual(got.Probed, s.Probed) {
		t.Fatalf("probed list lost: %v %+v", err, got.Probed)
	}
}
