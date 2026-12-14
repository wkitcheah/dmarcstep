package snapshot

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func base() Snapshot {
	s := New("example.com")
	s.SPF = []string{"v=spf1 include:_spf.google.com ~all"}
	s.DMARC = []string{"v=DMARC1; p=none; rua=mailto:d@example.com"}
	s.MX = []string{"1 aspmx.l.google.com."}
	s.DKIM["google"] = []string{"v=DKIM1; k=rsa; p=AAAA"}
	return s
}

func TestDiff(t *testing.T) {
	old := base()
	cur := base()
	cur.SPF = []string{"v=spf1 include:_spf.google.com include:mailchimp.example ~all"} // marketing added a sender
	cur.DMARC = nil                                                                     // record vanished
	cur.DKIM["k1"] = []string{"v=DKIM1; p=BBBB"}                                        // new selector
	delete(cur.DKIM, "google")

	got := Diff(old, cur, nil)
	want := []Change{
		{Record: "dkim:google", Removed: []string{"v=DKIM1; k=rsa; p=AAAA"}},
		{Record: "dkim:k1", Added: []string{"v=DKIM1; p=BBBB"}},
		{Record: "dmarc", Removed: []string{"v=DMARC1; p=none; rua=mailto:d@example.com"}},
		{Record: "spf",
			Added:   []string{"v=spf1 include:_spf.google.com include:mailchimp.example ~all"},
			Removed: []string{"v=spf1 include:_spf.google.com ~all"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestDiffNoChangeAndOrderInsensitive(t *testing.T) {
	a, b := base(), base()
	a.MX = []string{"2 b.example.", "1 a.example."}
	b.MX = []string{"1 a.example.", "2 b.example."}
	if d := Diff(a, b, nil); len(d) != 0 {
		t.Fatalf("unexpected drift: %+v", d)
	}
}

func TestDiffSkipsFailedLookups(t *testing.T) {
	old, cur := base(), base()
	cur.DMARC = nil // lookup failed, so nothing was observed
	if d := Diff(old, cur, map[string]bool{"dmarc": true}); len(d) != 0 {
		t.Fatalf("failed lookup reported as drift: %+v", d)
	}
}

func TestWriteLoadRoundTripAndValidation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "snap.json")
	s := base()
	if err := s.Write(p); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("round trip: %v\n%+v\n%+v", err, got, s)
	}
	for name, content := range map[string]string{
		"bad version":   `{"version":99,"domain":"example.com"}`,
		"unknown field": `{"version":1,"domain":"example.com","x":1}`,
		"no domain":     `{"version":1}`,
		"not json":      `nope`,
	} {
		f := filepath.Join(dir, "bad.json")
		os.WriteFile(f, []byte(content), 0o600)
		if _, err := Load(f); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing file: want error")
	}
}
