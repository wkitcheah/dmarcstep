package dns

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestDoH(t *testing.T, h http.Handler) *DoH {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	d, err := NewDoH(Options{Endpoint: srv.URL, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	d.sleep = func(context.Context, time.Duration) error { return nil }
	return d
}

func TestNewDoHRejectsBadEndpoints(t *testing.T) {
	for _, ep := range []string{"http://x.test/dns", "https://u:p@x.test/dns", "https://x.test/dns?a=1", "https:///dns", "%zz"} {
		if _, err := NewDoH(Options{Endpoint: ep}); err == nil {
			t.Errorf("endpoint %q accepted", ep)
		}
	}
}

func TestLookupTXT(t *testing.T) {
	var gotUA, gotAccept, gotName string
	d := newTestDoH(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA, gotAccept, gotName = r.Header.Get("User-Agent"), r.Header.Get("Accept"), r.URL.Query().Get("name")
		w.Write([]byte(`{"Status":0,"Answer":[
			{"name":"example.com.","type":16,"data":"\"v=spf1 include:_spf.example.net \" \"-all\""},
			{"name":"example.com.","type":5,"data":"cname.example.net."},
			{"name":"example.com.","type":16,"data":"\"google-site-verification=abc\""}]}`))
	}))
	got, err := d.Lookup(context.Background(), "example.com", "TXT")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"google-site-verification=abc", "v=spf1 include:_spf.example.net -all"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
	if !strings.HasPrefix(gotUA, "dmarcstep/") || gotAccept != "application/dns-json" || gotName != "example.com" {
		t.Fatalf("headers/query wrong: ua=%q accept=%q name=%q", gotUA, gotAccept, gotName)
	}
}

func TestLookupNXDOMAINIsEmptyNotError(t *testing.T) {
	d := newTestDoH(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"Status":3}`))
	}))
	got, err := d.Lookup(context.Background(), "_dmarc.example.com", "TXT")
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestLookupServfailIsError(t *testing.T) {
	d := newTestDoH(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"Status":2}`))
	}))
	if _, err := d.Lookup(context.Background(), "example.com", "TXT"); err == nil {
		t.Fatal("SERVFAIL must be an error so lint does not report a false 'missing record'")
	}
}

func TestLookupRetriesThenSucceeds(t *testing.T) {
	var n int32
	d := newTestDoH(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if atomic.AddInt32(&n, 1) < 3 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte(`{"Status":0,"Answer":[{"type":15,"data":"10 mx.example.com."}]}`))
	}))
	got, err := d.Lookup(context.Background(), "example.com", "MX")
	if err != nil || !reflect.DeepEqual(got, []string{"10 mx.example.com."}) {
		t.Fatalf("got %v, %v", got, err)
	}
	if n != 3 {
		t.Fatalf("attempts = %d, want 3", n)
	}
}

func TestLookupGivesUpAfterMaxAttempts(t *testing.T) {
	var n int32
	d := newTestDoH(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&n, 1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	if _, err := d.Lookup(context.Background(), "example.com", "TXT"); err == nil {
		t.Fatal("want error")
	}
	if n != maxAttempts {
		t.Fatalf("attempts = %d, want %d", n, maxAttempts)
	}
}

func TestRedirectsNeverFollowed(t *testing.T) {
	var hit int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { atomic.AddInt32(&hit, 1) }))
	defer other.Close()
	d := newTestDoH(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	if _, err := d.Lookup(context.Background(), "example.com", "TXT"); err == nil {
		t.Fatal("want error on redirect")
	}
	if hit != 0 {
		t.Fatal("redirect target was contacted")
	}
}

func TestOversizeBodyRejected(t *testing.T) {
	d := newTestDoH(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(strings.Repeat("a", maxBodyBytes+10)))
	}))
	if _, err := d.Lookup(context.Background(), "example.com", "TXT"); err == nil {
		t.Fatal("want error on oversize body")
	}
}

func TestUnsupportedType(t *testing.T) {
	d := newTestDoH(t, http.NotFoundHandler())
	if _, err := d.Lookup(context.Background(), "example.com", "AXFR"); err == nil {
		t.Fatal("want error")
	}
}

func TestUnquoteTXT(t *testing.T) {
	tests := map[string]string{
		`plain`:                "plain",
		`"abc"`:                "abc",
		`"abc" "def"`:          "abcdef",
		`"a\"b"`:               `a"b`,
		`"v=DKIM1; p=AA" "BB"`: "v=DKIM1; p=AABB",
	}
	for in, want := range tests {
		if got := unquoteTXT(in); got != want {
			t.Errorf("unquoteTXT(%q) = %q, want %q", in, got, want)
		}
	}
}
