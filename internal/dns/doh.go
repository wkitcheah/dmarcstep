// Package dns resolves TXT and MX records through a public DNS-over-HTTPS
// JSON resolver. dmarcstep only ever connects to the configured https DoH
// endpoint; it never opens a connection to the target or to any name found
// in a record.
package dns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wkitcheah/dmarcstep/internal/buildinfo"
)

const (
	// DefaultEndpoint is a public JSON DoH resolver.
	DefaultEndpoint = "https://cloudflare-dns.com/dns-query"
	// DefaultMinInterval spaces requests out to stay polite to the resolver.
	DefaultMinInterval = 250 * time.Millisecond
	// MaxTimeout bounds every upstream request.
	MaxTimeout = 10 * time.Second

	maxBodyBytes = 1 << 20
	maxAttempts  = 3
	maxRetryWait = 30 * time.Second
)

var typeNumbers = map[string]int{"TXT": 16, "MX": 15}

// Resolver looks up records of one type. Empty answers (NOERROR with no data,
// or NXDOMAIN) return a nil slice and a nil error; resolver failures return an error.
type Resolver interface {
	Lookup(ctx context.Context, name, qtype string) ([]string, error)
}

// Options configures DoH. The zero value uses safe defaults.
type Options struct {
	Endpoint    string        // must be https; empty means DefaultEndpoint
	MinInterval time.Duration // <=0 means DefaultMinInterval
	HTTPClient  *http.Client  // optional (tests); redirects are always blocked
}

// DoH is a Resolver backed by a DoH JSON endpoint.
type DoH struct {
	endpoint string
	hc       *http.Client
	interval time.Duration

	mu    sync.Mutex
	last  time.Time
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

var _ Resolver = (*DoH)(nil)

// NewDoH validates opts and returns a resolver.
func NewDoH(opts Options) (*DoH, error) {
	ep := opts.Endpoint
	if ep == "" {
		ep = DefaultEndpoint
	}
	u, err := url.Parse(ep)
	switch {
	case err != nil:
		return nil, fmt.Errorf("dns: invalid endpoint: %w", err)
	case u.Scheme != "https":
		return nil, errors.New("dns: endpoint must use https")
	case u.Hostname() == "":
		return nil, errors.New("dns: endpoint has no host")
	case u.User != nil:
		return nil, errors.New("dns: endpoint must not contain credentials")
	case u.RawQuery != "" || u.Fragment != "":
		return nil, errors.New("dns: endpoint must not contain a query or fragment")
	}
	var hc http.Client
	if opts.HTTPClient != nil {
		hc = *opts.HTTPClient
	}
	if hc.Timeout <= 0 || hc.Timeout > MaxTimeout {
		hc.Timeout = MaxTimeout
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	interval := opts.MinInterval
	if interval <= 0 {
		interval = DefaultMinInterval
	}
	return &DoH{endpoint: ep, hc: &hc, interval: interval, now: time.Now, sleep: sleepCtx}, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type dohResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// Lookup implements Resolver. qtype must be "TXT" or "MX".
func (d *DoH) Lookup(ctx context.Context, name, qtype string) ([]string, error) {
	want, ok := typeNumbers[qtype]
	if !ok {
		return nil, fmt.Errorf("dns: unsupported record type %q", qtype)
	}
	q := url.Values{}
	q.Set("name", name)
	q.Set("type", qtype)
	body, err := d.get(ctx, d.endpoint+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("dns: %s %s: %w", qtype, name, err)
	}
	var resp dohResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("dns: %s %s: bad response: %w", qtype, name, err)
	}
	if resp.Status != 0 && resp.Status != 3 { // 3 = NXDOMAIN: no such record, not a failure
		return nil, fmt.Errorf("dns: %s %s: resolver returned rcode %d", qtype, name, resp.Status)
	}
	var out []string
	for _, a := range resp.Answer {
		if a.Type != want {
			continue
		}
		data := a.Data
		if qtype == "TXT" {
			data = unquoteTXT(data)
		}
		out = append(out, data)
	}
	sort.Strings(out)
	return out, nil
}

func (d *DoH) get(ctx context.Context, rawURL string) ([]byte, error) {
	var lastErr error
	backoff := 500 * time.Millisecond
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := d.pace(ctx); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/dns-json")
		req.Header.Set("User-Agent", buildinfo.UserAgent())
		resp, err := d.hc.Do(req)
		wait := backoff
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = err
		} else {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
			resp.Body.Close()
			switch {
			case resp.StatusCode == http.StatusOK && rerr == nil:
				if len(body) > maxBodyBytes {
					return nil, errors.New("response too large")
				}
				return body, nil
			case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
				lastErr = fmt.Errorf("upstream status %d", resp.StatusCode)
				if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s > 0 {
					wait = time.Duration(s) * time.Second
					if wait > maxRetryWait {
						wait = maxRetryWait
					}
				}
			case rerr != nil:
				lastErr = rerr
			default:
				return nil, fmt.Errorf("upstream status %d", resp.StatusCode) // incl. redirects: never followed
			}
		}
		if attempt < maxAttempts-1 {
			if err := d.sleep(ctx, wait); err != nil {
				return nil, err
			}
			backoff *= 2
		}
	}
	return nil, lastErr
}

// pace enforces the minimum interval between requests.
func (d *DoH) pace(ctx context.Context) error {
	d.mu.Lock()
	now := d.now()
	var delay time.Duration
	if next := d.last.Add(d.interval); next.After(now) {
		delay = next.Sub(now)
	}
	d.last = now.Add(delay)
	d.mu.Unlock()
	return d.sleep(ctx, delay)
}

// unquoteTXT joins the quoted character-strings of a TXT answer.
func unquoteTXT(s string) string {
	if !strings.Contains(s, `"`) {
		return s
	}
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQuote && c == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case c == '"':
			inQuote = !inQuote
		case inQuote:
			b.WriteByte(c)
		}
	}
	return b.String()
}
