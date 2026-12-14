// Package dnstest provides an in-memory dns.Resolver for offline tests.
package dnstest

import (
	"context"
	"sync"
)

// Resolver serves records from a map keyed "TYPE name", e.g. "TXT _dmarc.example.com".
// Names in Errors return that error instead. Lookups are recorded in Queries.
type Resolver struct {
	Records map[string][]string
	Errors  map[string]error

	mu      sync.Mutex
	Queries []string
}

// Lookup implements dns.Resolver.
func (r *Resolver) Lookup(_ context.Context, name, qtype string) ([]string, error) {
	key := qtype + " " + name
	r.mu.Lock()
	r.Queries = append(r.Queries, key)
	r.mu.Unlock()
	if err := r.Errors[key]; err != nil {
		return nil, err
	}
	return append([]string(nil), r.Records[key]...), nil
}
