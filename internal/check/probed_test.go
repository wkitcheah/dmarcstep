package check

import (
	"context"
	"reflect"
	"testing"

	"github.com/wkitcheah/dmarcstep/internal/dnstest"
)

func TestRunRecordsProbedSelectorsSortedAndDeduplicated(t *testing.T) {
	res := &dnstest.Resolver{Records: map[string][]string{}}
	r := Run(context.Background(), res, domain(t, "example.com"), []string{"Zeta", "alpha", "ALPHA", " ", "mid"})
	want := []string{"alpha", "mid", "zeta"}
	if !reflect.DeepEqual(r.Snapshot.Probed, want) {
		t.Fatalf("probed = %v, want %v", r.Snapshot.Probed, want)
	}
	if r.SelectorsProbed != 3 {
		t.Fatalf("SelectorsProbed = %d, want 3", r.SelectorsProbed)
	}
}
