package eye

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

// Runs only with SENTINEL_EYE_LIVE=1 (network).
func TestUSGSLive(t *testing.T) {
	if os.Getenv("SENTINEL_EYE_LIVE") != "1" {
		t.Skip("set SENTINEL_EYE_LIVE=1 to query the real USGS feed")
	}
	evs, err := (&USGS{Client: &http.Client{Timeout: 20 * time.Second}}).Fetch(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	valid := 0
	for _, e := range evs {
		if e.Valid() {
			valid++
		}
	}
	t.Logf("%d events, %d valid; first: %+v", len(evs), valid, evs[:min(1, len(evs))])
	if len(evs) == 0 || valid != len(evs) {
		t.Fatal("unexpected live feed")
	}
}
