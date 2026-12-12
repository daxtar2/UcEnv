package network

import (
	"sync"
	"testing"
	"time"
)

func TestHealthQPSAndBreaker(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := &Health{
		Now: func() time.Time { return now },
		Limits: HealthLimits{
			MaxQPS:         1,
			MaxBandwidth:   100,
			TripOn5xxRatio: 0.5,
			MinSamples:     4,
			Window:         time.Minute,
			Cooldown:       30 * time.Second,
		},
	}
	if err := h.Allow("staging.example.com", 10); err != nil {
		t.Fatal(err)
	}
	if err := h.Allow("staging.example.com", 10); err != ErrRateLimited {
		t.Fatalf("second qps %v", err)
	}
	bw := &Health{Now: h.Now, Limits: HealthLimits{MaxQPS: 10, MaxBandwidth: 100}}
	if err := bw.Allow("bw.example", 80); err != nil {
		t.Fatal(err)
	}
	if err := bw.Allow("bw.example", 80); err != ErrRateLimited {
		t.Fatalf("bandwidth %v", err)
	}
	now = now.Add(time.Second)
	now = now.Add(time.Second)
	for i := 0; i < 4; i++ {
		h.Observe("staging.example.com", 503, false)
	}
	if !h.Tripped("staging.example.com") {
		t.Fatal("expected circuit trip")
	}
	if err := h.Allow("staging.example.com", 1); err != ErrCircuitOpen {
		t.Fatalf("open %v", err)
	}
	now = now.Add(31 * time.Second)
	if err := h.Allow("staging.example.com", 1); err != nil {
		t.Fatalf("cooldown recovery %v", err)
	}
	h.Observe("staging.example.com", 200, false)
	now = now.Add(time.Second)
	if err := h.Allow("staging.example.com", 1); err != nil {
		t.Fatal(err)
	}
}

func TestHealthConcurrent(t *testing.T) {
	h := &Health{Limits: HealthLimits{MaxQPS: 1000, MaxBandwidth: 1 << 20, MinSamples: 50, TripOn5xxRatio: 0.9, Window: time.Minute, Cooldown: time.Second}}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			host := "a.example"
			if i%2 == 0 {
				host = "b.example"
			}
			_ = h.Allow(host, 10)
			h.Observe(host, 200, false)
		}(i)
	}
	wg.Wait()
}
