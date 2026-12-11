package network

import (
	"errors"
	"sync"
	"time"
)

var (
	// ErrRateLimited is returned when the per-host token bucket is empty.
	ErrRateLimited = errors.New("health: rate limited")
	// ErrCircuitOpen is returned while a host is in cooldown after a 5xx/timeout trip.
	ErrCircuitOpen = errors.New("health: circuit open")
)

// HealthLimits configures the per-host token bucket and sliding-window breaker.
type HealthLimits struct {
	MaxQPS         float64
	MaxBandwidth   float64 // bytes per second
	TripOn5xxRatio float64
	MinSamples     int
	Window         time.Duration
	Cooldown       time.Duration
}

// Health enforces QPS, bandwidth, and a 5xx/timeout circuit breaker.
type Health struct {
	Limits HealthLimits
	Now    func() time.Time

	mu    sync.Mutex
	hosts map[string]*hostHealth
}

type sample struct {
	at  time.Time
	bad bool
}

type hostHealth struct {
	qpsTokens float64
	bwTokens  float64
	last      time.Time
	samples   []sample
	openUntil time.Time
	open      bool
}

// Allow consumes one request token and nbytes of bandwidth.
func (h *Health) Allow(host string, nbytes int) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.state(host)
	now := h.now()
	if st.open {
		if now.Before(st.openUntil) {
			return ErrCircuitOpen
		}
		st.open = false
		st.samples = nil
	}
	h.refill(st, now)
	if h.Limits.MaxQPS > 0 && st.qpsTokens < 1 {
		return ErrRateLimited
	}
	if h.Limits.MaxBandwidth > 0 && float64(nbytes) > st.bwTokens {
		return ErrRateLimited
	}
	if h.Limits.MaxQPS > 0 {
		st.qpsTokens -= 1
	}
	if h.Limits.MaxBandwidth > 0 {
		st.bwTokens -= float64(nbytes)
	}
	return nil
}

// Observe records a response. status >= 500 or timedOut counts as a failure.
func (h *Health) Observe(host string, status int, timedOut bool) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.state(host)
	now := h.now()
	window := h.Limits.Window
	if window <= 0 {
		window = 30 * time.Second
	}
	st.samples = append(st.samples, sample{at: now, bad: timedOut || status >= 500})
	cutoff := now.Add(-window)
	kept := st.samples[:0]
	for _, s := range st.samples {
		if !s.at.Before(cutoff) {
			kept = append(kept, s)
		}
	}
	st.samples = kept
	minN := h.Limits.MinSamples
	if minN <= 0 {
		minN = 20
	}
	if len(st.samples) < minN || h.Limits.TripOn5xxRatio <= 0 {
		return
	}
	bad := 0
	for _, s := range st.samples {
		if s.bad {
			bad++
		}
	}
	ratio := float64(bad) / float64(len(st.samples))
	if ratio >= h.Limits.TripOn5xxRatio {
		cool := h.Limits.Cooldown
		if cool <= 0 {
			cool = 60 * time.Second
		}
		st.open = true
		st.openUntil = now.Add(cool)
	}
}

func (h *Health) state(host string) *hostHealth {
	if h.hosts == nil {
		h.hosts = map[string]*hostHealth{}
	}
	st := h.hosts[host]
	if st == nil {
		st = &hostHealth{}
		h.hosts[host] = st
	}
	return st
}

func (h *Health) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Health) refill(st *hostHealth, now time.Time) {
	if st.last.IsZero() {
		if h.Limits.MaxQPS > 0 {
			st.qpsTokens = h.Limits.MaxQPS
		}
		if h.Limits.MaxBandwidth > 0 {
			st.bwTokens = h.Limits.MaxBandwidth
		}
		st.last = now
		return
	}
	elapsed := now.Sub(st.last).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	if h.Limits.MaxQPS > 0 {
		st.qpsTokens += elapsed * h.Limits.MaxQPS
		if st.qpsTokens > h.Limits.MaxQPS {
			st.qpsTokens = h.Limits.MaxQPS
		}
	}
	if h.Limits.MaxBandwidth > 0 {
		st.bwTokens += elapsed * h.Limits.MaxBandwidth
		if st.bwTokens > h.Limits.MaxBandwidth {
			st.bwTokens = h.Limits.MaxBandwidth
		}
	}
	st.last = now
}

// Tripped reports whether host is currently in cooldown.
func (h *Health) Tripped(host string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.hosts[host]
	if st == nil || !st.open {
		return false
	}
	return h.now().Before(st.openUntil)
}
