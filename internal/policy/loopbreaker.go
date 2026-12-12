package policy

import (
	"regexp"
	"strings"
	"sync"
)

var (
	uuidRE = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	isoRE  = regexp.MustCompile(`\b20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	hexRE  = regexp.MustCompile(`\b[0-9a-fA-F]{8,}\b`)
	numRE  = regexp.MustCompile(`\b\d{2,}\b`)
	tmpRE  = regexp.MustCompile(`(?i)(?:^|[/._-])(?:tmp|temp)[-_.]?[a-z0-9]{3,}`)
)

// Normalize strips UUIDs, timestamps, long hex, numbers, and temp-file suffixes
// so repeated attempts collapse to one signature.
func Normalize(command string) string {
	s := strings.TrimSpace(command)
	s = uuidRE.ReplaceAllString(s, "<uuid>")
	s = isoRE.ReplaceAllString(s, "<ts>")
	s = hexRE.ReplaceAllString(s, "<hex>")
	s = numRE.ReplaceAllString(s, "<n>")
	s = tmpRE.ReplaceAllString(s, "/<tmp>")
	s = strings.Join(strings.Fields(s), " ")
	return s
}

// LoopBreaker is a per-key sliding window of normalized commands.
type LoopBreaker struct {
	Window     int
	MaxRepeats int

	mu   sync.Mutex
	keys map[string][]string
}

// NewLoopBreaker returns a breaker. Non-positive sizes fall back to window 20 and 4 repeats.
func NewLoopBreaker(window, maxRepeats int) *LoopBreaker {
	if window <= 0 {
		window = 20
	}
	if maxRepeats <= 0 {
		maxRepeats = 4
	}
	return &LoopBreaker{Window: window, MaxRepeats: maxRepeats, keys: map[string][]string{}}
}

// Record stores one command. It reports whether the normalized form has now
// reached MaxRepeats inside the sliding window.
func (b *LoopBreaker) Record(key, command string) bool {
	if b == nil {
		return false
	}
	sig := Normalize(command)
	b.mu.Lock()
	defer b.mu.Unlock()
	hist := append(b.keys[key], sig)
	if len(hist) > b.Window {
		hist = hist[len(hist)-b.Window:]
	}
	b.keys[key] = hist
	n := 0
	for _, item := range hist {
		if item == sig {
			n++
		}
	}
	return n >= b.MaxRepeats
}
