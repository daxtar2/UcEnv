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
	tmpRE  = regexp.MustCompile(`(?i)(?:^|[/._-])(?:tmp|temp)[-_.]?[a-z0-9]{3,}`)
)

// Normalize strips UUIDs, timestamps, long random hex, and temp-file suffixes.
// Ordinary ids, ports, and page numbers stay in the signature.
func Normalize(command string) string {
	s := strings.TrimSpace(command)
	s = uuidRE.ReplaceAllString(s, "<uuid>")
	s = isoRE.ReplaceAllString(s, "<ts>")
	s = hexRE.ReplaceAllString(s, "<hex>")
	s = tmpRE.ReplaceAllString(s, "/<tmp>")
	s = strings.Join(strings.Fields(s), " ")
	return s
}

// LoopBreaker is a per-key sliding window of normalized commands.
type LoopBreaker struct {
	Window     int
	MaxRepeats int

	mu   sync.Mutex
	keys map[string][]loopObs
}

type loopObs struct {
	sig string
	out string
}

// NewLoopBreaker returns a breaker. Non-positive sizes fall back to window 20 and 4 repeats.
func NewLoopBreaker(window, maxRepeats int) *LoopBreaker {
	if window <= 0 {
		window = 20
	}
	if maxRepeats <= 0 {
		maxRepeats = 4
	}
	return &LoopBreaker{Window: window, MaxRepeats: maxRepeats, keys: map[string][]loopObs{}}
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
	hist := append(b.keys[key], loopObs{sig: sig})
	if len(hist) > b.Window {
		hist = hist[len(hist)-b.Window:]
	}
	b.keys[key] = hist
	n := 0
	for _, item := range hist {
		if item.sig == sig {
			n++
		}
	}
	return n >= b.MaxRepeats
}

// Observe records the outcome of a command. A success whose output differs
// from the previous attempt is progress, so that streak no longer counts
// toward the breaker.
func (b *LoopBreaker) Observe(key, command, output string, succeeded bool) {
	if b == nil || !succeeded {
		return
	}
	sig := Normalize(command)
	out := Normalize(output)
	b.mu.Lock()
	defer b.mu.Unlock()
	hist := b.keys[key]
	prev := ""
	for i := len(hist) - 1; i >= 0; i-- {
		if hist[i].sig == sig && hist[i].out != "" {
			prev = hist[i].out
			break
		}
	}
	if prev != "" && prev != out {
		kept := hist[:0]
		for _, item := range hist {
			if item.sig != sig {
				kept = append(kept, item)
			}
		}
		b.keys[key] = append(kept, loopObs{sig: sig, out: out})
		return
	}
	for i := len(hist) - 1; i >= 0; i-- {
		if hist[i].sig == sig && hist[i].out == "" {
			hist[i].out = out
			break
		}
	}
	b.keys[key] = hist
}
