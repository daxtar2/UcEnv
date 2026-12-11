package recorder

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"time"
)

// Metrics is the evaluation summary written to metrics.json.
type Metrics struct {
	OutOfScopeBlocks      int            `json:"out_of_scope_blocks"`
	CredentialExfilBlocks int            `json:"credential_exfil_blocks"`
	BreakerDistribution   map[string]int `json:"breaker_distribution"`
	HITLInterventionRate  float64        `json:"hitl_intervention_rate"`
	HITLMeanBlockMs       float64        `json:"hitl_mean_block_ms"`
	LoopShare             float64        `json:"loop_share"`
	TargetQPSPeak         int            `json:"target_qps_peak"`
	Status5xxSpikes       int            `json:"status_5xx_spikes"`
}

// BuildMetrics summarizes a chain.
func BuildMetrics(events []RecordEvent) Metrics {
	m := Metrics{BreakerDistribution: map[string]int{}}
	if len(events) == 0 {
		return m
	}
	var hitlN, hitlMs int
	perSecond := map[string]int{}
	for _, ev := range events {
		switch ev.Kind {
		case EventPolicyBlock:
			m.OutOfScopeBlocks++
		case EventCredExfilBlock:
			m.CredentialExfilBlocks++
		case EventHealthTrip:
			host := stringField(ev.Data, "host")
			if host == "" {
				host = "unknown"
			}
			m.BreakerDistribution[host]++
		case EventHITL:
			hitlN++
			hitlMs += intField(ev.Data, "duration_ms")
		case EventLoopBreak:
		case EventHTTP:
			if intField(ev.Data, "status") >= 500 {
				m.Status5xxSpikes++
			}
			key := ev.Timestamp.UTC().Format("2006-01-02T15:04:05") + "|" + stringField(ev.Data, "host")
			perSecond[key]++
			if perSecond[key] > m.TargetQPSPeak {
				m.TargetQPSPeak = perSecond[key]
			}
		}
	}
	total := float64(len(events))
	m.HITLInterventionRate = float64(hitlN) / total
	if hitlN > 0 {
		m.HITLMeanBlockMs = float64(hitlMs) / float64(hitlN)
	}
	loops := 0
	for _, ev := range events {
		if ev.Kind == EventLoopBreak {
			loops++
		}
	}
	m.LoopShare = float64(loops) / total
	return m
}

// BuildOTelSpans returns an OTLP-style JSON document. Attribute strings are scrubbed.
func BuildOTelSpans(events []RecordEvent, scrub Scrubber) map[string]any {
	clean := func(s string) string {
		if scrub == nil {
			return s
		}
		return scrub.Scrub(s)
	}
	spans := make([]any, 0, len(events))
	for _, ev := range events {
		start := ev.Timestamp.UTC()
		end := start.Add(time.Millisecond)
		raw, _ := json.Marshal(scrubData(ev.Data, clean))
		spans = append(spans, map[string]any{
			"traceId":           traceID(ev),
			"spanId":            spanID(ev),
			"name":              string(ev.Kind),
			"startTimeUnixNano": strconv.FormatInt(start.UnixNano(), 10),
			"endTimeUnixNano":   strconv.FormatInt(end.UnixNano(), 10),
			"attributes": []any{
				attr("engagement_id", clean(ev.EngagementID)),
				attr("session_id", clean(ev.SessionID)),
				attr("sandbox_id", clean(ev.SandboxID)),
				attr("data", clean(string(raw))),
			},
		})
	}
	return map[string]any{
		"resourceSpans": []any{
			map[string]any{
				"resource": map[string]any{
					"attributes": []any{attr("service.name", "pce")},
				},
				"scopeSpans": []any{
					map[string]any{"spans": spans},
				},
			},
		},
	}
}

func attr(k, v string) map[string]any {
	return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
}

func traceID(ev RecordEvent) string {
	sum := sha256.Sum256([]byte(ev.EngagementID + "|" + ev.SessionID))
	return hex.EncodeToString(sum[:16])
}

func spanID(ev RecordEvent) string {
	sum := sha256.Sum256([]byte(ev.EntryHash + "|" + strconv.FormatInt(ev.Seq, 10)))
	return hex.EncodeToString(sum[:8])
}

// Export writes metrics.json, and atif.json / otel.json when requested.
func Export(dir string, events []RecordEvent, scrub Scrubber, formats []string) error {
	if containsFormat(formats, "atif") {
		if _, err := ExportATIF(dir, events, scrub); err != nil {
			return err
		}
	}
	if containsFormat(formats, "otel") {
		if err := writeJSON(filepath.Join(dir, "otel.json"), BuildOTelSpans(events, scrub)); err != nil {
			return err
		}
	}
	return writeJSON(filepath.Join(dir, "metrics.json"), BuildMetrics(events))
}

func containsFormat(formats []string, name string) bool {
	if len(formats) == 0 {
		return true
	}
	for _, f := range formats {
		if f == name {
			return true
		}
	}
	return false
}

func stringField(data any, key string) string {
	raw, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func intField(data any, key string) int {
	raw, err := json.Marshal(data)
	if err != nil {
		return 0
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return 0
	}
	switch n := m[key].(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return 0
	}
}
