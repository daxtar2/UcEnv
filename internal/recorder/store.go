package recorder

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Scrubber matches AuthProvider.Scrub. Every persisted string passes through it.
type Scrubber interface {
	Scrub(input string) string
}

// Log is an append-only JSONL hash chain.
type Log struct {
	mu    sync.Mutex
	path  string
	scrub Scrubber
	seq   int64
	last  string
}

// Open creates or reopens a chain. An existing file must already verify.
func Open(path string, scrub Scrubber) (*Log, error) {
	l := &Log{path: path, scrub: scrub}
	if _, err := os.Stat(path); err == nil {
		if err := VerifyLog(path); err != nil {
			return nil, err
		}
		events, err := readEvents(path)
		if err != nil {
			return nil, err
		}
		if n := len(events); n > 0 {
			l.seq = events[n-1].Seq
			l.last = events[n-1].EntryHash
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return l, nil
}

// Append scrubs the event, assigns seq and hashes, and writes one JSONL line.
func (l *Log) Append(ev RecordEvent) (RecordEvent, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ev.Seq = l.seq + 1
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	ev.EngagementID = l.scrubString(ev.EngagementID)
	ev.SessionID = l.scrubString(ev.SessionID)
	ev.SandboxID = l.scrubString(ev.SandboxID)
	ev.StepID = l.scrubString(ev.StepID)
	ev.Data = scrubData(ev.Data, l.scrubString)
	ev.PrevHash = l.last
	ev.EntryHash = ""
	sum, canonical, err := hashEvent(ev)
	if err != nil {
		return RecordEvent{}, err
	}
	ev.EntryHash = sum
	line, err := canonicalWithHash(canonical, sum)
	if err != nil {
		return RecordEvent{}, err
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return RecordEvent{}, err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return RecordEvent{}, err
	}
	l.seq = ev.Seq
	l.last = ev.EntryHash
	return ev, nil
}

// Events returns the chain in order.
func (l *Log) Events() ([]RecordEvent, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return readEvents(l.path)
}

// Verify checks this log file.
func (l *Log) Verify() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return VerifyLog(l.path)
}

// VerifyLog recomputes every entry_hash and checks the prev_hash links and seq.
func VerifyLog(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var prev string
	var seq int64
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var generic map[string]any
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&generic); err != nil {
			return fmt.Errorf("recorder: line %d: %w", lineNo, err)
		}
		got, _ := generic["entry_hash"].(string)
		prevField, _ := generic["prev_hash"].(string)
		if prevField != prev {
			return fmt.Errorf("recorder: line %d: prev_hash break", lineNo)
		}
		delete(generic, "entry_hash")
		canonical, err := marshalCanonical(generic)
		if err != nil {
			return err
		}
		sum := chainHash(prevField, canonical)
		if sum != got {
			return fmt.Errorf("recorder: line %d: hash mismatch", lineNo)
		}
		seqNum, err := numberInt(generic["seq"])
		if err != nil || seqNum != seq+1 {
			return fmt.Errorf("recorder: line %d: seq break", lineNo)
		}
		seq = seqNum
		prev = got
	}
	return sc.Err()
}

// TrafficQuery filters scrubbed HTTP events.
type TrafficQuery struct {
	Host         string
	PathContains string
	Status       int
	Limit        int
}

// SearchTraffic returns scrubbed HTTP exchanges. Secrets are masked again on read.
func (l *Log) SearchTraffic(q TrafficQuery) ([]TrafficRecord, error) {
	events, err := l.Events()
	if err != nil {
		return nil, err
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	}
	var out []TrafficRecord
	for _, ev := range events {
		if ev.Kind != EventHTTP {
			continue
		}
		rec, ok := trafficFrom(ev, l.scrubString)
		if !ok {
			continue
		}
		if q.Host != "" && !strings.Contains(rec.URL, q.Host) {
			continue
		}
		if q.PathContains != "" && !strings.Contains(rec.URL, q.PathContains) {
			continue
		}
		if q.Status != 0 && rec.Status != q.Status {
			continue
		}
		out = append(out, rec)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// GetTraffic returns one scrubbed exchange by id.
func (l *Log) GetTraffic(id string) (TrafficRecord, error) {
	events, err := l.Events()
	if err != nil {
		return TrafficRecord{}, err
	}
	for _, ev := range events {
		if ev.Kind != EventHTTP {
			continue
		}
		rec, ok := trafficFrom(ev, l.scrubString)
		if ok && rec.ID == id {
			return rec, nil
		}
	}
	return TrafficRecord{}, fmt.Errorf("recorder: traffic %s not found", id)
}

func (l *Log) scrubString(s string) string {
	if l.scrub == nil || s == "" {
		return s
	}
	return l.scrub.Scrub(s)
}

func hashEvent(ev RecordEvent) (string, []byte, error) {
	payload := eventMap(ev)
	delete(payload, "entry_hash")
	canonical, err := marshalCanonical(payload)
	if err != nil {
		return "", nil, err
	}
	return chainHash(ev.PrevHash, canonical), canonical, nil
}

func canonicalWithHash(canonical []byte, sum string) ([]byte, error) {
	var payload map[string]any
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		return nil, err
	}
	payload["entry_hash"] = sum
	return marshalCanonical(payload)
}

func chainHash(prev string, canonical []byte) string {
	mac := sha256.Sum256([]byte(prev + "|" + string(canonical)))
	return hex.EncodeToString(mac[:])
}

func eventMap(ev RecordEvent) map[string]any {
	m := map[string]any{
		"seq":           ev.Seq,
		"ts":            ev.Timestamp.UTC().Format(time.RFC3339Nano),
		"engagement_id": ev.EngagementID,
		"session_id":    ev.SessionID,
		"sandbox_id":    ev.SandboxID,
		"kind":          string(ev.Kind),
		"data":          normalizeData(ev.Data),
		"prev_hash":     ev.PrevHash,
	}
	if ev.StepID != "" {
		m["step_id"] = ev.StepID
	}
	if ev.EntryHash != "" {
		m["entry_hash"] = ev.EntryHash
	}
	return m
}

func normalizeData(v any) any {
	if v == nil {
		return map[string]any{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return map[string]any{}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return map[string]any{}
	}
	return out
}

func scrubData(v any, scrub func(string) string) any {
	norm := normalizeData(v)
	return scrubAny(norm, scrub)
}

func scrubAny(v any, scrub func(string) string) any {
	switch t := v.(type) {
	case string:
		return scrub(t)
	case map[string]any:
		for k, val := range t {
			t[k] = scrubAny(val, scrub)
		}
		return t
	case []any:
		for i := range t {
			t[i] = scrubAny(t[i], scrub)
		}
		return t
	default:
		return v
	}
}

func marshalCanonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		buf.Write(b)
	case json.Number:
		buf.WriteString(t.String())
	case float64:
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		buf.Write(b)
	case int:
		fmt.Fprintf(buf, "%d", t)
	case int64:
		fmt.Fprintf(buf, "%d", t)
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, t[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		var nested any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&nested); err != nil {
			return err
		}
		return writeCanonical(buf, nested)
	}
	return nil
}

func readEvents(path string) ([]RecordEvent, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []RecordEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev RecordEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, sc.Err()
}

func numberInt(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		return n.Int64()
	case float64:
		return int64(n), nil
	case int64:
		return n, nil
	case int:
		return int64(n), nil
	default:
		return 0, fmt.Errorf("bad seq")
	}
}

func trafficFrom(ev RecordEvent, scrub func(string) string) (TrafficRecord, bool) {
	raw, err := json.Marshal(ev.Data)
	if err != nil {
		return TrafficRecord{}, false
	}
	var data struct {
		TrafficID string `json:"traffic_id"`
		Method    string `json:"method"`
		URL       string `json:"url"`
		Status    int    `json:"status"`
		ReqBody   string `json:"req_body"`
		RespBody  string `json:"resp_body"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return TrafficRecord{}, false
	}
	id := data.TrafficID
	if id == "" {
		id = fmt.Sprintf("t-%d", ev.Seq)
	}
	return TrafficRecord{
		ID:       id,
		Method:   scrub(data.Method),
		URL:      scrub(data.URL),
		Status:   data.Status,
		ReqBody:  scrub(data.ReqBody),
		RespBody: scrub(data.RespBody),
	}, true
}
