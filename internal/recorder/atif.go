package recorder

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// ATIF is a Harbor-compatible agent trajectory.
type ATIF struct {
	SchemaVersion string     `json:"schema_version"`
	SessionID     string     `json:"session_id"`
	Agent         ATIFAgent  `json:"agent"`
	Steps         []ATIFStep `json:"steps"`
}

type ATIFAgent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ATIFStep struct {
	StepID    int64          `json:"step_id"`
	Timestamp string         `json:"timestamp"`
	Source    string         `json:"source"`
	Message   string         `json:"message"`
	ToolCalls []ATIFToolCall `json:"tool_calls,omitempty"`
}

type ATIFToolCall struct {
	ToolCallID   string         `json:"tool_call_id"`
	FunctionName string         `json:"function_name"`
	Arguments    map[string]any `json:"arguments,omitempty"`
}

// BuildATIF converts a verified chain into a Harbor ATIF document. Strings are scrubbed again.
func BuildATIF(events []RecordEvent, scrub Scrubber) ATIF {
	doc := ATIF{
		SchemaVersion: "ATIF-v1.2",
		Agent:         ATIFAgent{Name: "pentest-control-env", Version: "0.1.0"},
	}
	clean := func(s string) string {
		if scrub == nil {
			return s
		}
		return scrub.Scrub(s)
	}
	for _, ev := range events {
		if doc.SessionID == "" {
			doc.SessionID = clean(ev.SessionID)
		}
		raw, _ := json.Marshal(scrubData(ev.Data, clean))
		var args map[string]any
		_ = json.Unmarshal(raw, &args)
		doc.Steps = append(doc.Steps, ATIFStep{
			StepID:    ev.Seq,
			Timestamp: ev.Timestamp.UTC().Format(time.RFC3339Nano),
			Source:    "agent",
			Message:   clean(string(ev.Kind)),
			ToolCalls: []ATIFToolCall{{
				ToolCallID:   clean(ev.StepID),
				FunctionName: string(ev.Kind),
				Arguments:    args,
			}},
		})
	}
	if doc.Steps == nil {
		doc.Steps = []ATIFStep{}
	}
	return doc
}

// ExportATIF writes atif.json into dir.
func ExportATIF(dir string, events []RecordEvent, scrub Scrubber) (string, error) {
	doc := BuildATIF(events, scrub)
	path := filepath.Join(dir, "atif.json")
	return path, writeJSON(path, doc)
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}
