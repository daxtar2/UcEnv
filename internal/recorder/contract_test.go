package recorder

import (
	"encoding/json"
	"testing"
	"time"
)

func TestRecordAndReplayJSON(t *testing.T) {
	if EventCommand != "command_exec" || EventHTTP != "http_exchange" || EventPolicyBlock != "policy_block" ||
		EventCredExfilBlock != "cred_exfil_block" || EventHITL != "hitl_decision" || EventHealthTrip != "health_circuit_trip" ||
		EventLoopBreak != "loop_breaker_trip" || EventSnapshot != "snapshot_op" {
		t.Fatal("event kinds drifted")
	}
	ev := RecordEvent{
		Seq: 7, Timestamp: time.Unix(1, 0).UTC(), EngagementID: "eng", SessionID: "sess",
		SandboxID: "sb", StepID: "step", Kind: EventCommand, Data: map[string]string{"cmd": "id"},
		PrevHash: "prev", EntryHash: "hash",
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var back RecordEvent
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Seq != 7 || back.Kind != EventCommand || back.EntryHash != "hash" || back.PrevHash != "prev" || back.StepID != "step" {
		t.Fatalf("%+v", back)
	}
	spec := ReplaySpec{
		EngagementID: "eng", SnapshotID: "snap_init", Kind: "http_sequence",
		Script: "echo hi", Interpreter: "bash", TimeoutSec: 5,
		Baseline:   &ReplayHTTPReq{Method: "GET", URL: "https://staging.example.com/", Headers: map[string]string{"Accept": "text/plain"}},
		Requests:   []ReplayHTTPReq{{Method: "POST", URL: "https://staging.example.com/api", Body: "{}"}},
		Assertions: []ReplayAssertion{{Type: "status_code", Expected: "200"}},
	}
	specRaw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var specBack ReplaySpec
	if err := json.Unmarshal(specRaw, &specBack); err != nil {
		t.Fatal(err)
	}
	if specBack.Kind != "http_sequence" || specBack.Baseline.Method != "GET" || specBack.Requests[0].Body != "{}" || specBack.Assertions[0].Expected != "200" {
		t.Fatalf("%+v", specBack)
	}
	result := ReplayResult{
		ReplayID: "r1", Verified: true, ExitCode: 2, Stdout: "out", Stderr: "err",
		BaselineTraffic: &TrafficRecord{}, AttackTraffic: []TrafficRecord{{}},
		DiffSummary: "diff", AssertionResults: []AssertionCheck{{}}, DurationMs: 15,
	}
	resultRaw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var resultBack ReplayResult
	if err := json.Unmarshal(resultRaw, &resultBack); err != nil {
		t.Fatal(err)
	}
	if resultBack.ReplayID != "r1" || !resultBack.Verified || resultBack.ExitCode != 2 || resultBack.DurationMs != 15 || resultBack.BaselineTraffic == nil || len(resultBack.AttackTraffic) != 1 {
		t.Fatalf("%+v", resultBack)
	}
}
