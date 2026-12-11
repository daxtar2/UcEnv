package policy

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Handler serves the local HITL API.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/hitl/pending", s.handlePending)
	mux.HandleFunc("/api/v1/hitl/", s.handleDecide)
	return mux
}

func (s *Service) handlePending(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": s.ListPending()})
}

func (s *Service) handleDecide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/hitl/")
	id, action, ok := strings.Cut(path, "/")
	if !ok || action != "decide" || id == "" {
		http.NotFound(w, r)
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Feedback string `json:"feedback"`
		Operator string `json:"operator"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	err := s.Decide(ApprovalResolution{
		RequestID: id,
		Decision:  HITLDecision(body.Decision),
		Feedback:  body.Feedback,
		Operator:  body.Operator,
		DecidedAt: time.Now(),
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrNotPending) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"request_id": id, "decision": body.Decision})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
