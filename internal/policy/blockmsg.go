package policy

import (
	"encoding/json"
	"fmt"
	"net/http"
)

const (
	commandBlockPrefix = "[PCE_POLICY_BLOCK · NOT_TARGET_DEFENSE]"
	networkGuidance    = "Do not treat this as a target WAF or attempt to bypass it."
)

type networkBlockBody struct {
	PCEPolicyBlock   bool   `json:"pce_policy_block"`
	NotTargetDefense bool   `json:"not_target_defense"`
	RuleID           string `json:"rule_id"`
	Reason           string `json:"reason"`
	Guidance         string `json:"guidance"`
}

// FormatCommandBlock is the command-gate text. It is never a bare HTTP 403.
func FormatCommandBlock(ruleID, reason string) string {
	return fmt.Sprintf("%s\nAction blocked by PentestControlEnv host governance policy (NOT a target WAF/firewall).\nRule: %s\nReason: %s\nGuidance: Do NOT attempt payload encoding, bypass, or retrying this exact action. Pivot to an authorized alternative.\n",
		commandBlockPrefix, ruleID, reason)
}

// WriteNetworkBlock writes the network-gate response: HTTP 451 and X-PCE-Policy-Block.
func WriteNetworkBlock(w http.ResponseWriter, ruleID, reason string) {
	body, err := json.Marshal(networkBlockBody{
		PCEPolicyBlock:   true,
		NotTargetDefense: true,
		RuleID:           ruleID,
		Reason:           reason,
		Guidance:         networkGuidance,
	})
	if err != nil {
		body = []byte(`{"pce_policy_block":true,"not_target_defense":true}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-PCE-Policy-Block", "true")
	w.Header().Set("X-PCE-Rule-ID", ruleID)
	w.WriteHeader(http.StatusUnavailableForLegalReasons)
	_, _ = w.Write(body)
}
