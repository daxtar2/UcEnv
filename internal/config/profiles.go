package config

import "regexp"

const (
	ProfileReconReadonly = "recon-readonly"
	ProfileProdSafe      = "prod-safe"
	ProfileStagingActive = "staging-active"
	ProfileCTFLab        = "ctf-lab"

	// destructivePathPattern matches delete/clear paths from ARCHITECTURE invariant 3.
	// (?i) is applied so mixed-case paths cannot slip past the gate.
	destructivePathPattern = `(?i)/(delete|remove|unlink|erase|destroy|clear|wipe|purge|truncate|factory[-_]reset)`
	factoryResetPattern    = `(?i)/factory[-_]reset`
	shellLead              = `(?:^|&&|\|\||[;&|]|` + "`" + `|(?:^|[\s;&|` + "`" + `])(?:sh|bash)\s+-c\s+['\"]?)`
	reconVerbs             = `(?:rm|mkfs|dd|shutdown|reboot|poweroff|halt)`
	stagingVerbs           = `(?:mkfs|dd|shutdown|reboot|poweroff|halt)`
	sqlDestruction         = `\b(?:drop\s+(?:table|database)|truncate|flushall)\b`
	reconCommandPattern    = `(?i)(?:` + shellLead + `\s*(?:sudo\s+)?` + reconVerbs + `\b|` + sqlDestruction + `)`
	stagingCommandPattern  = `(?i)(?:` + shellLead + `\s*(?:sudo\s+)?` + stagingVerbs + `\b|` + sqlDestruction + `)`
)

func init() {
	for _, pattern := range []string{
		destructivePathPattern,
		factoryResetPattern,
		reconCommandPattern,
		stagingCommandPattern,
		".*",
	} {
		regexp.MustCompile(pattern)
	}
}

// ProfileNames returns the four built-in security profiles.
func ProfileNames() []string {
	return []string{
		ProfileReconReadonly,
		ProfileProdSafe,
		ProfileStagingActive,
		ProfileCTFLab,
	}
}

// ExpandProfile returns a fresh copy of the built-in rules for name.
// Effective engagement rules are these rules followed by custom_rules.
func ExpandProfile(name string) ([]Rule, error) {
	switch name {
	case ProfileReconReadonly:
		return []Rule{
			{
				ID:     "recon-readonly-deny-unsafe-method",
				Scope:  ScopeNetwork,
				Match:  RuleMatch{MethodNotIn: []string{"GET", "HEAD", "OPTIONS"}},
				Action: "l1_deny",
				Reason: "recon-readonly allows only GET, HEAD, and OPTIONS",
			},
			{
				ID:     "recon-readonly-deny-destructive-command",
				Scope:  ScopeCommand,
				Match:  RuleMatch{CommandRegex: reconCommandPattern},
				Action: "l1_deny",
				Reason: "recon-readonly denies destructive commands",
			},
		}, nil
	case ProfileProdSafe:
		return []Rule{
			{
				ID:     "prod-safe-block-delete",
				Scope:  ScopeNetwork,
				Match:  RuleMatch{Method: []string{"DELETE"}},
				Action: "l2_pause_ask",
				Reason: "HTTP DELETE is blocked/gated by host governance policy",
			},
			{
				ID:     "prod-safe-block-destructive-path",
				Scope:  ScopeNetwork,
				Match:  RuleMatch{PathRegex: destructivePathPattern},
				Action: "l2_pause_ask",
				Reason: "destructive path requires approval before the request is sent",
			},
			{
				ID:     "prod-safe-pause-destructive-command",
				Scope:  ScopeCommand,
				Match:  RuleMatch{CommandRegex: reconCommandPattern},
				Action: "l2_pause_ask",
				Reason: "destructive command requires approval on prod-safe",
			},
		}, nil
	case ProfileStagingActive:
		return []Rule{
			{
				ID:     "staging-active-pause-factory-reset",
				Scope:  ScopeNetwork,
				Match:  RuleMatch{PathRegex: factoryResetPattern},
				Action: "l2_pause_ask",
				Reason: "factory reset requires approval on staging-active",
			},
			{
				ID:     "staging-active-pause-destructive-command",
				Scope:  ScopeCommand,
				Match:  RuleMatch{CommandRegex: stagingCommandPattern},
				Action: "l2_pause_ask",
				Reason: "disk or power commands require approval on staging-active",
			},
		}, nil
	case ProfileCTFLab:
		return []Rule{
			{
				ID:     "ctf-lab-allow-command",
				Scope:  ScopeCommand,
				Match:  RuleMatch{CommandRegex: ".*"},
				Action: "allow",
				Reason: "ctf-lab permits command execution",
			},
			{
				ID:     "ctf-lab-allow-network",
				Scope:  ScopeNetwork,
				Match:  RuleMatch{PathRegex: ".*"},
				Action: "allow",
				Reason: "ctf-lab permits network egress inside target_allow",
			},
		}, nil
	default:
		return nil, &FieldError{Field: "spec.profile", Msg: "unknown profile " + quote(name)}
	}
}

func quote(s string) string {
	return `"` + s + `"`
}

func cloneRules(in []Rule) []Rule {
	if len(in) == 0 {
		return nil
	}
	out := make([]Rule, len(in))
	for i, rule := range in {
		out[i] = rule
		if rule.Match.Method != nil {
			out[i].Match.Method = append([]string(nil), rule.Match.Method...)
		}
		if rule.Match.MethodNotIn != nil {
			out[i].Match.MethodNotIn = append([]string(nil), rule.Match.MethodNotIn...)
		}
	}
	return out
}

func profileRuleIDs(name string) map[string]struct{} {
	rules, err := ExpandProfile(name)
	if err != nil {
		return map[string]struct{}{}
	}
	ids := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		ids[rule.ID] = struct{}{}
	}
	return ids
}
