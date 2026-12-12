package policy

import "regexp"

const (
	ProfileReconReadonly = "recon-readonly"
	ProfileProdSafe      = "prod-safe"
	ProfileStagingActive = "staging-active"
	ProfileCTFLab        = "ctf-lab"

	destructivePathPattern = `(?i)/(delete|remove|unlink|erase|destroy|clear|wipe|purge|truncate|factory[-_]reset)`
	factoryResetPattern    = `(?i)/factory[-_]reset`
	// shellLead matches the start of a command or a position after a shell
	// operator or an sh/bash -c introduction. A plain "echo rm" does not match.
	shellLead             = `(?:^|&&|\|\||[;&|]|` + "`" + `|(?:^|[\s;&|` + "`" + `])(?:sh|bash)\s+-c\s+['\"]?)`
	reconVerbs            = `(?:rm|mkfs|dd|shutdown|reboot|poweroff|halt)`
	stagingVerbs          = `(?:mkfs|dd|shutdown|reboot|poweroff|halt)`
	sqlDestruction        = `\b(?:drop\s+(?:table|database)|truncate|flushall)\b`
	reconCommandPattern   = `(?i)(?:` + shellLead + `\s*(?:sudo\s+)?` + reconVerbs + `\b|` + sqlDestruction + `)`
	stagingCommandPattern = `(?i)(?:` + shellLead + `\s*(?:sudo\s+)?` + stagingVerbs + `\b|` + sqlDestruction + `)`
)

// Rule is one command or network gate rule.
type Rule struct {
	ID           string
	Scope        string // command | network
	Methods      []string
	MethodNotIn  []string
	PathRegex    string
	CommandRegex string
	Action       Action
	Reason       string
}

// PresetRules returns the built-in rules for a profile.
func PresetRules(profile string) ([]Rule, error) {
	switch profile {
	case ProfileReconReadonly:
		return []Rule{
			{ID: "recon-readonly-deny-unsafe-method", Scope: "network", MethodNotIn: []string{"GET", "HEAD", "OPTIONS"}, Action: ActionL1Deny, Reason: "recon-readonly allows only GET, HEAD, and OPTIONS"},
			{ID: "recon-readonly-deny-destructive-command", Scope: "command", CommandRegex: reconCommandPattern, Action: ActionL1Deny, Reason: "recon-readonly denies destructive commands"},
		}, nil
	case ProfileProdSafe:
		return []Rule{
			{ID: "prod-safe-block-delete", Scope: "network", Methods: []string{"DELETE"}, Action: ActionL2PauseAsk, Reason: "HTTP DELETE is blocked/gated by host governance policy"},
			{ID: "prod-safe-block-destructive-path", Scope: "network", PathRegex: destructivePathPattern, Action: ActionL2PauseAsk, Reason: "destructive path requires approval before the request is sent"},
			{ID: "prod-safe-pause-destructive-command", Scope: "command", CommandRegex: reconCommandPattern, Action: ActionL2PauseAsk, Reason: "destructive command requires approval on prod-safe"},
		}, nil
	case ProfileStagingActive:
		return []Rule{
			{ID: "staging-active-pause-factory-reset", Scope: "network", PathRegex: factoryResetPattern, Action: ActionL2PauseAsk, Reason: "factory reset requires approval on staging-active"},
			{ID: "staging-active-pause-destructive-command", Scope: "command", CommandRegex: stagingCommandPattern, Action: ActionL2PauseAsk, Reason: "disk or power commands require approval on staging-active"},
		}, nil
	case ProfileCTFLab:
		return []Rule{
			{ID: "ctf-lab-allow-command", Scope: "command", CommandRegex: ".*", Action: ActionAllow, Reason: "ctf-lab permits command execution"},
			{ID: "ctf-lab-allow-network", Scope: "network", PathRegex: ".*", Action: ActionAllow, Reason: "ctf-lab permits network egress inside target_allow"},
		}, nil
	default:
		return nil, errUnknownProfile(profile)
	}
}

type profileError string

func errUnknownProfile(name string) error { return profileError(name) }

func (e profileError) Error() string {
	return "policy: unknown profile " + string(e)
}

type compiledRule struct {
	rule    Rule
	path    *regexp.Regexp
	command *regexp.Regexp
}

func compileRules(rules []Rule) ([]compiledRule, error) {
	out := make([]compiledRule, 0, len(rules))
	for _, rule := range rules {
		cr := compiledRule{rule: rule}
		if rule.PathRegex != "" {
			re, err := regexp.Compile(rule.PathRegex)
			if err != nil {
				return nil, err
			}
			cr.path = re
		}
		if rule.CommandRegex != "" {
			re, err := regexp.Compile(rule.CommandRegex)
			if err != nil {
				return nil, err
			}
			cr.command = re
		}
		out = append(out, cr)
	}
	return out, nil
}
