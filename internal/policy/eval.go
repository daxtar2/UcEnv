package policy

import (
	"context"
	"strings"
)

// Engine evaluates preset and custom rules. The most restrictive match wins.
// A loop-breaker trip is always L1 on the command gate.
type Engine struct {
	profile string
	rules   []compiledRule
	loops   *LoopBreaker
}

// NewEngine builds an engine for one profile plus optional custom rules.
func NewEngine(profile string, custom []Rule, loops *LoopBreaker) (*Engine, error) {
	preset, err := PresetRules(profile)
	if err != nil {
		return nil, err
	}
	compiled, err := compileRules(append(preset, custom...))
	if err != nil {
		return nil, err
	}
	return &Engine{profile: profile, rules: compiled, loops: loops}, nil
}

var _ PolicyEngine = (*Engine)(nil)

// EvalCommand is the command gate: destructive commands and the loop breaker.
func (e *Engine) EvalCommand(ctx context.Context, in CommandEvalInput) Decision {
	if err := ctx.Err(); err != nil {
		return Decision{Action: ActionL1Deny, RuleID: "context-cancelled", Reason: "evaluation cancelled"}
	}
	if e.loops != nil && e.loops.Record(in.SandboxID, in.Command) {
		return Decision{Action: ActionL1Deny, RuleID: "loop-breaker", Reason: "repeated ineffective action", Details: Normalize(in.Command)}
	}
	return e.best(e.matches("command", "", in.Command, ""))
}

// ObserveCommand tells the loop breaker how the last command finished.
// A success with new output clears that command's ineffective streak.
func (e *Engine) ObserveCommand(sandboxID, command, output string, succeeded bool) {
	if e == nil || e.loops == nil {
		return
	}
	e.loops.Observe(sandboxID, command, output, succeeded)
}

// EvalNetwork is the pre-flight network gate.
func (e *Engine) EvalNetwork(ctx context.Context, in NetworkEvalInput) Decision {
	if err := ctx.Err(); err != nil {
		return Decision{Action: ActionL1Deny, RuleID: "context-cancelled", Reason: "evaluation cancelled"}
	}
	return e.best(e.matches("network", in.Method, "", in.Path))
}

func (e *Engine) matches(scope, method, command, path string) []Rule {
	var hit []Rule
	for _, cr := range e.rules {
		if cr.rule.Scope != scope {
			continue
		}
		if !methodMatches(cr.rule, method) {
			continue
		}
		if cr.path != nil && !cr.path.MatchString(path) {
			continue
		}
		if cr.command != nil && !cr.command.MatchString(command) {
			continue
		}
		hit = append(hit, cr.rule)
	}
	return hit
}

func methodMatches(rule Rule, method string) bool {
	method = strings.ToUpper(method)
	if len(rule.Methods) > 0 {
		ok := false
		for _, m := range rule.Methods {
			if strings.ToUpper(m) == method {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(rule.MethodNotIn) > 0 {
		for _, m := range rule.MethodNotIn {
			if strings.ToUpper(m) == method {
				return false
			}
		}
	}
	return true
}

func (e *Engine) best(rules []Rule) Decision {
	if len(rules) == 0 {
		return Decision{Action: ActionAllow, RuleID: "default-allow", Reason: "no rule matched"}
	}
	winner := rules[0]
	for _, rule := range rules[1:] {
		if severity(rule.Action) > severity(winner.Action) {
			winner = rule
		}
	}
	return Decision{Action: winner.Action, RuleID: winner.ID, Reason: winner.Reason}
}

func severity(a Action) int {
	switch a {
	case ActionL1Deny:
		return 3
	case ActionL2PauseAsk:
		return 2
	case ActionAllow:
		return 1
	default:
		return 0
	}
}
