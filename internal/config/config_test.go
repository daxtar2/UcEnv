package config

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pentest-control-env/pce/internal/policy"
)

func TestExamples(t *testing.T) {
	for _, name := range []string{"engagement.prod-safe.yaml", "engagement.artex-wrap.yaml"} {
		t.Run(name, func(t *testing.T) {
			eng, err := Load(filepath.Join("..", "..", "examples", name))
			if err != nil {
				t.Fatal(err)
			}
			if eng.Spec.Profile != ProfileProdSafe {
				t.Fatalf("profile %s", eng.Spec.Profile)
			}
			if !*eng.Spec.Network.DNSRebindingProtection || !*eng.Spec.Recorder.ScrubCredentials {
				t.Fatalf("defaults not forced: %+v %+v", eng.Spec.Network, eng.Spec.Recorder)
			}
			ids := ruleIDs(eng.Spec.Policy.EffectiveRules)
			if _, ok := ids["prod-safe-block-delete"]; !ok {
				t.Fatalf("missing delete rule: %+v", ids)
			}
			if !contains(eng.Spec.Network.TargetDeny, "169.254.169.254/32") ||
				!contains(eng.Spec.Network.TargetDeny, "fe80::/10") ||
				!contains(eng.Spec.Network.TargetDeny, "127.0.0.0/8") ||
				!contains(eng.Spec.Network.TargetDeny, "::1/128") {
				t.Fatalf("deny list %+v", eng.Spec.Network.TargetDeny)
			}
		})
	}
}

func TestProdSafeExampleExpandsCustomRule(t *testing.T) {
	eng, err := Load(filepath.Join("..", "..", "examples", "engagement.prod-safe.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if eng.Metadata.Name != "corp-staging-audit" {
		t.Fatal(eng.Metadata.Name)
	}
	rules := eng.Spec.Policy.EffectiveRules
	if len(rules) < 4 {
		t.Fatalf("rules %+v", rules)
	}
	if rules[0].ID != "prod-safe-block-delete" || rules[0].Action != string(policy.ActionL2PauseAsk) {
		t.Fatalf("first rule %+v", rules[0])
	}
	if rules[0].Reason != "HTTP DELETE is blocked/gated by host governance policy" {
		t.Fatalf("reason %q", rules[0].Reason)
	}
	var custom Rule
	found := false
	for _, rule := range rules {
		if rule.ID == "custom-block-admin-reset" {
			custom = rule
			found = true
		}
	}
	if !found || custom.Reason != "管理员重置接口需人工确认" {
		t.Fatalf("custom %+v", custom)
	}
	if eng.Spec.Network.Limits.TripOn5xxRatio < 0.29 || eng.Spec.Network.Limits.TripOn5xxRatio > 0.31 {
		t.Fatalf("ratio %v", eng.Spec.Network.Limits.TripOn5xxRatio)
	}
	pathRule := findRule(t, rules, "prod-safe-block-destructive-path")
	re := regexp.MustCompile(pathRule.Match.PathRegex)
	for _, path := range []string{"/api/v1/delete", "/v1/remove", "/factory-reset", "/factory_reset", "/API/Clear"} {
		if !re.MatchString(path) {
			t.Fatalf("pattern %s missed %s", pathRule.Match.PathRegex, path)
		}
	}
	if re.MatchString("/api/users") {
		t.Fatal("pattern matched a safe path")
	}
}

func TestProfileExpansion(t *testing.T) {
	recon, err := ExpandProfile(ProfileReconReadonly)
	if err != nil {
		t.Fatal(err)
	}
	unsafe := findRule(t, recon, "recon-readonly-deny-unsafe-method")
	if unsafe.Action != string(policy.ActionL1Deny) || strings.Join(unsafe.Match.MethodNotIn, ",") != "GET,HEAD,OPTIONS" {
		t.Fatalf("unsafe %+v", unsafe)
	}
	cmd := findRule(t, recon, "recon-readonly-deny-destructive-command")
	cre := regexp.MustCompile(cmd.Match.CommandRegex)
	if !cre.MatchString("rm -rf /") || !cre.MatchString("sudo rm -rf /tmp") || cre.MatchString("ls") || cre.MatchString("echo rm") {
		t.Fatalf("command pattern %s", cmd.Match.CommandRegex)
	}

	staging, err := ExpandProfile(ProfileStagingActive)
	if err != nil {
		t.Fatal(err)
	}
	sre := regexp.MustCompile(findRule(t, staging, "staging-active-pause-destructive-command").Match.CommandRegex)
	if sre.MatchString("rm -rf /tmp") || !sre.MatchString("mkfs.ext4 /dev/vda") || !sre.MatchString("dd if=/dev/zero of=/dev/vda") {
		t.Fatal("staging command pattern")
	}
	factory := regexp.MustCompile(findRule(t, staging, "staging-active-pause-factory-reset").Match.PathRegex)
	if !factory.MatchString("/admin/factory-reset") || factory.MatchString("/api/delete") {
		t.Fatal("factory pattern")
	}

	ctf, err := ExpandProfile(ProfileCTFLab)
	if err != nil {
		t.Fatal(err)
	}
	if findRule(t, ctf, "ctf-lab-allow-command").Action != string(policy.ActionAllow) {
		t.Fatal("ctf command")
	}
	if findRule(t, ctf, "ctf-lab-allow-network").Action != string(policy.ActionAllow) {
		t.Fatal("ctf network")
	}
	if _, err := ExpandProfile("nope"); err == nil {
		t.Fatal("expected unknown profile error")
	}
	if got := strings.Join(ProfileNames(), ","); got != "recon-readonly,prod-safe,staging-active,ctf-lab" {
		t.Fatal(got)
	}
}

func TestStrictValidation(t *testing.T) {
	if _, err := Parse([]byte(minimalYAML())); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(string) string
		substr string
	}{
		{"missing target_allow", func(s string) string {
			return strings.Replace(s, "    target_allow:\n      - \"example.com:443\"\n", "", 1)
		}, "target_allow"},
		{"empty target_allow", func(s string) string {
			return strings.Replace(s, "target_allow:\n      - \"example.com:443\"", "target_allow: []", 1)
		}, "target_allow"},
		{"bad allow cidr", func(s string) string {
			return strings.Replace(s, "example.com:443", "10.20.30.0/99", 1)
		}, "invalid CIDR"},
		{"bad deny cidr", func(s string) string {
			return strings.Replace(s, "proxy_listen:", "target_deny: [\"not-a-cidr\"]\n    proxy_listen:", 1)
		}, "invalid CIDR"},
		{"missing bind_hosts", func(s string) string {
			return s + "  credentials:\n    - placeholder: \"{{CRED_USER_A}}\"\n      source: \"env:TOKEN\"\n      channel: target\n"
		}, "bind_hosts"},
		{"empty bind_hosts", func(s string) string {
			return s + "  credentials:\n    - placeholder: \"{{CRED_USER_A}}\"\n      source: \"env:TOKEN\"\n      bind_hosts: []\n      channel: target\n"
		}, "bind_hosts"},
		{"on_timeout allow", func(s string) string { return s + "  hitl:\n    on_timeout: allow\n" }, "not permitted"},
		{"on_timeout uppercase", func(s string) string { return s + "  hitl:\n    on_timeout: Allow\n" }, "not permitted"},
		{"scrub false", func(s string) string { return s + "  recorder:\n    scrub_credentials: false\n" }, "scrub_credentials"},
		{"unknown field", func(s string) string { return strings.Replace(s, "profile: ctf-lab", "profile: ctf-lab\n  nope: 1", 1) }, "not found"},
		{"bad profile", func(s string) string { return strings.Replace(s, "profile: ctf-lab", "profile: yolo", 1) }, "unknown profile"},
		{"bad provider", func(s string) string { return strings.Replace(s, "provider: mock", "provider: docker", 1) }, "provider"},
		{"host without port", func(s string) string { return strings.Replace(s, "example.com:443", "example.com", 1) }, "invalid host:port"},
		{"bad port", func(s string) string { return strings.Replace(s, "example.com:443", "example.com:99999", 1) }, "invalid port"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.mutate(minimalYAML())))
			if err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("err %v", err)
			}
		})
	}
}

func TestAllowedTimeoutsAndCredentialShapes(t *testing.T) {
	for _, value := range []string{"reject", "reject_rollback", "abort"} {
		doc := minimalYAML() + "  hitl:\n    on_timeout: " + value + "\n"
		eng, err := Parse([]byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", value, err)
		}
		if eng.Spec.HITL.OnTimeout != value {
			t.Fatalf("got %s", eng.Spec.HITL.OnTimeout)
		}
	}
	doc := minimalYAML() + `
  credentials:
    - placeholder: "{{CRED_USER_A}}"
      source: "file:/var/lib/pce/token"
      bind_hosts: ["staging.example.com"]
      bind_path_prefixes: ["/api/"]
      channel: target
`
	eng, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if eng.Spec.Credentials[0].Source != "file:/var/lib/pce/token" {
		t.Fatal(eng.Spec.Credentials[0].Source)
	}
}

func TestDefaultsAndCanonicalCIDR(t *testing.T) {
	doc := strings.Replace(minimalYAML(), "target_allow:\n      - \"example.com:443\"", "target_allow:\n      - \"10.20.30.0/24\"\n      - \"[2001:db8::1]:443\"\n    target_deny: [\"FE80::/10\", \"10.1.0.0/16\"]", 1)
	eng, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if eng.Spec.Runtime.VCPUs != 2 || eng.Spec.Runtime.MemoryMB != 1024 || eng.Spec.Runtime.WorkDir != "/workspace" {
		t.Fatalf("runtime %+v", eng.Spec.Runtime)
	}
	if eng.Spec.HITL.OnTimeout != OnTimeoutReject || eng.Spec.HITL.TimeoutSeconds != 300 {
		t.Fatalf("hitl %+v", eng.Spec.HITL)
	}
	if eng.Spec.Recorder.OutputDir != "./runs" || !*eng.Spec.Recorder.ScrubCredentials {
		t.Fatalf("recorder %+v", eng.Spec.Recorder)
	}
	if !*eng.Spec.Network.DNSRebindingProtection {
		t.Fatal("dns default")
	}
	if eng.Spec.Policy.LoopBreaker.WindowSize != 20 || eng.Spec.Policy.LoopBreaker.MaxRepeats != 4 || !*eng.Spec.Policy.LoopBreaker.Enabled {
		t.Fatalf("loop %+v", eng.Spec.Policy.LoopBreaker)
	}
	if !contains(eng.Spec.Network.TargetDeny, "fe80::/10") || !contains(eng.Spec.Network.TargetDeny, "10.1.0.0/16") {
		t.Fatalf("deny %+v", eng.Spec.Network.TargetDeny)
	}
	if containsCount(eng.Spec.Network.TargetDeny, "fe80::/10") != 1 {
		t.Fatalf("duplicate fe80 %+v", eng.Spec.Network.TargetDeny)
	}
	if eng.Spec.Network.TargetAllow[1] != "[2001:db8::1]:443" {
		t.Fatalf("allow %+v", eng.Spec.Network.TargetAllow)
	}
}

func TestExplicitDNSRebindingCanBeDisabled(t *testing.T) {
	doc := strings.Replace(minimalYAML(), "proxy_listen:", "dns_rebinding_protection: false\n    proxy_listen:", 1)
	eng, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if *eng.Spec.Network.DNSRebindingProtection {
		t.Fatal("expected explicit false to stick")
	}
}

func TestFirecrackerRequiresImages(t *testing.T) {
	doc := strings.Replace(minimalYAML(), "provider: mock", "provider: firecracker", 1)
	if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "kernel_path") {
		t.Fatalf("err %v", err)
	}
}

func TestRejectsBadCredentialAndRule(t *testing.T) {
	cases := []string{
		minimalYAML() + "  credentials:\n    - placeholder: \"secret\"\n      source: \"env:TOKEN\"\n      bind_hosts: [\"a.example\"]\n      channel: target\n",
		minimalYAML() + "  credentials:\n    - placeholder: \"{{CRED_A}}\"\n      source: \"literal\"\n      bind_hosts: [\"a.example\"]\n      channel: target\n",
		minimalYAML() + "  credentials:\n    - placeholder: \"{{CRED_A}}\"\n      source: \"file:relative\"\n      bind_hosts: [\"a.example\"]\n      channel: target\n",
		minimalYAML() + "  credentials:\n    - placeholder: \"{{CRED_A}}\"\n      source: \"env:TOKEN\"\n      bind_hosts: [\"http://a.example\"]\n      channel: target\n",
		minimalYAML() + "  credentials:\n    - placeholder: \"{{CRED_A}}\"\n      source: \"env:TOKEN\"\n      bind_hosts: [\"a.example\"]\n      channel: other\n",
		minimalYAML() + "  policy:\n    custom_rules:\n      - id: x\n        scope: network\n        action: l1_deny\n        reason: because\n",
		minimalYAML() + "  policy:\n    custom_rules:\n      - id: x\n        scope: network\n        match:\n          path_regex: \"(\n        action: l1_deny\n        reason: because\n",
		minimalYAML() + "  hitl:\n    webhook_url: \"ftp://example.com/hook\"\n",
		minimalYAML() + "  recorder:\n    export_formats: [\"pdf\"]\n",
	}
	for i, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Fatalf("case %d accepted invalid config", i)
		}
	}
}

func TestDuplicatePlaceholder(t *testing.T) {
	doc := minimalYAML() + `
  credentials:
    - placeholder: "{{CRED_A}}"
      source: "env:A"
      bind_hosts: ["a.example"]
      channel: target
    - placeholder: "{{CRED_A}}"
      source: "env:B"
      bind_hosts: ["b.example"]
      channel: management
`
	_, err := Parse([]byte(doc))
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatal(err)
	}
}

func TestEmptyDocument(t *testing.T) {
	if _, err := Parse(nil); err == nil {
		t.Fatal("expected empty error")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file %v", err)
	}
}

func TestFieldErrorSingle(t *testing.T) {
	_, err := Parse([]byte(strings.Replace(minimalYAML(), "target_allow:\n      - \"example.com:443\"\n", "", 1)))
	var fe *FieldError
	if !errors.As(err, &fe) {
		t.Fatalf("type %T %v", err, err)
	}
	if fe.Field != "spec.network.target_allow" {
		t.Fatal(fe.Field)
	}
}

func minimalYAML() string {
	return `apiVersion: pce.io/v1alpha1
kind: Engagement
metadata:
  name: unit
spec:
  profile: ctf-lab
  runtime:
    provider: mock
  network:
    proxy_listen: "127.0.0.1:18888"
    target_allow:
      - "example.com:443"
`
}

func ruleIDs(rules []Rule) map[string]struct{} {
	out := map[string]struct{}{}
	for _, rule := range rules {
		out[rule.ID] = struct{}{}
	}
	return out
}

func findRule(t *testing.T, rules []Rule, id string) Rule {
	t.Helper()
	for _, rule := range rules {
		if rule.ID == id {
			return rule
		}
	}
	t.Fatalf("missing rule %s", id)
	return Rule{}
}

func contains(list []string, want string) bool {
	return containsCount(list, want) > 0
}

func containsCount(list []string, want string) int {
	n := 0
	for _, item := range list {
		if item == want {
			n++
		}
	}
	return n
}
