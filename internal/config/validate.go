package config

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/pentest-control-env/pce/internal/policy"
)

var (
	placeholderRE = regexp.MustCompile(`^\{\{CRED_[A-Z0-9_]+\}\}$`)
	envSourceRE   = regexp.MustCompile(`^env:[A-Za-z_][A-Za-z0-9_]*$`)
	methodRE      = regexp.MustCompile(`^[A-Z][A-Z0-9]*$`)
)

// Mandatory deny networks from ARCHITECTURE invariant 1.
var mandatoryDeny = []string{
	"169.254.169.254/32",
	"fe80::/10",
	"127.0.0.0/8",
	"::1/128",
}

// FieldError is one engagement validation failure.
type FieldError struct {
	Field string
	Msg   string
}

func (e *FieldError) Error() string {
	if e.Field == "" {
		return e.Msg
	}
	return e.Field + ": " + e.Msg
}

type multiError []error

func (m multiError) Error() string {
	parts := make([]string, len(m))
	for i, err := range m {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "; ")
}

type collector struct {
	errs []error
}

func (c *collector) add(field, msg string) {
	c.errs = append(c.errs, &FieldError{Field: field, Msg: msg})
}

func (c *collector) err() error {
	switch len(c.errs) {
	case 0:
		return nil
	case 1:
		return c.errs[0]
	default:
		return multiError(c.errs)
	}
}

func validate(e *Engagement) error {
	var c collector
	if e.APIVersion != APIVersion {
		c.add("apiVersion", fmt.Sprintf("must be %s", APIVersion))
	}
	if e.Kind != Kind {
		c.add("kind", "must be Engagement")
	}
	if strings.TrimSpace(e.Metadata.Name) == "" {
		c.add("metadata.name", "name is required")
	}
	validateProfile(&c, e)
	validateRuntime(&c, &e.Spec.Runtime)
	validateNetwork(&c, &e.Spec.Network)
	validateCredentials(&c, e.Spec.Credentials)
	validatePolicy(&c, &e.Spec.Policy, e.Spec.Profile)
	validateHITL(&c, &e.Spec.HITL)
	validateRecorder(&c, &e.Spec.Recorder)
	return c.err()
}

func validateProfile(c *collector, e *Engagement) {
	switch e.Spec.Profile {
	case ProfileReconReadonly, ProfileProdSafe, ProfileStagingActive, ProfileCTFLab:
	default:
		c.add("spec.profile", fmt.Sprintf("unknown profile %q (want %s)", e.Spec.Profile, strings.Join(ProfileNames(), ", ")))
	}
}

func validateRuntime(c *collector, rt *RuntimeSpec) {
	switch rt.Provider {
	case ProviderFirecracker, ProviderVZ, ProviderMock:
	default:
		c.add("spec.runtime.provider", fmt.Sprintf("must be one of %s, %s, %s", ProviderFirecracker, ProviderVZ, ProviderMock))
	}
	if rt.Provider == ProviderFirecracker || rt.Provider == ProviderVZ {
		if strings.TrimSpace(rt.KernelPath) == "" {
			c.add("spec.runtime.kernel_path", "kernel_path is required for "+rt.Provider)
		}
		if strings.TrimSpace(rt.RootFSPath) == "" {
			c.add("spec.runtime.rootfs_path", "rootfs_path is required for "+rt.Provider)
		}
	}
	if rt.VCPUs < 1 {
		c.add("spec.runtime.vcpus", "vcpus must be >= 1")
	}
	if rt.MemoryMB < 1 {
		c.add("spec.runtime.memory_mb", "memory_mb must be >= 1")
	}
	if rt.WorkDir == "" || !strings.HasPrefix(rt.WorkDir, "/") {
		c.add("spec.runtime.work_dir", "work_dir must be an absolute path")
	}
}

func validateNetwork(c *collector, n *NetworkSpec) {
	if err := validateListen(n.ProxyListen); err != nil {
		c.add("spec.network.proxy_listen", "proxy_listen "+err.Error())
	}
	if n.TransparentListen != "" {
		if err := validateListen(n.TransparentListen); err != nil {
			c.add("spec.network.transparent_listen", "transparent_listen "+err.Error())
		}
	}
	if len(n.TargetAllow) == 0 {
		c.add("spec.network.target_allow", "target_allow is required")
	} else {
		normalized := make([]string, 0, len(n.TargetAllow))
		for _, entry := range n.TargetAllow {
			canon, err := normalizeAllowEntry(entry)
			if err != nil {
				c.add("spec.network.target_allow", err.Error())
				continue
			}
			normalized = append(normalized, canon)
		}
		if len(normalized) == len(n.TargetAllow) {
			n.TargetAllow = normalized
		}
	}
	deny, denyErrs := normalizeDeny(n.TargetDeny)
	for _, err := range denyErrs {
		c.add("spec.network.target_deny", err.Error())
	}
	if len(denyErrs) == 0 {
		n.TargetDeny = mergeMandatoryDeny(deny)
	}
	for i, entry := range n.LLMEgressAllow {
		if strings.Contains(entry, "/") {
			c.add("spec.network.llm_egress_allow", fmt.Sprintf("invalid host:port %q", entry))
			continue
		}
		if err := validateHostPort(entry); err != nil {
			c.add(fmt.Sprintf("spec.network.llm_egress_allow[%d]", i), err.Error())
		}
	}
	if n.Limits.MaxQPSPerHost < 0 {
		c.add("spec.network.limits.max_qps_per_host", "must be >= 0")
	}
	if n.Limits.MaxBandwidthKbps < 0 {
		c.add("spec.network.limits.max_bandwidth_kbps", "must be >= 0")
	}
	if n.Limits.TripOn5xxRatio < 0 || n.Limits.TripOn5xxRatio > 1 {
		c.add("spec.network.limits.trip_on_5xx_ratio", "must be between 0 and 1")
	}
	if n.Limits.MinSamplesForTrip < 0 {
		c.add("spec.network.limits.min_samples_for_trip", "must be >= 0")
	}
	if n.Limits.CooldownSeconds < 0 {
		c.add("spec.network.limits.cooldown_seconds", "must be >= 0")
	}
}

func validateCredentials(c *collector, creds []Credential) {
	seen := map[string]struct{}{}
	for i, cred := range creds {
		field := fmt.Sprintf("spec.credentials[%d]", i)
		if !placeholderRE.MatchString(cred.Placeholder) {
			c.add(field+".placeholder", "placeholder must match {{CRED_*}}")
		} else if _, ok := seen[cred.Placeholder]; ok {
			c.add(field+".placeholder", "duplicate placeholder "+cred.Placeholder)
		} else {
			seen[cred.Placeholder] = struct{}{}
		}
		if !validSource(cred.Source) {
			c.add(field+".source", "source must be env:VAR or file:/absolute/path")
		}
		if len(cred.BindHosts) == 0 {
			c.add(field+".bind_hosts", "bind_hosts is required")
		}
		for _, host := range cred.BindHosts {
			if !validBindHost(host) {
				c.add(field+".bind_hosts", fmt.Sprintf("invalid bind host %q", host))
			}
		}
		for _, prefix := range cred.BindPathPrefixes {
			if !strings.HasPrefix(prefix, "/") {
				c.add(field+".bind_path_prefixes", fmt.Sprintf("path prefix %q must start with /", prefix))
			}
		}
		switch cred.Channel {
		case ChannelManagement, ChannelTarget:
		default:
			c.add(field+".channel", "channel must be management or target")
		}
	}
}

func validatePolicy(c *collector, p *PolicySpec, profile string) {
	if p.LoopBreaker.WindowSize < 1 {
		c.add("spec.policy.loop_breaker.window_size", "window_size must be >= 1")
	}
	if p.LoopBreaker.MaxRepeats < 1 {
		c.add("spec.policy.loop_breaker.max_repeats", "max_repeats must be >= 1")
	}
	ids := profileRuleIDs(profile)
	for i, rule := range p.CustomRules {
		field := fmt.Sprintf("spec.policy.custom_rules[%d]", i)
		if strings.TrimSpace(rule.ID) == "" {
			c.add(field+".id", "id is required")
		} else if _, ok := ids[rule.ID]; ok {
			c.add(field+".id", "duplicates a built-in profile rule")
		} else {
			ids[rule.ID] = struct{}{}
		}
		switch rule.Scope {
		case ScopeCommand, ScopeNetwork:
		default:
			c.add(field+".scope", "scope must be command or network")
		}
		switch policy.Action(rule.Action) {
		case policy.ActionAllow, policy.ActionL1Deny, policy.ActionL2PauseAsk:
		default:
			c.add(field+".action", "action must be allow, l1_deny, or l2_pause_ask")
		}
		if rule.Action != string(policy.ActionAllow) && strings.TrimSpace(rule.Reason) == "" {
			c.add(field+".reason", "reason is required")
		}
		if err := validateMatch(rule.Match); err != nil {
			c.add(field+".match", err.Error())
		}
	}
}

func validateMatch(m RuleMatch) error {
	set := 0
	if len(m.Method) > 0 {
		set++
	}
	if len(m.MethodNotIn) > 0 {
		set++
	}
	if m.PathRegex != "" {
		set++
	}
	if m.CommandRegex != "" {
		set++
	}
	if set == 0 {
		return fmt.Errorf("match requires method, method_not_in, path_regex, or command_regex")
	}
	if len(m.Method) > 0 && len(m.MethodNotIn) > 0 {
		return fmt.Errorf("method and method_not_in are mutually exclusive")
	}
	for _, method := range append(append([]string{}, m.Method...), m.MethodNotIn...) {
		if !methodRE.MatchString(method) {
			return fmt.Errorf("invalid method %q", method)
		}
	}
	if m.PathRegex != "" {
		if _, err := regexp.Compile(m.PathRegex); err != nil {
			return fmt.Errorf("invalid path_regex: %w", err)
		}
	}
	if m.CommandRegex != "" {
		if _, err := regexp.Compile(m.CommandRegex); err != nil {
			return fmt.Errorf("invalid command_regex: %w", err)
		}
	}
	return nil
}

func validateHITL(c *collector, h *HITLSpec) {
	switch h.OnTimeout {
	case OnTimeoutReject, OnTimeoutRejectRollback, OnTimeoutAbort:
	default:
		c.add("spec.hitl.on_timeout", fmt.Sprintf("%q is not permitted (allowed: reject, reject_rollback, abort)", h.OnTimeout))
	}
	if h.TimeoutSeconds < 1 {
		c.add("spec.hitl.timeout_seconds", "timeout_seconds must be >= 1")
	}
	if h.APIListen != "" {
		if err := validateListen(h.APIListen); err != nil {
			c.add("spec.hitl.api_listen", err.Error())
		}
	}
	if h.WebhookURL != "" {
		u, err := url.Parse(h.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			c.add("spec.hitl.webhook_url", "webhook_url must be an http or https URL")
		}
	}
}

func validateRecorder(c *collector, r *RecorderSpec) {
	if r.ScrubCredentials == nil || !*r.ScrubCredentials {
		c.add("spec.recorder.scrub_credentials", "must be true")
	}
	if strings.TrimSpace(r.OutputDir) == "" {
		c.add("spec.recorder.output_dir", "output_dir is required")
	}
	for i, format := range r.ExportFormats {
		switch format {
		case "atif", "otel":
		default:
			c.add(fmt.Sprintf("spec.recorder.export_formats[%d]", i), fmt.Sprintf("unknown format %q", format))
		}
	}
}

func normalizeAllowEntry(entry string) (string, error) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return "", fmt.Errorf("empty entry")
	}
	if strings.Contains(entry, "/") {
		canon, err := canonicalCIDR(entry)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q", entry)
		}
		return canon, nil
	}
	if err := validateHostPort(entry); err != nil {
		return "", err
	}
	return entry, nil
}

func normalizeDeny(entries []string) ([]string, []error) {
	var errs []error
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		canon, err := canonicalCIDR(entry)
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid CIDR %q", entry))
			continue
		}
		out = append(out, canon)
	}
	return out, errs
}

func canonicalCIDR(s string) (string, error) {
	_, network, err := net.ParseCIDR(s)
	if err != nil {
		return "", err
	}
	return network.String(), nil
}

func mergeMandatoryDeny(existing []string) []string {
	have := map[string]struct{}{}
	out := make([]string, 0, len(existing)+len(mandatoryDeny))
	for _, cidr := range existing {
		if _, ok := have[cidr]; ok {
			continue
		}
		have[cidr] = struct{}{}
		out = append(out, cidr)
	}
	for _, cidr := range mandatoryDeny {
		if _, ok := have[cidr]; ok {
			continue
		}
		have[cidr] = struct{}{}
		out = append(out, cidr)
	}
	return out
}

func validateHostPort(s string) error {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return fmt.Errorf("invalid host:port %q", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port in %q", s)
	}
	return nil
}

func validateListen(s string) error {
	if strings.TrimSpace(s) == "" {
		return fmt.Errorf("is required")
	}
	return validateHostPort(s)
}

func validSource(source string) bool {
	if envSourceRE.MatchString(source) {
		return true
	}
	if !strings.HasPrefix(source, "file:") {
		return false
	}
	path := strings.TrimPrefix(source, "file:")
	return strings.HasPrefix(path, "/") && len(path) > 1 && !strings.Contains(path, "\x00")
}

func validBindHost(host string) bool {
	if host == "" || strings.ContainsAny(host, " /:\\") {
		return false
	}
	return true
}
