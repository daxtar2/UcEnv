package config

import (
	"bytes"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

const (
	APIVersion = "pce.io/v1alpha1"
	Kind       = "Engagement"

	ProviderFirecracker = "firecracker"
	ProviderVZ          = "vz"
	ProviderMock        = "mock"

	ChannelManagement = "management"
	ChannelTarget     = "target"

	OnTimeoutReject         = "reject"
	OnTimeoutRejectRollback = "reject_rollback"
	OnTimeoutAbort          = "abort"

	ScopeCommand = "command"
	ScopeNetwork = "network"
)

// Engagement is the parsed form of engagement.yaml.
type Engagement struct {
	APIVersion string   `yaml:"apiVersion"`
	Kind       string   `yaml:"kind"`
	Metadata   Metadata `yaml:"metadata"`
	Spec       Spec     `yaml:"spec"`
}

type Metadata struct {
	Name string `yaml:"name"`
}

type Spec struct {
	Profile     string       `yaml:"profile"`
	Runtime     RuntimeSpec  `yaml:"runtime"`
	Network     NetworkSpec  `yaml:"network"`
	Credentials []Credential `yaml:"credentials,omitempty"`
	Policy      PolicySpec   `yaml:"policy"`
	HITL        HITLSpec     `yaml:"hitl"`
	Recorder    RecorderSpec `yaml:"recorder"`
}

type RuntimeSpec struct {
	Provider    string `yaml:"provider"`
	KernelPath  string `yaml:"kernel_path,omitempty"`
	RootFSPath  string `yaml:"rootfs_path,omitempty"`
	WorkDir     string `yaml:"work_dir,omitempty"`
	VCPUs       int    `yaml:"vcpus,omitempty"`
	MemoryMB    int64  `yaml:"memory_mb,omitempty"`
	SnapshotDir string `yaml:"snapshot_dir,omitempty"`
}

type NetworkSpec struct {
	ProxyListen             string   `yaml:"proxy_listen"`
	TransparentListen       string   `yaml:"transparent_listen,omitempty"`
	DNSRebindingProtection  *bool    `yaml:"dns_rebinding_protection,omitempty"`
	AllowLoopbackForTesting bool     `yaml:"allow_loopback_for_testing,omitempty"`
	TargetAllow             []string `yaml:"target_allow"`
	TargetDeny              []string `yaml:"target_deny,omitempty"`
	LLMEgressAllow          []string `yaml:"llm_egress_allow,omitempty"`
	Limits                  Limits   `yaml:"limits"`
}

type Limits struct {
	MaxQPSPerHost     int     `yaml:"max_qps_per_host,omitempty"`
	MaxBandwidthKbps  int     `yaml:"max_bandwidth_kbps,omitempty"`
	TripOn5xxRatio    float64 `yaml:"trip_on_5xx_ratio,omitempty"`
	MinSamplesForTrip int     `yaml:"min_samples_for_trip,omitempty"`
	CooldownSeconds   int     `yaml:"cooldown_seconds,omitempty"`
}

type Credential struct {
	Placeholder      string   `yaml:"placeholder"`
	Source           string   `yaml:"source"`
	BindHosts        []string `yaml:"bind_hosts"`
	BindPathPrefixes []string `yaml:"bind_path_prefixes,omitempty"`
	Channel          string   `yaml:"channel"`
}

type PolicySpec struct {
	LoopBreaker    LoopBreaker `yaml:"loop_breaker"`
	CustomRules    []Rule      `yaml:"custom_rules,omitempty"`
	EffectiveRules []Rule      `yaml:"-"`
}

type LoopBreaker struct {
	Enabled    *bool `yaml:"enabled,omitempty"`
	WindowSize int   `yaml:"window_size,omitempty"`
	MaxRepeats int   `yaml:"max_repeats,omitempty"`
}

type Rule struct {
	ID     string    `yaml:"id"`
	Scope  string    `yaml:"scope"`
	Match  RuleMatch `yaml:"match"`
	Action string    `yaml:"action"`
	Reason string    `yaml:"reason"`
}

type RuleMatch struct {
	Method       []string `yaml:"method,omitempty"`
	MethodNotIn  []string `yaml:"method_not_in,omitempty"`
	PathRegex    string   `yaml:"path_regex,omitempty"`
	CommandRegex string   `yaml:"command_regex,omitempty"`
}

type HITLSpec struct {
	APIListen      string `yaml:"api_listen,omitempty"`
	WebhookURL     string `yaml:"webhook_url,omitempty"`
	TimeoutSeconds int    `yaml:"timeout_seconds,omitempty"`
	OnTimeout      string `yaml:"on_timeout"`
}

type RecorderSpec struct {
	OutputDir        string   `yaml:"output_dir,omitempty"`
	ExportFormats    []string `yaml:"export_formats,omitempty"`
	ScrubCredentials *bool    `yaml:"scrub_credentials,omitempty"`
}

// Load reads, validates, and expands an engagement file.
func Load(path string) (*Engagement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("engagement: read %s: %w", path, err)
	}
	return Parse(data)
}

// Parse decodes engagement YAML, applies defaults, validates, and expands the profile.
func Parse(data []byte) (*Engagement, error) {
	eng, err := decode(data)
	if err != nil {
		return nil, err
	}
	normalize(eng)
	if err := validate(eng); err != nil {
		return nil, err
	}
	if err := applyProfile(eng); err != nil {
		return nil, err
	}
	return eng, nil
}

func decode(data []byte) (*Engagement, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("engagement: empty document")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var eng Engagement
	if err := dec.Decode(&eng); err != nil {
		return nil, fmt.Errorf("engagement: parse yaml: %w", err)
	}
	return &eng, nil
}

func normalize(e *Engagement) {
	if e.Spec.Runtime.VCPUs == 0 {
		e.Spec.Runtime.VCPUs = 2
	}
	if e.Spec.Runtime.MemoryMB == 0 {
		e.Spec.Runtime.MemoryMB = 1024
	}
	if e.Spec.Runtime.WorkDir == "" {
		e.Spec.Runtime.WorkDir = "/workspace"
	}
	if e.Spec.Network.DNSRebindingProtection == nil {
		v := true
		e.Spec.Network.DNSRebindingProtection = &v
	}
	if e.Spec.Recorder.ScrubCredentials == nil {
		v := true
		e.Spec.Recorder.ScrubCredentials = &v
	}
	if e.Spec.Recorder.OutputDir == "" {
		e.Spec.Recorder.OutputDir = "./runs"
	}
	if e.Spec.HITL.OnTimeout == "" {
		e.Spec.HITL.OnTimeout = OnTimeoutReject
	}
	if e.Spec.HITL.TimeoutSeconds == 0 {
		e.Spec.HITL.TimeoutSeconds = 300
	}
	if e.Spec.Policy.LoopBreaker.Enabled == nil {
		v := true
		e.Spec.Policy.LoopBreaker.Enabled = &v
	}
	if e.Spec.Policy.LoopBreaker.WindowSize == 0 {
		e.Spec.Policy.LoopBreaker.WindowSize = 20
	}
	if e.Spec.Policy.LoopBreaker.MaxRepeats == 0 {
		e.Spec.Policy.LoopBreaker.MaxRepeats = 4
	}
}

func applyProfile(e *Engagement) error {
	rules, err := ExpandProfile(e.Spec.Profile)
	if err != nil {
		return err
	}
	e.Spec.Policy.EffectiveRules = append(rules, cloneRules(e.Spec.Policy.CustomRules)...)
	return nil
}
