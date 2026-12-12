package mcp

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pentest-control-env/pce/internal/config"
	"github.com/pentest-control-env/pce/internal/network"
	"github.com/pentest-control-env/pce/internal/policy"
	"github.com/pentest-control-env/pce/internal/recorder"
	"github.com/pentest-control-env/pce/internal/runtime"
)

// Assemble builds the mode A host from an engagement and a runtime.
// It does not listen. The caller starts MCP, the proxy, and the HITL API.
func Assemble(eng *config.Engagement, rt runtime.RuntimeProvider) (*Host, error) {
	if eng == nil {
		return nil, fmt.Errorf("engagement is nil")
	}
	if rt == nil {
		return nil, fmt.Errorf("runtime is nil")
	}
	var loops *policy.LoopBreaker
	if eng.Spec.Policy.LoopBreaker.Enabled == nil || *eng.Spec.Policy.LoopBreaker.Enabled {
		loops = policy.NewLoopBreaker(eng.Spec.Policy.LoopBreaker.WindowSize, eng.Spec.Policy.LoopBreaker.MaxRepeats)
	}
	engine, err := policy.NewEngine(eng.Spec.Profile, policyRules(eng.Spec.Policy.CustomRules), loops)
	if err != nil {
		return nil, err
	}
	hitl, err := policy.NewService(rt, eng.Spec.HITL.OnTimeout, time.Duration(eng.Spec.HITL.TimeoutSeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	if eng.Spec.HITL.WebhookURL != "" {
		hitl.Notifiers = append(hitl.Notifiers, policy.WebhookNotifier{URL: eng.Spec.HITL.WebhookURL})
	}
	creds, err := loadCreds(eng.Spec.Credentials)
	if err != nil {
		return nil, err
	}
	var scrub func(string) string
	if creds != nil {
		scrub = creds.Scrub
		hitl.Scrub = creds.Scrub
	}
	dir := eng.Spec.Recorder.OutputDir
	if dir == "" {
		dir = "./runs"
	}
	logDir := filepath.Join(dir, eng.Metadata.Name)
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return nil, err
	}
	logPath := filepath.Join(logDir, "events.jsonl")
	log, err := recorder.Open(logPath, scrubberFunc(scrub))
	if err != nil {
		return nil, err
	}
	host := NewHost(rt)
	host.EngagementID = eng.Metadata.Name
	host.Engine = engine
	host.HITL = hitl
	host.Log = log
	host.LogPath = logPath
	host.Scrub = scrub
	ca, err := network.LoadOrCreateCA(filepath.Join(logDir, "ca"))
	if err != nil {
		return nil, err
	}
	host.Spec = runtime.SandboxSpec{
		EngagementID: eng.Metadata.Name,
		KernelPath:   eng.Spec.Runtime.KernelPath,
		RootFSPath:   eng.Spec.Runtime.RootFSPath,
		WorkDir:      eng.Spec.Runtime.WorkDir,
		VCPUs:        eng.Spec.Runtime.VCPUs,
		MemoryMB:     eng.Spec.Runtime.MemoryMB,
		CACertPEM:    ca.CertificatePEM(),
	}
	host.Enforcer = newEnforcer(eng.Spec.Runtime.Provider)
	host.Net = network.SandboxNetConfig{
		ProxyPort:        portOf(eng.Spec.Network.ProxyListen),
		TransparentPort:  portOf(eng.Spec.Network.TransparentListen),
		TargetAllowCIDRs: cidrs(eng.Spec.Network.TargetAllow),
		TargetDenyCIDRs:  cidrs(eng.Spec.Network.TargetDeny),
	}
	proxy := &network.Proxy{
		Target:     dialer(eng, "target"),
		Management: dialer(eng, "management"),
		Creds:      creds,
		Health:     healthFrom(eng),
		CA:         ca,
	}
	host.WireProxy(proxy)
	return host, nil
}

func portOf(listen string) int {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return n
}

func cidrs(entries []string) []string {
	var out []string
	for _, entry := range entries {
		if strings.Contains(entry, "/") {
			out = append(out, entry)
		}
	}
	return out
}

// Handler is the MCP HTTP handler for this host.
func (h *Host) Handler() http.Handler {
	return &Server{Host: h}
}

func policyRules(in []config.Rule) []policy.Rule {
	out := make([]policy.Rule, 0, len(in))
	for _, r := range in {
		out = append(out, policy.Rule{
			ID:           r.ID,
			Scope:        r.Scope,
			Methods:      append([]string(nil), r.Match.Method...),
			MethodNotIn:  append([]string(nil), r.Match.MethodNotIn...),
			PathRegex:    r.Match.PathRegex,
			CommandRegex: r.Match.CommandRegex,
			Action:       policy.Action(r.Action),
			Reason:       r.Reason,
		})
	}
	return out
}

func loadCreds(in []config.Credential) (*network.StaticPlaceholderProvider, error) {
	if len(in) == 0 {
		return nil, nil
	}
	specs := make([]network.Credential, 0, len(in))
	for _, c := range in {
		specs = append(specs, network.Credential{
			Placeholder:      c.Placeholder,
			Source:           c.Source,
			BindHosts:        append([]string(nil), c.BindHosts...),
			BindPathPrefixes: append([]string(nil), c.BindPathPrefixes...),
			Channel:          c.Channel,
		})
	}
	return network.NewStaticPlaceholderProvider(specs)
}

func dialer(eng *config.Engagement, channel string) *network.SafeDialer {
	d := &network.SafeDialer{
		TargetAllow:             append([]string(nil), eng.Spec.Network.TargetAllow...),
		LLMAllow:                append([]string(nil), eng.Spec.Network.LLMEgressAllow...),
		TargetDeny:              append([]string(nil), eng.Spec.Network.TargetDeny...),
		AllowLoopbackForTesting: eng.Spec.Network.AllowLoopbackForTesting,
		Channel:                 channel,
	}
	return d
}

func healthFrom(eng *config.Engagement) *network.Health {
	lim := eng.Spec.Network.Limits
	return &network.Health{Limits: network.HealthLimits{
		MaxQPS:         float64(lim.MaxQPSPerHost),
		MaxBandwidth:   float64(lim.MaxBandwidthKbps) * 1000 / 8,
		TripOn5xxRatio: lim.TripOn5xxRatio,
		MinSamples:     lim.MinSamplesForTrip,
		Cooldown:       time.Duration(lim.CooldownSeconds) * time.Second,
	}}
}

type scrubberFunc func(string) string

func (f scrubberFunc) Scrub(s string) string {
	if f == nil {
		return s
	}
	return f(s)
}
