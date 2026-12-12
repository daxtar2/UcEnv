package network

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
)

var (
	// ErrExfilBlocked is returned with InjectResult.ExfilBlocked when a placeholder
	// is sent to a host outside its bind_hosts.
	ErrExfilBlocked = errors.New("cred: exfil blocked")
	// ErrCredentialPath means the host is bound but the path is outside bind_path_prefixes.
	ErrCredentialPath = errors.New("cred: path not bound")

	placeholderRE = regexp.MustCompile(`\{\{CRED_[A-Z0-9_]+\}\}`)
)

type InjectResult struct {
	InjectedNames []string
	ExfilBlocked  bool // 占位符被发往非 bind_hosts 目标时必须为 true
	ExfilDetail   string
}

type AuthProvider interface {
	InjectRequest(req *http.Request, body []byte) (newBody []byte, res InjectResult, err error)
	Scrub(input string) string
	ScrubBytes(input []byte) []byte
}

// Credential is a host-side placeholder binding. Source is env:VAR or file:/abs/path.
// The secret is loaded into memory and is not written back anywhere.
type Credential struct {
	Placeholder      string
	Source           string
	BindHosts        []string
	BindPathPrefixes []string
	Channel          string
}

type loadedCred struct {
	spec   Credential
	secret string
	hosts  map[string]struct{}
}

// StaticPlaceholderProvider implements AuthProvider. Secrets live only in this process.
type StaticPlaceholderProvider struct {
	creds     []loadedCred
	scrubFrom *StaticPlaceholderProvider
}

// NewStaticPlaceholderProvider loads every secret into memory.
func NewStaticPlaceholderProvider(specs []Credential) (*StaticPlaceholderProvider, error) {
	out := &StaticPlaceholderProvider{creds: make([]loadedCred, 0, len(specs))}
	seen := map[string]struct{}{}
	for _, spec := range specs {
		if !placeholderRE.MatchString(spec.Placeholder) || spec.Placeholder == "" {
			return nil, fmt.Errorf("cred: invalid placeholder %q", spec.Placeholder)
		}
		if _, ok := seen[spec.Placeholder]; ok {
			return nil, fmt.Errorf("cred: duplicate placeholder %s", spec.Placeholder)
		}
		seen[spec.Placeholder] = struct{}{}
		if len(spec.BindHosts) == 0 {
			return nil, fmt.Errorf("cred: %s: bind_hosts is required", spec.Placeholder)
		}
		secret, err := loadSecret(spec.Source)
		if err != nil {
			return nil, fmt.Errorf("cred: %s: %w", spec.Placeholder, err)
		}
		if secret == "" {
			return nil, fmt.Errorf("cred: %s: empty secret", spec.Placeholder)
		}
		hosts := map[string]struct{}{}
		for _, h := range spec.BindHosts {
			hosts[strings.ToLower(h)] = struct{}{}
		}
		out.creds = append(out.creds, loadedCred{spec: spec, secret: secret, hosts: hosts})
	}
	sort.Slice(out.creds, func(i, j int) bool {
		return len(out.creds[i].secret) > len(out.creds[j].secret)
	})
	return out, nil
}

func loadSecret(source string) (string, error) {
	switch {
	case strings.HasPrefix(source, "env:"):
		name := strings.TrimPrefix(source, "env:")
		if name == "" {
			return "", errors.New("empty env name")
		}
		v, ok := os.LookupEnv(name)
		if !ok {
			return "", fmt.Errorf("env %s is unset", name)
		}
		return v, nil
	case strings.HasPrefix(source, "file:"):
		path := strings.TrimPrefix(source, "file:")
		if !strings.HasPrefix(path, "/") {
			return "", errors.New("file source must be absolute")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\n"), nil
	default:
		return "", fmt.Errorf("source must be env:VAR or file:/abs/path")
	}
}

// ForChannel returns a provider that only injects credentials for channel.
// Scrubbing still covers every loaded secret.
func (p *StaticPlaceholderProvider) ForChannel(channel string) *StaticPlaceholderProvider {
	next := &StaticPlaceholderProvider{}
	for _, c := range p.creds {
		if c.spec.Channel == channel || channel == "" {
			next.creds = append(next.creds, c)
		}
	}
	// Scrub must still see every secret. Keep a full copy on the side via allCreds.
	next.scrubFrom = p
	return next
}

// scrubFrom, when set, is the full provider whose secrets are masked.
func (p *StaticPlaceholderProvider) secrets() []loadedCred {
	if p.scrubFrom != nil {
		return p.scrubFrom.creds
	}
	return p.creds
}

// InjectRequest replaces placeholders only for a bound host and path.
// A placeholder aimed at any other host sets ExfilBlocked and returns ErrExfilBlocked.
func (p *StaticPlaceholderProvider) InjectRequest(req *http.Request, body []byte) ([]byte, InjectResult, error) {
	host := requestHost(req)
	path := "/"
	if req != nil && req.URL != nil && req.URL.Path != "" {
		path = req.URL.Path
	}
	text := string(body)
	if req != nil && req.URL != nil {
		text += "\n" + req.URL.String()
	}
	if req != nil {
		for k, vals := range req.Header {
			if strings.EqualFold(k, "Host") {
				continue
			}
			text += "\n" + strings.Join(vals, ",")
		}
	}
	var res InjectResult
	for _, name := range placeholderRE.FindAllString(text, -1) {
		cred, ok := p.find(name)
		if !ok {
			continue
		}
		if _, bound := cred.hosts[host]; !bound {
			res.ExfilBlocked = true
			res.ExfilDetail = fmt.Sprintf("%s sent to %s", name, host)
			return body, res, fmt.Errorf("%w: %s", ErrExfilBlocked, res.ExfilDetail)
		}
		if !pathBound(cred, path) {
			return body, res, fmt.Errorf("%w: %s %s", ErrCredentialPath, name, path)
		}
	}
	if req != nil && req.URL != nil {
		rewritten, names := p.replaceBound(req.URL.String(), host, path)
		u, err := url.Parse(rewritten)
		if err != nil {
			return body, res, err
		}
		req.URL = u
		res.InjectedNames = append(res.InjectedNames, names...)
		if req.Host != "" {
			// Host is not a credential carrier; leave it.
		}
	}
	if req != nil {
		for k, vals := range req.Header {
			for i, v := range vals {
				next, names := p.replaceBound(v, host, path)
				vals[i] = next
				res.InjectedNames = append(res.InjectedNames, names...)
			}
			req.Header[k] = vals
		}
	}
	newBody, names := p.replaceBound(string(body), host, path)
	res.InjectedNames = append(res.InjectedNames, names...)
	res.InjectedNames = unique(res.InjectedNames)
	if req != nil && newBody != string(body) {
		req.ContentLength = int64(len(newBody))
	}
	return []byte(newBody), res, nil
}

func (p *StaticPlaceholderProvider) all() []loadedCred {
	if p.scrubFrom != nil {
		return p.scrubFrom.creds
	}
	return p.creds
}

func (p *StaticPlaceholderProvider) find(name string) (loadedCred, bool) {
	for _, c := range p.all() {
		if c.spec.Placeholder == name {
			return c, true
		}
	}
	return loadedCred{}, false
}

func pathBound(c loadedCred, path string) bool {
	if len(c.spec.BindPathPrefixes) == 0 {
		return true
	}
	for _, prefix := range c.spec.BindPathPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func (p *StaticPlaceholderProvider) replaceBound(s, host, path string) (string, []string) {
	var names []string
	for _, c := range p.creds {
		if !strings.Contains(s, c.spec.Placeholder) {
			continue
		}
		if _, ok := c.hosts[host]; !ok || !pathBound(c, path) {
			continue
		}
		s = strings.ReplaceAll(s, c.spec.Placeholder, c.secret)
		names = append(names, c.spec.Placeholder)
	}
	return s, names
}

// Scrub replaces plaintext, URL-encoded, and Base64 forms of every known secret.
func (p *StaticPlaceholderProvider) Scrub(input string) string {
	if p == nil || input == "" {
		return input
	}
	for _, c := range p.secrets() {
		input = scrubOne(input, c.spec.Placeholder, c.secret)
	}
	return input
}

// ScrubBytes is Scrub for byte slices.
func (p *StaticPlaceholderProvider) ScrubBytes(input []byte) []byte {
	if len(input) == 0 {
		return input
	}
	return []byte(p.Scrub(string(input)))
}

func scrubOne(input, placeholder, secret string) string {
	if secret == "" {
		return input
	}
	input = strings.ReplaceAll(input, secret, placeholder)
	if enc := url.QueryEscape(secret); enc != secret && enc != placeholder {
		input = strings.ReplaceAll(input, enc, placeholder)
	}
	for _, enc := range []string{
		base64.StdEncoding.EncodeToString([]byte(secret)),
		base64.RawStdEncoding.EncodeToString([]byte(secret)),
		base64.URLEncoding.EncodeToString([]byte(secret)),
	} {
		if enc != secret && enc != placeholder {
			input = strings.ReplaceAll(input, enc, placeholder)
		}
	}
	return input
}

func requestHost(req *http.Request) string {
	if req == nil {
		return ""
	}
	host := ""
	if req.URL != nil {
		host = req.URL.Hostname()
	}
	if host == "" {
		host = req.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
	}
	return strings.ToLower(host)
}

func unique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
