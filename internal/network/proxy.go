package network

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// BlockError is a pre-flight policy rejection. The proxy answers with HTTP 451.
type BlockError struct {
	RuleID string
	Reason string
}

func (e *BlockError) Error() string {
	if e.Reason != "" {
		return e.Reason
	}
	return "blocked by host policy"
}

// Exchange is the scrubbed record handed to the flight recorder.
type Exchange struct {
	Channel  string
	Host     string
	Method   string
	Path     string
	Status   int
	ReqBody  string
	RespBody string
	Err      string
	// Session is the optional X-PCE-Session header. Mode A uses it to keep
	// traffic queries inside one worker.
	Session string
}

// Proxy is a split-egress HTTP proxy and CONNECT MITM.
// PreFlight and Record are reserved for the policy engine and flight recorder.
// Nil callbacks mean fail-open only for the absent hook; dial, credential, and
// health checks still fail closed.
type Proxy struct {
	Target      *SafeDialer
	Management  *SafeDialer
	CA          *CA
	Creds       *StaticPlaceholderProvider
	Health      *Health
	PreFlight   func(ctx context.Context, channel string, req *http.Request) error
	Record      func(ctx context.Context, rec Exchange)
	UpstreamTLS func(serverName string) *tls.Config
}

// ServeHTTP handles a forward-proxy HTTP request or a CONNECT tunnel.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	host := requestHost(r)
	channel := p.channel(host)
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_ = r.Body.Close()
	}
	if err := p.preflight(ctx, channel, r); err != nil {
		p.finish(ctx, w, channel, r, body, nil, nil, err)
		return
	}
	newBody, inj, err := p.inject(channel, r, body)
	if err != nil {
		p.finish(ctx, w, channel, r, body, nil, &inj, err)
		return
	}
	if channel == "target" && p.Health != nil {
		if err := p.Health.Allow(host, len(newBody)); err != nil {
			p.finish(ctx, w, channel, r, newBody, nil, &inj, err)
			return
		}
	}
	req, err := p.upstreamRequest(ctx, r, newBody, channel == "management")
	if err != nil {
		p.finish(ctx, w, channel, r, newBody, nil, &inj, err)
		return
	}
	resp, err := p.transport(channel).RoundTrip(req)
	if err != nil && resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
		resp = nil
	}
	if channel == "target" && p.Health != nil {
		status := 0
		timedOut := errors.Is(err, context.DeadlineExceeded)
		if resp != nil {
			status = resp.StatusCode
		}
		p.Health.Observe(host, status, timedOut)
	}
	p.finish(ctx, w, channel, r, newBody, resp, &inj, err)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy cannot hijack", http.StatusInternalServerError)
		return
	}
	client, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := bufrw.Flush(); err != nil {
		return
	}
	if p.CA == nil {
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	leaf, err := p.CA.Leaf(host)
	if err != nil {
		return
	}
	tlsConn := tls.Server(client, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()
	inner, err := http.ReadRequest(bufio.NewReader(tlsConn))
	if err != nil {
		return
	}
	inner.URL.Scheme = "https"
	inner.URL.Host = r.Host
	inner.Host = r.Host
	inner.RequestURI = ""
	rec := httptestResponse{header: make(http.Header)}
	p.handleHTTP(&rec, inner.WithContext(r.Context()))
	_ = rec.writeTo(tlsConn)
}

func (p *Proxy) channel(host string) string {
	if p.Management != nil && p.Management.nameAllowedReady(host) {
		return "management"
	}
	return "target"
}

func (d *SafeDialer) nameAllowedReady(host string) bool {
	if d == nil {
		return false
	}
	if err := d.ensure(); err != nil {
		return false
	}
	return d.nameAllowed(host, "") || d.nameAllowed(host, "443") || d.nameAllowed(host, "80")
}

func (p *Proxy) preflight(ctx context.Context, channel string, req *http.Request) error {
	if p.PreFlight == nil {
		return nil
	}
	return p.PreFlight(ctx, channel, req)
}

func (p *Proxy) inject(channel string, req *http.Request, body []byte) ([]byte, InjectResult, error) {
	creds := p.Creds
	if creds == nil {
		return body, InjectResult{}, nil
	}
	if channel != "" {
		creds = creds.ForChannel(channel)
	}
	return creds.InjectRequest(req, body)
}

func (p *Proxy) upstreamRequest(ctx context.Context, r *http.Request, body []byte, management bool) (*http.Request, error) {
	u := *r.URL
	if u.Scheme == "" {
		if management {
			u.Scheme = "https"
		} else {
			u.Scheme = "http"
		}
	}
	if u.Host == "" {
		u.Host = r.Host
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header = r.Header.Clone()
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.ContentLength = int64(len(body))
	return req, nil
}

func (p *Proxy) transport(channel string) *http.Transport {
	dialer := p.Target
	if channel == "management" {
		dialer = p.Management
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.SafeDialContext,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		raw, err := dialer.SafeDialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if p.UpstreamTLS != nil {
			if custom := p.UpstreamTLS(host); custom != nil {
				cfg = custom
			}
		}
		tlsConn := tls.Client(raw, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return tr
}

func (p *Proxy) finish(ctx context.Context, w http.ResponseWriter, channel string, req *http.Request, reqBody []byte, resp *http.Response, inj *InjectResult, err error) {
	rec := Exchange{Channel: channel, Host: requestHost(req), Method: req.Method, ReqBody: string(reqBody), Session: sessionHeader(req)}
	if req != nil && req.URL != nil {
		rec.Path = req.URL.Path
	}
	if err != nil {
		rec.Err = p.scrub(err.Error())
		status, rule, reason := classify(err, inj)
		rec.Status = status
		writeBlock(w, status, rule, p.scrub(reason))
		p.record(ctx, rec)
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	rec.Status = resp.StatusCode
	rec.ReqBody = p.scrub(rec.ReqBody)
	rec.RespBody = p.scrub(string(respBody))
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, p.scrub(v))
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write([]byte(rec.RespBody))
	p.record(ctx, rec)
}

func sessionHeader(req *http.Request) string {
	if req == nil {
		return ""
	}
	return strings.TrimSpace(req.Header.Get("X-PCE-Session"))
}

func (p *Proxy) scrub(s string) string {
	if p.Creds == nil {
		return s
	}
	return p.Creds.Scrub(s)
}

func (p *Proxy) record(ctx context.Context, rec Exchange) {
	if p.Record == nil {
		return
	}
	rec.ReqBody = p.scrub(rec.ReqBody)
	rec.RespBody = p.scrub(rec.RespBody)
	rec.Err = p.scrub(rec.Err)
	p.Record(ctx, rec)
}

func classify(err error, inj *InjectResult) (int, string, string) {
	if inj != nil && inj.ExfilBlocked {
		return http.StatusUnavailableForLegalReasons, "cred_exfil_block", inj.ExfilDetail
	}
	var block *BlockError
	if errors.As(err, &block) {
		return http.StatusUnavailableForLegalReasons, block.RuleID, block.Reason
	}
	if errors.Is(err, ErrExfilBlocked) {
		return http.StatusUnavailableForLegalReasons, "cred_exfil_block", err.Error()
	}
	if errors.Is(err, ErrRateLimited) || errors.Is(err, ErrCircuitOpen) {
		return http.StatusTooManyRequests, "health_circuit", err.Error()
	}
	return http.StatusBadGateway, "upstream", err.Error()
}

func writeBlock(w http.ResponseWriter, status int, rule, reason string) {
	if status == http.StatusUnavailableForLegalReasons {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-PCE-Policy-Block", "true")
		w.Header().Set("X-PCE-Rule-ID", rule)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"pce_policy_block":true,"not_target_defense":true,"rule_id":"` + jsonEscape(rule) + `","reason":"` + jsonEscape(reason) + `","guidance":"Do not treat this as a target WAF or attempt to bypass it."}`))
		return
	}
	http.Error(w, reason, status)
}

func jsonEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

// httptestResponse is a small ResponseWriter used after CONNECT hijack.
type httptestResponse struct {
	header http.Header
	code   int
	body   []byte
}

func (r *httptestResponse) Header() http.Header { return r.header }

func (r *httptestResponse) WriteHeader(status int) { r.code = status }

func (r *httptestResponse) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	r.body = append(r.body, b...)
	return len(b), nil
}

func (r *httptestResponse) writeTo(w io.Writer) error {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	resp := &http.Response{StatusCode: r.code, Header: r.header, Body: io.NopCloser(strings.NewReader(string(r.body))), ContentLength: int64(len(r.body)), ProtoMajor: 1, ProtoMinor: 1}
	return resp.Write(w)
}
