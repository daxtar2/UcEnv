package network

import "net/http"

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
