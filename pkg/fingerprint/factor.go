package fingerprint

import (
	"net/http"

	ipapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/ip"
	middlewareapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/middleware"
	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/ip"
)

// StabilityLevel is re-exported from the sessions package so the persisted
// state and the evaluation engine share one type.
type StabilityLevel = sessionsapi.StabilityLevel

const (
	// Weak factors are expected to change while the same user keeps using the
	// session, for example because the user switched networks. A weak factor
	// change on its own must never invalidate a session.
	Weak = sessionsapi.StabilityWeak

	// Strong factors are expected to remain stable for the lifetime of the
	// session. A strong factor change is treated as account-takeover risk.
	Strong = sessionsapi.StabilityStrong
)

// Factor is a single observed device fingerprint signal.
type Factor struct {
	// Name uniquely identifies the factor, e.g. "user_agent" or "client_ip".
	Name string

	// Value is the normalized factor value observed on the current request.
	// An empty Value means the factor could not be observed on this request.
	Value string

	// Stability declares whether the factor is expected to drift on its own.
	Stability StabilityLevel

	// Weight controls how much this factor contributes to the stability score.
	// It must be greater than zero.
	Weight int
}

// FactorExtractor collects the fingerprint factors observable on a request.
type FactorExtractor interface {
	Extract(req *http.Request) ([]Factor, error)
}

// FactorName constants for the factors produced by DefaultExtractor.
const (
	FactorUserAgent = "user_agent"
	FactorClientIP  = "client_ip"
)

// DefaultFactorWeights returns the standard factors and their weights:
// the User-Agent is a strong factor while the client IP is a weak factor
// because users legitimately change networks (Wi-Fi, mobile, VPN).
func DefaultFactorWeights() map[string]struct {
	Stability StabilityLevel
	Weight    int
} {
	return map[string]struct {
		Stability StabilityLevel
		Weight    int
	}{
		FactorUserAgent: {Stability: Strong, Weight: 2},
		FactorClientIP:  {Stability: Weak, Weight: 1},
	}
}

// DefaultExtractor builds the default fingerprint from the request
// User-Agent header (strong factor) and the perceived client IP (weak factor).
type DefaultExtractor struct {
	// realClientIPParser, when set and the peer is a trusted proxy, is used to
	// read the forwarded client IP. When nil the transport RemoteAddr is used.
	realClientIPParser ipapi.RealClientIPParser

	// trustedProxies is used together with the parser to validate forwarded
	// X-Forwarded-For chains. It may be nil when no parser is configured.
	trustedProxies *ip.NetSet
}

// NewDefaultExtractor creates a DefaultExtractor. A nil parser falls back to
// the transport level RemoteAddr, matching the behaviour of the rest of the
// proxy when reverse proxy mode is disabled.
func NewDefaultExtractor(parser ipapi.RealClientIPParser, trustedProxies *ip.NetSet) *DefaultExtractor {
	return &DefaultExtractor{
		realClientIPParser: parser,
		trustedProxies:     trustedProxies,
	}
}

// Extract returns the User-Agent and client IP factors for the request.
func (e *DefaultExtractor) Extract(req *http.Request) ([]Factor, error) {
	weights := DefaultFactorWeights()

	uaSpec := weights[FactorUserAgent]
	factors := make([]Factor, 0, 2)
	factors = append(factors, Factor{
		Name:      FactorUserAgent,
		Value:     req.UserAgent(),
		Stability: uaSpec.Stability,
		Weight:    uaSpec.Weight,
	})

	clientIP, err := e.clientIP(req)
	if err != nil {
		return nil, err
	}

	ipSpec := weights[FactorClientIP]
	factors = append(factors, Factor{
		Name:      FactorClientIP,
		Value:     clientIP,
		Stability: ipSpec.Stability,
		Weight:    ipSpec.Weight,
	})

	return factors, nil
}

func (e *DefaultExtractor) clientIP(req *http.Request) (string, error) {
	scope := middlewareapi.GetRequestScope(req)
	if e.realClientIPParser != nil && scope != nil && scope.CanTrustForwardedHeaders(req) {
		clientIP, err := ip.GetClientIPFromTrustedProxy(e.realClientIPParser, req, e.trustedProxies)
		if err != nil {
			return "", err
		}
		if clientIP != nil {
			return clientIP.String(), nil
		}
		return "", nil
	}

	clientIP, err := ip.GetClientIP(nil, req)
	if err != nil {
		return "", err
	}
	if clientIP == nil {
		return "", nil
	}
	return clientIP.String(), nil
}
