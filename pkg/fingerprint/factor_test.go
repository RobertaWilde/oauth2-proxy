package fingerprint

import (
	"net/http"
	"net/http/httptest"
	"testing"

	middlewareapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/middleware"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/ip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func scopedRequest(t *testing.T, remoteAddr string, scope *middlewareapi.RequestScope) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = remoteAddr
	if scope != nil {
		req = middlewareapi.AddRequestScope(req, scope)
	}
	return req
}

func factorMap(factors []Factor) map[string]Factor {
	out := make(map[string]Factor, len(factors))
	for _, factor := range factors {
		out[factor.Name] = factor
	}
	return out
}

func TestDefaultExtractorUsesRemoteAddrWithoutProxy(t *testing.T) {
	extractor := NewDefaultExtractor(nil, nil)
	req := scopedRequest(t, "203.0.113.7:54321", nil)
	req.Header.Set("User-Agent", "test-agent")

	factors, err := extractor.Extract(req)
	require.NoError(t, err)

	byName := factorMap(factors)
	assert.Equal(t, "test-agent", byName[FactorUserAgent].Value)
	assert.Equal(t, Strong, byName[FactorUserAgent].Stability)
	assert.Equal(t, 2, byName[FactorUserAgent].Weight)

	assert.Equal(t, "203.0.113.7", byName[FactorClientIP].Value)
	assert.Equal(t, Weak, byName[FactorClientIP].Stability)
	assert.Equal(t, 1, byName[FactorClientIP].Weight)
}

func TestDefaultExtractorReportsMissingFactors(t *testing.T) {
	extractor := NewDefaultExtractor(nil, nil)
	// Unix socket remote addresses have no meaningful IP.
	req := scopedRequest(t, "@", nil)

	factors, err := extractor.Extract(req)
	require.NoError(t, err)

	byName := factorMap(factors)
	assert.Equal(t, "", byName[FactorUserAgent].Value)
	assert.Equal(t, "", byName[FactorClientIP].Value)
}

func TestDefaultExtractorUsesForwardedIPWhenProxyTrusted(t *testing.T) {
	trusted, err := ip.ParseNetSet([]string{"10.0.0.0/8"})
	require.NoError(t, err)

	parser, err := ip.GetRealClientIPParser("X-Forwarded-For")
	require.NoError(t, err)

	extractor := NewDefaultExtractor(parser, trusted)

	scope := &middlewareapi.RequestScope{
		ReverseProxy:   true,
		TrustedProxies: trusted,
	}
	req := scopedRequest(t, "10.1.2.3:443", scope)
	req.Header.Set("X-Forwarded-For", "198.51.100.9, 10.1.2.3")
	req.Header.Set("User-Agent", "agent-behind-proxy")

	factors, err := extractor.Extract(req)
	require.NoError(t, err)

	byName := factorMap(factors)
	assert.Equal(t, "198.51.100.9", byName[FactorClientIP].Value)
	assert.Equal(t, "agent-behind-proxy", byName[FactorUserAgent].Value)
}

func TestDefaultExtractorFallsBackWhenProxyNotTrusted(t *testing.T) {
	trusted, err := ip.ParseNetSet([]string{"10.0.0.0/8"})
	require.NoError(t, err)

	parser, err := ip.GetRealClientIPParser("X-Forwarded-For")
	require.NoError(t, err)

	extractor := NewDefaultExtractor(parser, trusted)

	// ReverseProxy disabled: forwarded headers must not be trusted.
	scope := &middlewareapi.RequestScope{ReverseProxy: false, TrustedProxies: trusted}
	req := scopedRequest(t, "203.0.113.50:9000", scope)
	req.Header.Set("X-Forwarded-For", "198.51.100.9")

	factors, err := extractor.Extract(req)
	require.NoError(t, err)

	byName := factorMap(factors)
	assert.Equal(t, "203.0.113.50", byName[FactorClientIP].Value)
}
