package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	middlewareapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/middleware"
	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/fingerprint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type staticExtractor struct {
	factors []fingerprint.Factor
	err     error
}

func (e staticExtractor) Extract(_ *http.Request) ([]fingerprint.Factor, error) {
	return e.factors, e.err
}

type recordingStore struct {
	saved   []*sessionsapi.SessionState
	cleared int
}

func (s *recordingStore) Save(_ http.ResponseWriter, _ *http.Request, session *sessionsapi.SessionState) error {
	s.saved = append(s.saved, session)
	return nil
}

func (s *recordingStore) Load(_ *http.Request) (*sessionsapi.SessionState, error) {
	return nil, nil
}

func (s *recordingStore) Clear(_ http.ResponseWriter, _ *http.Request) error {
	s.cleared++
	return nil
}

func (s *recordingStore) VerifyConnection(_ context.Context) error {
	return nil
}

type assertError string

func (e assertError) Error() string { return string(e) }

func uaIPFactors(ua, clientIP string) []fingerprint.Factor {
	return []fingerprint.Factor{
		{Name: fingerprint.FactorUserAgent, Value: ua, Stability: fingerprint.Strong, Weight: 2},
		{Name: fingerprint.FactorClientIP, Value: clientIP, Stability: fingerprint.Weak, Weight: 1},
	}
}

func guardRequest(t *testing.T, session *sessionsapi.SessionState, extractor fingerprint.FactorExtractor, cfg fingerprint.Config) (int, *recordingStore, *middlewareapi.RequestScope, *fingerprint.Registry) {
	t.Helper()

	store := &recordingStore{}
	registry := fingerprint.NewRegistry(0)
	engine := fingerprint.NewEngine(cfg)

	handler := NewFingerprintGuard(&FingerprintGuardOptions{
		Engine:       engine,
		Extractor:    extractor,
		Registry:     registry,
		SessionStore: store,
	})(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))

	scope := &middlewareapi.RequestScope{Session: session}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req = middlewareapi.AddRequestScope(req, scope)
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	return recorder.Code, store, scope, registry
}

func newTestFingerprintConfig() fingerprint.Config {
	return fingerprint.Config{
		MinStabilityScore: 60,
		DriftWindow:       10 * time.Minute,
		MaxDriftPerWindow: 5,
		MaxHistory:        20,
	}
}

func TestFingerprintGuardOnboardsFirstRequest(t *testing.T) {
	session := &sessionsapi.SessionState{}

	_, store, scope, registry := guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("ua-1", "10.0.0.1")}, newTestFingerprintConfig())

	require.NotNil(t, scope.Session)
	assert.NotEmpty(t, session.ID)
	require.NotNil(t, session.Fingerprint)
	assert.Equal(t, 100, session.Fingerprint.StabilityScore)
	assert.Empty(t, store.cleared)
	assert.Len(t, store.saved, 1, "the onboarded baseline and session ID are persisted")

	row, ok := registry.Get(session.ID)
	require.True(t, ok)
	assert.Equal(t, 100, row.StabilityScore)
	assert.Equal(t, "10.0.0.1", row.Factors[fingerprint.FactorClientIP])
	assert.Nil(t, row.LastDrift)
}

func TestFingerprintGuardToleratesWeakOnlyDriftAndKeepsSession(t *testing.T) {
	session := &sessionsapi.SessionState{}

	// First request establishes the baseline.
	guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("ua-1", "10.0.0.1")}, newTestFingerprintConfig())

	// Second request: same browser, new network (weak factor only).
	_, store, scope, registry := guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("ua-1", "192.168.1.9")}, newTestFingerprintConfig())

	require.NotNil(t, scope.Session, "weak-only drift must not clear the session")
	assert.Equal(t, 0, store.cleared)
	assert.Len(t, store.saved, 1, "tolerated drift is persisted back to the session store")

	require.NotNil(t, session.Fingerprint.LastDrift)
	assert.Equal(t, fingerprint.ChangeWeak, session.Fingerprint.LastDrift.Kind)
	assert.False(t, session.Fingerprint.LastDrift.Invalidate)

	row, ok := registry.Get(session.ID)
	require.True(t, ok)
	assert.Equal(t, 66, row.StabilityScore)
	require.NotNil(t, row.LastDrift)
	assert.Equal(t, fingerprint.ChangeWeak, row.LastDrift.Kind)
	assert.Equal(t, "192.168.1.9", row.Factors[fingerprint.FactorClientIP])
}

func TestFingerprintGuardInvalidatesStrongFactorChange(t *testing.T) {
	session := &sessionsapi.SessionState{}
	guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("ua-1", "10.0.0.1")}, newTestFingerprintConfig())

	_, store, scope, registry := guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("ua-2", "10.0.0.1")}, newTestFingerprintConfig())

	assert.Nil(t, scope.Session, "strong factor drift must drop the in-memory session")
	assert.Equal(t, 1, store.cleared)
	assert.Empty(t, store.saved, "invalidated sessions must not be saved")

	_, ok := registry.Get(session.ID)
	assert.False(t, ok, "invalidated rows are removed from the fingerprint table")

	require.NotNil(t, session.Fingerprint.LastDrift)
	assert.Equal(t, fingerprint.ChangeStrong, session.Fingerprint.LastDrift.Kind)
	assert.True(t, session.Fingerprint.LastDrift.Invalidate)
}

func TestFingerprintGuardToleratesMissingWeakFactor(t *testing.T) {
	session := &sessionsapi.SessionState{}
	guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("ua-1", "10.0.0.1")}, newTestFingerprintConfig())

	_, store, scope, _ := guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("ua-1", "")}, newTestFingerprintConfig())

	require.NotNil(t, scope.Session)
	assert.Equal(t, 0, store.cleared)
	assert.Equal(t, fingerprint.ChangeMissing, session.Fingerprint.LastDrift.Kind)
	assert.Equal(t, fingerprint.FactorClientIP, session.Fingerprint.LastDrift.Factor)
}

func TestFingerprintGuardInvalidatesWhenStrongFactorMissing(t *testing.T) {
	session := &sessionsapi.SessionState{}
	guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("ua-1", "10.0.0.1")}, newTestFingerprintConfig())

	_, store, scope, _ := guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("", "10.0.0.1")}, newTestFingerprintConfig())

	assert.Nil(t, scope.Session)
	assert.Equal(t, 1, store.cleared)
	assert.Equal(t, fingerprint.ChangeMissing, session.Fingerprint.LastDrift.Kind)
	assert.True(t, session.Fingerprint.LastDrift.Invalidate)
}

func TestFingerprintGuardInvalidatesRepeatedDriftWithinWindow(t *testing.T) {
	cfg := fingerprint.Config{
		MinStabilityScore: 60,
		DriftWindow:       time.Minute,
		MaxDriftPerWindow: 2,
		MaxHistory:        20,
	}

	session := &sessionsapi.SessionState{}
	guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("ua-1", "10.0.0.1")}, cfg)

	// Two tolerated network switches.
	for _, newIP := range []string{"10.0.0.2", "10.0.0.3"} {
		_, store, scope, _ := guardRequest(t, session,
			staticExtractor{factors: uaIPFactors("ua-1", newIP)}, cfg)
		require.NotNil(t, scope.Session)
		assert.Equal(t, 0, store.cleared)
	}

	// Third drift exceeds the per-window limit.
	_, store, scope, _ := guardRequest(t, session,
		staticExtractor{factors: uaIPFactors("ua-1", "10.0.0.4")}, cfg)

	assert.Nil(t, scope.Session)
	assert.Equal(t, 1, store.cleared)
}

func TestFingerprintGuardPassesThroughWithoutSession(t *testing.T) {
	store := &recordingStore{}
	registry := fingerprint.NewRegistry(0)
	handler := NewFingerprintGuard(&FingerprintGuardOptions{
		Engine:       fingerprint.NewEngine(newTestFingerprintConfig()),
		Extractor:    staticExtractor{factors: uaIPFactors("ua-1", "10.0.0.1")},
		Registry:     registry,
		SessionStore: store,
	})(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, 0, registry.Len())
	assert.Empty(t, store.saved)
	assert.Equal(t, 0, store.cleared)
}

func TestFingerprintGuardSurvivesExtractorError(t *testing.T) {
	session := &sessionsapi.SessionState{}
	extractor := staticExtractor{err: assertError("boom")}

	_, store, scope, registry := guardRequest(t, session, extractor, newTestFingerprintConfig())

	require.NotNil(t, scope.Session)
	assert.Equal(t, 0, store.cleared)
	assert.Equal(t, 0, registry.Len(), "failed extraction must not create a fingerprint row")
	assert.Nil(t, session.Fingerprint)
}
