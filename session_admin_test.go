package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/sessions/sessionpolicy"
)

type sessionAdminFakeStore struct{}

func (*sessionAdminFakeStore) Save(http.ResponseWriter, *http.Request, *sessionsapi.SessionState) error {
	return nil
}

func (*sessionAdminFakeStore) Load(*http.Request) (*sessionsapi.SessionState, error) {
	return nil, nil
}

func (*sessionAdminFakeStore) Clear(http.ResponseWriter, *http.Request) error { return nil }

func (*sessionAdminFakeStore) VerifyConnection(context.Context) error { return nil }

func newSessionAdminTestProxy(t *testing.T, token string) (*OAuthProxy, *sessionpolicy.Store, *sessionpolicy.RecordingAuditSink) {
	t.Helper()
	cookieOpts := &options.Cookie{Name: "_oauth2_proxy", Path: "/", Expire: time.Hour}
	store, err := sessionpolicy.NewStore(&sessionAdminFakeStore{}, options.SessionPolicyOptions{
		AdminToken:     token,
		DeviceIDHeader: "X-Device-ID",
		DeviceIDCookie: "_oauth2_proxy_device",
	}, cookieOpts)
	require.NoError(t, err)
	audit := &sessionpolicy.RecordingAuditSink{}
	store.Governor().SetAuditSink(audit)
	t.Cleanup(func() { _ = store.Close() })
	return &OAuthProxy{sessionPolicy: store}, store, audit
}

func sessionAdminRequest(method, target, token, body string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", applicationJSON)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

func decodeSessionAdminJSON(t *testing.T, rw *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &payload))
	return payload
}

func TestSessionAdminRevokeDeviceHandler(t *testing.T) {
	proxy, store, audit := newSessionAdminTestProxy(t, "admin-secret")
	base := time.Unix(1700000500, 0)
	store.Governor().Observe(sessionpolicy.Record{Account: "alice@example.com", SessionID: "lost-1", DeviceID: "lost-device", LastActiveAt: base})
	store.Governor().Observe(sessionpolicy.Record{Account: "alice@example.com", SessionID: "lost-2", DeviceID: "lost-device", LastActiveAt: base.Add(time.Second)})
	store.Governor().Observe(sessionpolicy.Record{Account: "alice@example.com", SessionID: "safe-1", DeviceID: "safe-device", LastActiveAt: base.Add(2 * time.Second)})

	body := `{"account":"alice@example.com","device_id":"lost-device","reason":"device reported lost","actor":"oncall"}`
	req := sessionAdminRequest(http.MethodPost, "/oauth2/session-admin/devices/revoke", "admin-secret", body)
	rw := httptest.NewRecorder()
	proxy.SessionAdminRevokeDevice(rw, req)

	require.Equal(t, http.StatusOK, rw.Code)
	payload := decodeSessionAdminJSON(t, rw)
	assert.Equal(t, float64(2), payload["matched_count"])
	assert.Equal(t, float64(2), payload["revoked_count"])
	assert.ElementsMatch(t, []any{"lost-1", "lost-2"}, payload["session_ids"])
	assert.NotEmpty(t, payload["audit_event_id"])

	summaries := store.DeviceSummaries("alice@example.com")
	require.Len(t, summaries, 1)
	assert.Equal(t, "safe-device", summaries[0].DeviceID)
	assert.True(t, store.Index().IsRevoked("alice@example.com", "lost-1", "lost-device"))

	events := audit.Snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, sessionpolicy.EventSessionRevoked, events[0].Type)
	assert.Equal(t, "device reported lost", events[0].Reason)
	assert.Equal(t, "oncall", events[0].Actor)
}

func TestSessionAdminHandlersAuthenticationAndValidation(t *testing.T) {
	withoutToken, _, _ := newSessionAdminTestProxy(t, "")
	req := sessionAdminRequest(http.MethodGet, "/oauth2/session-admin/devices", "", "")
	rw := httptest.NewRecorder()
	withoutToken.SessionAdminDevices(rw, req)
	assert.Equal(t, http.StatusNotFound, rw.Code)

	proxy, _, _ := newSessionAdminTestProxy(t, "admin-secret")
	req = sessionAdminRequest(http.MethodGet, "/oauth2/session-admin/devices", "", "")
	rw = httptest.NewRecorder()
	proxy.SessionAdminDevices(rw, req)
	assert.Equal(t, http.StatusUnauthorized, rw.Code)

	req = sessionAdminRequest(http.MethodPost, "/oauth2/session-admin/devices/revoke", "wrong-token", `{"device_id":"x"}`)
	rw = httptest.NewRecorder()
	proxy.SessionAdminRevokeDevice(rw, req)
	assert.Equal(t, http.StatusUnauthorized, rw.Code)

	req = sessionAdminRequest(http.MethodPost, "/oauth2/session-admin/devices/revoke", "admin-secret", `{"account":"alice@example.com"}`)
	rw = httptest.NewRecorder()
	proxy.SessionAdminRevokeDevice(rw, req)
	assert.Equal(t, http.StatusBadRequest, rw.Code)

	req = sessionAdminRequest(http.MethodPost, "/oauth2/session-admin/devices/revoke", "admin-secret", `{not-json`)
	rw = httptest.NewRecorder()
	proxy.SessionAdminRevokeDevice(rw, req)
	assert.Equal(t, http.StatusBadRequest, rw.Code)

	req = sessionAdminRequest(http.MethodGet, "/oauth2/session-admin/devices", "admin-secret", "")
	req.Header.Set("X-Session-Admin-Token", "admin-secret")
	rw = httptest.NewRecorder()
	proxy.SessionAdminDevices(rw, req)
	assert.Equal(t, http.StatusOK, rw.Code)
	payload := decodeSessionAdminJSON(t, rw)
	assert.Equal(t, float64(0), payload["count"])
}

func TestSessionAdminUpdateLimitPrunesOldest(t *testing.T) {
	proxy, store, audit := newSessionAdminTestProxy(t, "admin-secret")
	base := time.Unix(1700000600, 0)
	for i := 0; i < 3; i++ {
		store.Governor().Observe(sessionpolicy.Record{
			Account:      "alice@example.com",
			SessionID:    string(rune('a'+i)) + "-session",
			DeviceID:     "device",
			LastActiveAt: base.Add(time.Duration(i) * time.Second),
		})
	}

	body := `{"max_sessions_per_account":1,"prune":true}`
	req := sessionAdminRequest(http.MethodPost, "/oauth2/session-admin/limits", "admin-secret", body)
	rw := httptest.NewRecorder()
	proxy.SessionAdminUpdateLimit(rw, req)

	require.Equal(t, http.StatusOK, rw.Code)
	payload := decodeSessionAdminJSON(t, rw)
	assert.Equal(t, float64(0), payload["previous_max_sessions_per_account"])
	assert.Equal(t, float64(1), payload["max_sessions_per_account"])
	assert.Equal(t, float64(2), payload["evicted_count"])
	assert.Equal(t, 1, store.MaxConcurrentSessions())
	assert.Equal(t, 1, store.Index().SessionCount("alice@example.com"))

	events := audit.Snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, sessionpolicy.EventSessionEvicted, events[0].Type)
	assert.Equal(t, 1, events[0].Limit)
	assert.Equal(t, 2, events[0].Count)
}

func TestSessionAdminUpdateLimitRejectsNegative(t *testing.T) {
	proxy, _, _ := newSessionAdminTestProxy(t, "admin-secret")
	req := sessionAdminRequest(http.MethodPost, "/oauth2/session-admin/limits", "admin-secret", `{"max_sessions_per_account":-1}`)
	rw := httptest.NewRecorder()
	proxy.SessionAdminUpdateLimit(rw, req)
	assert.Equal(t, http.StatusBadRequest, rw.Code)
}
