package sessionpolicy_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	sessionscookie "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/sessions/cookie"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/sessions/sessionpolicy"
)

type fakeSessionStore struct {
	mu         sync.Mutex
	cookieName string
	sessions   map[string]*sessionsapi.SessionState
	cleared    []string
}

func newFakeSessionStore(cookieName string) *fakeSessionStore {
	return &fakeSessionStore{cookieName: cookieName, sessions: make(map[string]*sessionsapi.SessionState)}
}

func (f *fakeSessionStore) Save(rw http.ResponseWriter, _ *http.Request, session *sessionsapi.SessionState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[session.SessionID] = session
	http.SetCookie(rw, &http.Cookie{Name: f.cookieName, Value: session.SessionID, Path: "/"})
	return nil
}

func (f *fakeSessionStore) Load(req *http.Request) (*sessionsapi.SessionState, error) {
	cookie, err := req.Cookie(f.cookieName)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	session, ok := f.sessions[cookie.Value]
	if !ok {
		return nil, fmt.Errorf("session %q not found", cookie.Value)
	}
	return session, nil
}

func (f *fakeSessionStore) Clear(_ http.ResponseWriter, req *http.Request) error {
	cookie, err := req.Cookie(f.cookieName)
	if err != nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, cookie.Value)
	f.cleared = append(f.cleared, cookie.Value)
	return nil
}

func (f *fakeSessionStore) VerifyConnection(context.Context) error { return nil }

func (f *fakeSessionStore) snapshotCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sessions)
}

func testCookieOptions() *options.Cookie {
	return &options.Cookie{Name: "_oauth2_proxy", Path: "/", Expire: time.Hour, Secure: false, HTTPOnly: true}
}

func newTestPolicyStore(t *testing.T, policy options.SessionPolicyOptions) (*sessionpolicy.Store, *fakeSessionStore, *sessionpolicy.RecordingAuditSink) {
	t.Helper()
	fake := newFakeSessionStore("_oauth2_proxy")
	store, err := sessionpolicy.NewStore(fake, policy, testCookieOptions())
	require.NoError(t, err)
	audit := &sessionpolicy.RecordingAuditSink{}
	store.Governor().SetAuditSink(audit)
	t.Cleanup(func() { _ = store.Close() })
	return store, fake, audit
}

func savePolicySession(t *testing.T, store *sessionpolicy.Store, account, deviceID string) (*httptest.ResponseRecorder, *sessionsapi.SessionState) {
	t.Helper()
	session := &sessionsapi.SessionState{Email: account}
	req := httptest.NewRequest(http.MethodGet, "/oauth2/callback", nil)
	if deviceID != "" {
		req.Header.Set("X-Device-ID", deviceID)
	}
	rw := httptest.NewRecorder()
	require.NoError(t, store.Save(rw, req, session))
	return rw, session
}

func requestFromRecorder(t *testing.T, rw *httptest.ResponseRecorder) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range rw.Result().Cookies() {
		req.AddCookie(cookie)
	}
	return req
}

var _ sessionsapi.SessionStore = (*sessionpolicy.Store)(nil)

func TestStoreLoginCapEvictsOldestAndNeverRejectsNewLogin(t *testing.T) {
	policy := options.SessionPolicyOptions{
		MaxConcurrentSessions: 2,
		DeviceIDHeader:        "X-Device-ID",
		DeviceIDCookie:        "_oauth2_proxy_device",
	}
	store, fake, audit := newTestPolicyStore(t, policy)
	const account = "alice@example.com"

	rw1, session1 := savePolicySession(t, store, account, "device-1")
	_, session2 := savePolicySession(t, store, account, "device-2")
	rw3, session3 := savePolicySession(t, store, account, "device-3")

	assert.Equal(t, 2, store.Index().SessionCount(account))
	assert.Equal(t, 2, fake.snapshotCount())

	events := audit.Snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, sessionpolicy.EventSessionEvicted, events[0].Type)
	assert.Equal(t, []string{session1.SessionID}, events[0].SessionIDs)
	assert.Contains(t, fake.cleared, session1.SessionID)

	_, err := store.Load(requestFromRecorder(t, rw1))
	require.Error(t, err)
	_, err = store.Load(requestFromRecorder(t, rw3))
	require.NoError(t, err)

	store.SetMaxConcurrentSessions(1)
	report := store.TrimAccount(context.Background(), account, 1, sessionpolicy.EventMeta{Reason: "limit-lowered"})
	require.Len(t, report.Records, 1)
	assert.Equal(t, 1, store.Index().SessionCount(account))

	rw4, session4 := savePolicySession(t, store, account, "device-4")
	_, err = store.Load(requestFromRecorder(t, rw4))
	assert.NoError(t, err, "new login session must remain usable")
	assert.Equal(t, 1, store.Index().SessionCount(account))
	record, ok := store.Index().Get(account, session4.SessionID)
	require.True(t, ok)
	assert.Equal(t, session4.SessionID, record.SessionID)
	assert.NotEqual(t, session3.SessionID, session4.SessionID)
	assert.Equal(t, session2.SessionID, report.Records[0].SessionID)
}

func TestStoreLimitZeroPrunesAllWhileZeroConfigDoesNotBlockLogin(t *testing.T) {
	policy := options.SessionPolicyOptions{
		MaxConcurrentSessions: 0,
		DeviceIDHeader:        "X-Device-ID",
		DeviceIDCookie:        "_oauth2_proxy_device",
	}
	store, fake, audit := newTestPolicyStore(t, policy)
	const account = "zero@example.com"

	_, first := savePolicySession(t, store, account, "device-1")
	_, second := savePolicySession(t, store, account, "device-2")
	assert.Equal(t, 2, store.Index().SessionCount(account))

	report := store.TrimAccount(context.Background(), account, 0, sessionpolicy.EventMeta{Reason: "explicit-zero"})
	require.Len(t, report.Records, 2)
	assert.Equal(t, 0, store.Index().SessionCount(account))
	assert.Equal(t, 0, fake.snapshotCount())

	events := audit.Snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, sessionpolicy.EventSessionEvicted, events[0].Type)
	assert.Equal(t, 0, events[0].Limit)
	assert.ElementsMatch(t, []string{first.SessionID, second.SessionID}, events[0].SessionIDs)

	rwNew, newSession := savePolicySession(t, store, account, "device-3")
	_, loadErr := store.Load(requestFromRecorder(t, rwNew))
	assert.NoError(t, loadErr)
	assert.Equal(t, 1, store.Index().SessionCount(account))
	assert.NotEmpty(t, newSession.SessionID)
}

func TestStoreSameDeviceMultipleSessionsTargetedRevocation(t *testing.T) {
	policy := options.SessionPolicyOptions{
		MaxConcurrentSessions: 0,
		DeviceIDHeader:        "X-Device-ID",
		DeviceIDCookie:        "_oauth2_proxy_device",
	}
	store, fake, audit := newTestPolicyStore(t, policy)
	const account = "lost@example.com"

	rwLost1, lost1 := savePolicySession(t, store, account, "lost-device")
	rwLost2, lost2 := savePolicySession(t, store, account, "lost-device")
	rwSafe, safe := savePolicySession(t, store, account, "safe-device")

	summaries := store.DeviceSummaries(account)
	var lostSummary *sessionpolicy.DeviceSummary
	for i := range summaries {
		if summaries[i].DeviceID == "lost-device" {
			lostSummary = &summaries[i]
		}
	}
	require.NotNil(t, lostSummary)
	assert.Equal(t, 2, lostSummary.SessionCount)

	report, err := store.RevokeDevice(context.Background(), account, "lost-device", sessionpolicy.EventMeta{
		Actor:     "support",
		RequestID: "req-device-revoke",
	})
	require.NoError(t, err)
	assert.Len(t, report.Records, 2)
	assert.ElementsMatch(t, []string{lost1.SessionID, lost2.SessionID}, report.Event.SessionIDs)
	assert.Equal(t, 1, fake.snapshotCount())
	assert.Contains(t, fake.cleared, lost1.SessionID)
	assert.Contains(t, fake.cleared, lost2.SessionID)

	_, err = store.Load(requestFromRecorder(t, rwLost1))
	require.Error(t, err)
	_, err = store.Load(requestFromRecorder(t, rwLost2))
	require.Error(t, err)
	loadedSafe, err := store.Load(requestFromRecorder(t, rwSafe))
	require.NoError(t, err)
	assert.Equal(t, safe.SessionID, loadedSafe.SessionID)

	events := audit.Snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, sessionpolicy.EventSessionRevoked, events[0].Type)
	assert.Equal(t, "support", events[0].Actor)
	assert.Equal(t, "req-device-revoke", events[0].RequestID)
}

func TestStoreWrapsExistingCookieSessionStoreAndEnforcesTombstone(t *testing.T) {
	cookieOpts := testCookieOptions()
	cookieOpts.Secret = "0123456789abcdef0123456789abcdef"

	base, err := sessionscookie.NewCookieSessionStore(&options.SessionOptions{}, cookieOpts)
	require.NoError(t, err)
	store, err := sessionpolicy.NewStore(base, options.SessionPolicyOptions{
		MaxConcurrentSessions: 1,
		DeviceIDHeader:        "X-Device-ID",
		DeviceIDCookie:        "_oauth2_proxy_device",
	}, cookieOpts)
	require.NoError(t, err)
	audit := &sessionpolicy.RecordingAuditSink{}
	store.Governor().SetAuditSink(audit)

	firstRW, first := savePolicySession(t, store, "compat@example.com", "old-device")
	firstRequest := requestFromRecorder(t, firstRW)
	loadedFirst, err := store.Load(firstRequest)
	require.NoError(t, err)
	assert.Equal(t, first.Email, loadedFirst.Email)
	assert.NotEmpty(t, loadedFirst.SessionID)
	assert.NotEmpty(t, loadedFirst.DeviceID)
	require.NotNil(t, loadedFirst.LastActiveAt)

	secondRW, second := savePolicySession(t, store, "compat@example.com", "new-device")
	require.NotEqual(t, first.SessionID, second.SessionID)

	_, err = store.Load(requestFromRecorder(t, firstRW))
	assert.ErrorIs(t, err, sessionpolicy.ErrSessionRevoked)

	loadedSecond, err := store.Load(requestFromRecorder(t, secondRW))
	require.NoError(t, err)
	assert.Equal(t, second.SessionID, loadedSecond.SessionID)

	events := audit.Snapshot()
	require.NotEmpty(t, events)
	assert.Equal(t, sessionpolicy.EventSessionEvicted, events[0].Type)
}

func TestStoreRejectsDeviceCookieNameCollision(t *testing.T) {
	_, err := sessionpolicy.NewStore(newFakeSessionStore("_oauth2_proxy"), options.SessionPolicyOptions{
		DeviceIDCookie: "_oauth2_proxy",
	}, testCookieOptions())
	require.Error(t, err)
}

func TestStoreVerifyConnectionDelegates(t *testing.T) {
	store, _, _ := newTestPolicyStore(t, options.SessionPolicyOptions{})
	require.NoError(t, store.VerifyConnection(context.Background()))
}

func TestStoreRemoverFailureIsReportedButIndexRemainsRevoked(t *testing.T) {
	store, _, audit := newTestPolicyStore(t, options.SessionPolicyOptions{
		DeviceIDHeader: "X-Device-ID",
		DeviceIDCookie: "_oauth2_proxy_device",
	})
	store.Governor().SetRemover(func(context.Context, sessionpolicy.Record) error {
		return errors.New("backend unavailable")
	})
	_, session := savePolicySession(t, store, "failure@example.com", "device")
	report, err := store.RevokeDevice(context.Background(), "failure@example.com", "device", sessionpolicy.EventMeta{})
	require.NoError(t, err)
	require.Len(t, report.Failures, 1)
	assert.Equal(t, session.SessionID, report.Failures[0].SessionID)
	events := audit.Snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "completed_with_errors", events[0].Result)
	assert.True(t, store.Index().IsRevoked("failure@example.com", session.SessionID, "device"))
}

func TestStoreLoadConvergesAfterLimitLowered(t *testing.T) {
	policy := options.SessionPolicyOptions{
		MaxConcurrentSessions: 10,
		DeviceIDHeader:        "X-Device-ID",
		DeviceIDCookie:        "_oauth2_proxy_device",
	}
	store, fake, audit := newTestPolicyStore(t, policy)
	const account = "lowered@example.com"

	rw1, first := savePolicySession(t, store, account, "device-1")
	rw2, second := savePolicySession(t, store, account, "device-2")
	rw3, third := savePolicySession(t, store, account, "device-3")
	require.Equal(t, 3, store.Index().SessionCount(account))

	store.SetMaxConcurrentSessions(1)
	loaded, err := store.Load(requestFromRecorder(t, rw3))
	require.NoError(t, err)
	assert.Equal(t, third.SessionID, loaded.SessionID)
	assert.Equal(t, 1, store.Index().SessionCount(account))
	assert.Equal(t, 1, fake.snapshotCount())

	events := audit.Snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, sessionpolicy.EventSessionEvicted, events[0].Type)
	assert.Equal(t, 1, events[0].Limit)
	assert.ElementsMatch(t, []string{first.SessionID, second.SessionID}, events[0].SessionIDs)

	_, err = store.Load(requestFromRecorder(t, rw1))
	require.Error(t, err)
	_, err = store.Load(requestFromRecorder(t, rw2))
	require.Error(t, err)
}
