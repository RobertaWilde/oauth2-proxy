package sessionpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	pkgcookies "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/cookies"
)

const (
	// DefaultDeviceIDHeader is the client-supplied device identity header.
	DefaultDeviceIDHeader = "X-Device-ID"
	// DefaultDeviceIDCookie is the proxy-assigned persistent device cookie.
	DefaultDeviceIDCookie = "_oauth2_proxy_device"
)

// ErrSessionRevoked indicates that an indexed session was evicted or revoked.
var ErrSessionRevoked = errors.New("session was revoked or evicted")

var deviceIDPattern = regexp.MustCompile(`[^A-Za-z0-9._:-]`)

type credential struct {
	CookieHeader string
	StorageKey   string
}

// Store wraps an existing sessions.SessionStore and maintains the
// account-session-device-last-active index. It does not replace or migrate the
// underlying cookie or Redis storage format.
type Store struct {
	base       sessionsapi.SessionStore
	governor   *Governor
	cookieOpts *options.Cookie
	policy     options.SessionPolicyOptions

	deviceHeader string
	deviceCookie string

	maxConcurrent atomic.Int64
	credentials   sync.Map // session ID -> credential
	auditFile     *FileAuditSink
}

var _ sessionsapi.SessionStore = (*Store)(nil)

// NewStore wraps base with the session policy index and enforcement.
func NewStore(base sessionsapi.SessionStore, policy options.SessionPolicyOptions, cookieOpts *options.Cookie) (*Store, error) {
	if base == nil {
		return nil, errors.New("session policy store requires an underlying session store")
	}
	if cookieOpts == nil {
		return nil, errors.New("session policy store requires cookie options")
	}

	// Empty values explicitly disable the corresponding device identity source.
	// The production options and flag sets supply the documented defaults.
	deviceHeader := strings.TrimSpace(policy.DeviceIDHeader)
	deviceCookie := strings.TrimSpace(policy.DeviceIDCookie)
	if deviceCookie == cookieOpts.Name {
		return nil, fmt.Errorf("device id cookie name %q must differ from session cookie name %q", deviceCookie, cookieOpts.Name)
	}

	auditSink := AuditSink(LoggerAuditSink{})
	var auditFile *FileAuditSink
	if strings.TrimSpace(policy.AuditLogFile) != "" {
		fileSink, err := NewFileAuditSink(policy.AuditLogFile)
		if err != nil {
			return nil, fmt.Errorf("opening session audit log %q: %w", policy.AuditLogFile, err)
		}
		auditFile = fileSink
		auditSink = fileSink
	}

	store := &Store{
		base:         base,
		cookieOpts:   cookieOpts,
		policy:       policy,
		deviceHeader: deviceHeader,
		deviceCookie: deviceCookie,
		auditFile:    auditFile,
	}
	store.maxConcurrent.Store(int64(policy.MaxConcurrentSessions))
	store.governor = NewGovernor(Options{Audit: auditSink})
	store.governor.SetRemover(store.removeRecord)
	return store, nil
}

// Governor exposes the policy coordinator for administrative handlers.
func (s *Store) Governor() *Governor {
	return s.governor
}

// Index exposes the read-only-ish index for diagnostics and tests.
func (s *Store) Index() *Index {
	return s.governor.Index
}

// AdminToken returns the configured administrative API token.
func (s *Store) AdminToken() string {
	return s.policy.AdminToken
}

// MaxConcurrentSessions returns the current per-account limit.
func (s *Store) MaxConcurrentSessions() int {
	return int(s.maxConcurrent.Load())
}

// SetMaxConcurrentSessions updates the active limit without pruning. It is used
// by the administrative limit endpoint; call PruneAll after lowering a limit
// when existing sessions must be trimmed immediately.
func (s *Store) SetMaxConcurrentSessions(limit int) {
	s.maxConcurrent.Store(int64(limit))
}

// RevokeDevice is the store-facing targeted device revocation operation.
func (s *Store) RevokeDevice(ctx context.Context, account, deviceID string, meta EventMeta) (Report, error) {
	return s.governor.RevokeDevice(ctx, account, deviceID, meta)
}

// TrimAccount applies the oldest-eviction rule to one account.
func (s *Store) TrimAccount(ctx context.Context, account string, limit int, meta EventMeta) Report {
	return s.governor.TrimAccount(ctx, account, limit, meta)
}

// PruneAll trims every indexed account to limit.
func (s *Store) PruneAll(ctx context.Context, limit int, meta EventMeta) []Report {
	accounts := s.Index().Accounts()
	reports := make([]Report, 0, len(accounts))
	for _, account := range accounts {
		meta.Account = account
		reports = append(reports, s.governor.TrimAccount(ctx, account, limit, meta))
	}
	return reports
}

// DeviceSummaries returns the account-device-session-last-active projection.
func (s *Store) DeviceSummaries(account string) []DeviceSummary {
	return s.Index().DeviceSummaries(account)
}

// Close releases optional audit file resources.
func (s *Store) Close() error {
	if s.auditFile != nil {
		return s.auditFile.Close()
	}
	return nil
}

// Save persists the session through the underlying store and then updates the
// index. A new login is always persisted first; cap trimming only removes older
// records and never returns a limit error to the login request.
func (s *Store) Save(rw http.ResponseWriter, req *http.Request, session *sessionsapi.SessionState) error {
	if session == nil {
		return errors.New("cannot save nil session")
	}
	now := time.Now()
	account := AccountFromSession(session)
	deviceID := s.resolveDeviceID(req, session)
	deviceCookie := s.deviceCookieForID(req, deviceID)

	if session.SessionID == "" {
		session.SessionID = NewID("ses")
	}
	if session.DeviceID == "" {
		session.DeviceID = deviceID
	}
	session.LastActiveAt = &now

	if err := s.base.Save(rw, req, session); err != nil {
		return err
	}

	s.credentials.Store(session.SessionID, s.credentialFromSave(rw, session))
	record := Record{
		Account:      account,
		SessionID:    session.SessionID,
		DeviceID:     session.DeviceID,
		LastActiveAt: now,
		CreatedAt:    derefTime(session.CreatedAt),
		ExpiresOn:    session.ExpiresOn,
	}
	s.governor.Observe(record)

	limit := s.MaxConcurrentSessions()
	if limit > 0 {
		s.governor.TrimAccount(req.Context(), account, limit, EventMeta{
			Reason: ReasonConcurrencyLimit,
		})
	}

	// Write the device cookie after the session cookie so existing callers and
	// tests that inspect the first Set-Cookie continue to see the session ticket.
	if deviceCookie != nil {
		http.SetCookie(rw, deviceCookie)
	}
	return nil
}

// Load reads the underlying session, refreshes last-active index state and
// rejects sessions that were removed by eviction or device revocation.
func (s *Store) Load(req *http.Request) (*sessionsapi.SessionState, error) {
	session, err := s.base.Load(req)
	if err != nil || session == nil {
		return session, err
	}

	account := AccountFromSession(session)
	if session.SessionID == "" {
		session.SessionID = StableRequestSessionID(req.Header.Get("Cookie"))
	}
	if session.DeviceID == "" {
		session.DeviceID = s.deviceIDFromRequest(req)
	}

	if s.Index().IsRevoked(account, session.SessionID, session.DeviceID) {
		return nil, ErrSessionRevoked
	}

	now := time.Now()
	session.LastActiveAt = &now
	s.credentials.Store(session.SessionID, s.credentialFromRequest(req, session))
	s.governor.Observe(Record{
		Account:      account,
		SessionID:    session.SessionID,
		DeviceID:     session.DeviceID,
		LastActiveAt: now,
		CreatedAt:    derefTime(session.CreatedAt),
		ExpiresOn:    session.ExpiresOn,
	})

	// A lowered runtime limit converges on the next activity for the account.
	// The index removal is atomic, so concurrent requests only trim each victim
	// once; the current session was just marked active and is the newest.
	if limit := s.MaxConcurrentSessions(); limit > 0 {
		s.governor.TrimAccount(req.Context(), account, limit, EventMeta{
			Reason: ReasonConcurrencyLimit,
		})
	}
	return session, nil
}

// Clear clears the underlying session and removes its active index entry.
func (s *Store) Clear(rw http.ResponseWriter, req *http.Request) error {
	if session, err := s.base.Load(req); err == nil && session != nil {
		account := AccountFromSession(session)
		sessionID := session.SessionID
		if sessionID == "" {
			sessionID = StableRequestSessionID(req.Header.Get("Cookie"))
		}
		s.Index().ForgetSession(account, sessionID)
		s.credentials.Delete(sessionID)
	}
	return s.base.Clear(rw, req)
}

// VerifyConnection delegates to the underlying store.
func (s *Store) VerifyConnection(ctx context.Context) error {
	return s.base.VerifyConnection(ctx)
}

func (s *Store) resolveDeviceID(req *http.Request, session *sessionsapi.SessionState) string {
	if session != nil && strings.TrimSpace(session.DeviceID) != "" {
		return NormalizeDevice(session.DeviceID)
	}
	if deviceID := s.deviceIDFromRequest(req); deviceID != "" {
		return deviceID
	}
	return NewID("dev")
}

func (s *Store) deviceIDFromRequest(req *http.Request) string {
	if req == nil {
		return ""
	}
	if s.deviceHeader != "" {
		if value := strings.TrimSpace(req.Header.Get(s.deviceHeader)); value != "" {
			return sanitizeDeviceID(value)
		}
	}
	if s.deviceCookie != "" {
		if cookie, err := req.Cookie(s.deviceCookie); err == nil {
			if value := strings.TrimSpace(cookie.Value); value != "" {
				return sanitizeDeviceID(value)
			}
		}
	}
	return ""
}

func (s *Store) deviceCookieForID(req *http.Request, deviceID string) *http.Cookie {
	if s.deviceCookie == "" || deviceID == "" {
		return nil
	}
	if cookie, err := req.Cookie(s.deviceCookie); err == nil && sanitizeDeviceID(cookie.Value) == deviceID {
		return nil
	}
	expiration := s.policy.DeviceCookieExpiration
	if expiration == 0 {
		expiration = s.cookieOpts.Expire
	}
	return pkgcookies.MakeCookieFromOptions(req, &pkgcookies.CookieOptions{
		Name:       s.deviceCookie,
		Value:      deviceID,
		Domains:    s.cookieOpts.Domains,
		Expiration: expiration,
		SameSite:   s.cookieOpts.SameSite,
		Path:       s.cookieOpts.Path,
		HTTPOnly:   true,
		Secure:     s.cookieOpts.Secure,
	})
}

func (s *Store) credentialFromSave(rw http.ResponseWriter, session *sessionsapi.SessionState) credential {
	cookieHeader := sessionCookieHeaderFromResponse(rw.Header(), s.cookieOpts.Name)
	return credential{
		CookieHeader: cookieHeader,
		StorageKey:   session.StorageKey,
	}
}

func (s *Store) credentialFromRequest(req *http.Request, session *sessionsapi.SessionState) credential {
	return credential{
		CookieHeader: req.Header.Get("Cookie"),
		StorageKey:   session.StorageKey,
	}
}

func (s *Store) removeRecord(ctx context.Context, record Record) error {
	var stored credential
	if value, ok := s.credentials.Load(record.SessionID); ok {
		stored, _ = value.(credential)
	}

	if stored.StorageKey != "" {
		if clearer, ok := s.base.(interface {
			ClearStorageKey(context.Context, string) error
		}); ok {
			return clearer.ClearStorageKey(ctx, stored.StorageKey)
		}
	}
	if stored.CookieHeader != "" {
		request := &http.Request{
			Method: http.MethodPost,
			Header: make(http.Header),
		}
		request = request.WithContext(ctx)
		request.Header.Set("Cookie", stored.CookieHeader)
		return s.base.Clear(httptest.NewRecorder(), request)
	}
	return nil
}

func sessionCookieHeaderFromResponse(header http.Header, sessionCookieName string) string {
	pattern := regexp.MustCompile(`^` + regexp.QuoteMeta(sessionCookieName) + `(?:_\d+)?=`)
	parts := make([]string, 0)
	response := &http.Response{Header: header}
	for _, cookie := range response.Cookies() {
		if pattern.MatchString(cookie.Name + "=") {
			parts = append(parts, cookie.Name+"="+cookie.Value)
		}
	}
	return strings.Join(parts, "; ")
}

func sanitizeDeviceID(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 128 {
		value = value[:128]
	}
	return deviceIDPattern.ReplaceAllString(value, "_")
}

// AccountFromSession returns the stable account key for a session.
func AccountFromSession(session *sessionsapi.SessionState) string {
	if session == nil {
		return UnknownAccount
	}
	if strings.TrimSpace(session.Email) != "" {
		return NormalizeAccount(session.Email)
	}
	if strings.TrimSpace(session.User) != "" {
		return NormalizeAccount(session.User)
	}
	if strings.TrimSpace(session.PreferredUsername) != "" {
		return NormalizeAccount(session.PreferredUsername)
	}
	return UnknownAccount
}

func derefTime(value *time.Time) time.Time {
	if value == nil {
		return time.Time{}
	}
	return *value
}

// FingerprintCookieHeader returns a stable hash of a Cookie header; retained for
// callers that need an external correlation identifier.
func FingerprintCookieHeader(cookieHeader string) string {
	sum := sha256.Sum256([]byte(cookieHeader))
	return hex.EncodeToString(sum[:])
}
