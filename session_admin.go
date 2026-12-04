package main

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	middlewareapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/middleware"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/sessions/sessionpolicy"
)

type revokeDeviceRequest struct {
	Account  string `json:"account"`
	DeviceID string `json:"device_id"`
	Reason   string `json:"reason"`
	Actor    string `json:"actor"`
}

type updateSessionLimitRequest struct {
	MaxConcurrentSessions int  `json:"max_sessions_per_account"`
	Prune                 bool `json:"prune"`
}

// SessionAdminDevices returns the account-device-session-last-active index.
func (p *OAuthProxy) SessionAdminDevices(rw http.ResponseWriter, req *http.Request) {
	if !p.authorizeSessionAdmin(rw, req) {
		return
	}

	account := strings.TrimSpace(req.URL.Query().Get("account"))
	devices := p.sessionPolicy.DeviceSummaries(account)
	writeSessionAdminJSON(rw, http.StatusOK, map[string]any{
		"devices": devices,
		"count":   len(devices),
	})
}

// SessionAdminRevokeDevice revokes every session associated with a device ID.
func (p *OAuthProxy) SessionAdminRevokeDevice(rw http.ResponseWriter, req *http.Request) {
	if !p.authorizeSessionAdmin(rw, req) {
		return
	}

	var request revokeDeviceRequest
	if err := json.NewDecoder(req.Body).Decode(&request); err != nil {
		writeSessionAdminJSONError(rw, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	request.Account = strings.TrimSpace(request.Account)
	request.DeviceID = strings.TrimSpace(request.DeviceID)
	if request.DeviceID == "" {
		writeSessionAdminJSONError(rw, http.StatusBadRequest, "device_id is required")
		return
	}
	if strings.TrimSpace(request.Reason) == "" {
		request.Reason = sessionpolicy.ReasonDeviceRevocation
	}

	report, err := p.sessionPolicy.RevokeDevice(req.Context(), request.Account, request.DeviceID, sessionpolicy.EventMeta{
		Account:   request.Account,
		DeviceID:  request.DeviceID,
		Reason:    request.Reason,
		Actor:     request.Actor,
		RequestID: sessionAdminRequestID(req),
	})
	if err != nil {
		writeSessionAdminJSONError(rw, http.StatusBadRequest, err.Error())
		return
	}

	status := http.StatusOK
	if len(report.Failures) > 0 {
		status = http.StatusMultiStatus
	}
	writeSessionAdminJSON(rw, status, map[string]any{
		"account":        report.Event.Account,
		"device_id":      request.DeviceID,
		"matched_count":  report.Event.Count,
		"revoked_count":  len(report.Removed),
		"session_ids":    report.Event.SessionIDs,
		"failures":       report.Failures,
		"audit_event_id": report.Event.EventID,
	})
}

// SessionAdminUpdateLimit changes the runtime per-account concurrency limit and
// optionally trims existing accounts using oldest-first eviction.
func (p *OAuthProxy) SessionAdminUpdateLimit(rw http.ResponseWriter, req *http.Request) {
	if !p.authorizeSessionAdmin(rw, req) {
		return
	}

	var request updateSessionLimitRequest
	if err := json.NewDecoder(req.Body).Decode(&request); err != nil {
		writeSessionAdminJSONError(rw, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	if request.MaxConcurrentSessions < 0 {
		writeSessionAdminJSONError(rw, http.StatusBadRequest, "max_sessions_per_account must be >= 0")
		return
	}

	previous := p.sessionPolicy.MaxConcurrentSessions()
	p.sessionPolicy.SetMaxConcurrentSessions(request.MaxConcurrentSessions)

	reports := []sessionpolicy.Report{}
	evicted := 0
	if request.Prune {
		reports = p.sessionPolicy.PruneAll(req.Context(), request.MaxConcurrentSessions, sessionpolicy.EventMeta{
			Reason:    sessionpolicy.ReasonLimitChanged,
			Actor:     "session-admin",
			RequestID: sessionAdminRequestID(req),
		})
		for _, report := range reports {
			evicted += report.Event.Count
		}
	}

	writeSessionAdminJSON(rw, http.StatusOK, map[string]any{
		"previous_max_sessions_per_account": previous,
		"max_sessions_per_account":          request.MaxConcurrentSessions,
		"pruned":                            request.Prune,
		"evicted_count":                     evicted,
		"reports":                           reports,
	})
}

func (p *OAuthProxy) authorizeSessionAdmin(rw http.ResponseWriter, req *http.Request) bool {
	token := p.sessionPolicy.AdminToken()
	if token == "" {
		http.NotFound(rw, req)
		return false
	}

	provided := strings.TrimSpace(req.Header.Get("X-Session-Admin-Token"))
	if provided == "" {
		if authorization := req.Header.Get("Authorization"); strings.HasPrefix(authorization, "Bearer ") {
			provided = strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer "))
		}
	}
	if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
		writeSessionAdminJSONError(rw, http.StatusUnauthorized, "invalid or missing admin token")
		return false
	}
	return true
}

func sessionAdminRequestID(req *http.Request) string {
	scope := middlewareapi.GetRequestScope(req)
	if scope == nil {
		return ""
	}
	return scope.RequestID
}

func writeSessionAdminJSONError(rw http.ResponseWriter, status int, message string) {
	writeSessionAdminJSON(rw, status, map[string]any{"error": message})
}

func writeSessionAdminJSON(rw http.ResponseWriter, status int, payload any) {
	rw.Header().Set("Content-Type", applicationJSON)
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(status)
	if err := json.NewEncoder(rw).Encode(payload); err != nil {
		// Headers and status are already sent; this only covers a broken connection.
		return
	}
}
