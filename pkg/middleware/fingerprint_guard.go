package middleware

import (
	"net/http"

	"github.com/justinas/alice"
	middlewareapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/middleware"
	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/fingerprint"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/logger"
)

// FingerprintGuardOptions configures the session fingerprint guard.
type FingerprintGuardOptions struct {
	// Engine applies the stability grading and drift tolerance policy.
	Engine *fingerprint.Engine

	// Extractor collects the fingerprint factors from each request.
	Extractor fingerprint.FactorExtractor

	// Registry mirrors the per-session fingerprint state into the
	// "session - fingerprint factors - stability score - last drift" table.
	Registry *fingerprint.Registry

	// SessionStore is used to clear sessions that exceed the drift tolerance.
	SessionStore sessionsapi.SessionStore
}

// NewFingerprintGuard returns a middleware that grades the stability of the
// request's device fingerprint against the baseline persisted on the session.
// Weak factor drift is tolerated and never clears the session; strong factor
// drift, a stability score below the configured threshold, or repeated drift
// inside the drift window clears the session so the user re-authenticates.
func NewFingerprintGuard(opts *FingerprintGuardOptions) alice.Constructor {
	guard := &fingerprintGuard{
		engine:       opts.Engine,
		extractor:    opts.Extractor,
		registry:     opts.Registry,
		sessionStore: opts.SessionStore,
	}
	return guard.wrap
}

type fingerprintGuard struct {
	engine       *fingerprint.Engine
	extractor    fingerprint.FactorExtractor
	registry     *fingerprint.Registry
	sessionStore sessionsapi.SessionStore
}

func (g *fingerprintGuard) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		scope := middlewareapi.GetRequestScope(req)
		// A scope is always injected before this handler; requests without a
		// loaded session simply pass through and get authenticated downstream.
		if scope == nil || scope.Session == nil {
			next.ServeHTTP(rw, req)
			return
		}

		session := scope.Session
		factors, err := g.extractor.Extract(req)
		if err != nil {
			// Failing to observe a factor must not lock users out; let the
			// request continue without updating the fingerprint baseline.
			logger.Errorf("fingerprint: unable to extract factors: %v", err)
			next.ServeHTTP(rw, req)
			return
		}

		sessionID := session.EnsureID()
		state := session.EnsureFingerprint()

		decision, err := g.engine.Evaluate(state, factors)
		if err != nil {
			logger.Errorf("fingerprint: drift evaluation failed: %v", err)
			next.ServeHTTP(rw, req)
			return
		}

		// Mirror the evaluated state into the observability table on every
		// request so the table always reflects the current score and drift.
		g.registry.Upsert(sessionID, state)

		switch decision.Action {
		case fingerprint.ActionOnboard:
			logger.Printf("fingerprint: onboarded baseline for session %s", sessionID)
			// Persist the generated session ID and initial baseline so they
			// survive across requests and proxy restarts.
			if err := g.sessionStore.Save(rw, req, session); err != nil {
				logger.Errorf("fingerprint: failed persisting onboarded baseline: %v", err)
			}
		case fingerprint.ActionTolerate:
			logger.Printf(
				"fingerprint: tolerated drift for session %s (score:%d window_drifts:%d events:%d)",
				sessionID, decision.Score, decision.WindowDriftCount, len(decision.Events),
			)
			if err := g.sessionStore.Save(rw, req, session); err != nil {
				logger.Errorf("fingerprint: failed persisting tolerated drift: %v", err)
			}
		case fingerprint.ActionInvalidate:
			logger.Printf(
				"fingerprint: invalidating session %s (score:%d strong_changed:%t missing:%v window_drifts:%d)",
				sessionID, decision.Score, decision.StrongChanged, decision.MissingFactors,
				decision.WindowDriftCount,
			)
			g.registry.Delete(sessionID)
			if err := g.sessionStore.Clear(rw, req); err != nil {
				logger.Errorf("fingerprint: failed clearing drifted session: %v", err)
			}
			// Drop the in-memory session so downstream handlers treat the
			// request as unauthenticated and trigger re-authentication.
			scope.Session = nil
			return
		}

		next.ServeHTTP(rw, req)
	})
}
