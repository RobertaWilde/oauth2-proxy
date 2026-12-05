package fingerprint

import (
	"time"

	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
)

// The persisted state and event types live next to SessionState so they can
// be embedded in the session record without an import cycle. They are
// re-exported here as aliases so callers can use a single fingerprint package.
type (
	// State is the persisted fingerprint state of a session.
	State = sessionsapi.FingerprintState

	// DriftEvent records a single fingerprint drift observation.
	DriftEvent = sessionsapi.FingerprintDriftEvent

	// ChangeKind describes how an observed factor relates to its baseline.
	ChangeKind = sessionsapi.FingerprintChangeKind
)

const (
	// ChangeNone means the observed factor matches its baseline.
	ChangeNone = sessionsapi.FingerprintChangeNone
	// ChangeWeak means a weak factor drifted to a new, present value.
	ChangeWeak = sessionsapi.FingerprintChangeWeak
	// ChangeStrong means a strong factor drifted to a new, present value.
	ChangeStrong = sessionsapi.FingerprintChangeStrong
	// ChangeMissing means the factor could not be observed on this request.
	ChangeMissing = sessionsapi.FingerprintChangeMissing
)

// NewState returns an empty fingerprint state ready for first-time onboarding.
func NewState() *State {
	return sessionsapi.NewFingerprintState()
}

// Action is the outcome of a drift evaluation.
type Action int

const (
	// ActionOnboard means no baseline existed yet; the request was recorded
	// as the trusted baseline and the session continues.
	ActionOnboard Action = iota

	// ActionAllow means the fingerprint matched the baseline.
	ActionAllow

	// ActionTolerate means drift happened but stayed within the tolerance
	// policy (weak-only change, tolerable missing factor, or score threshold).
	// The session must remain valid; the baseline is adapted to the request.
	ActionTolerate

	// ActionInvalidate means the drift exceeds the tolerance policy and the
	// session must be cleared so the user re-authenticates.
	ActionInvalidate
)

// String returns the human readable action name.
func (a Action) String() string {
	switch a {
	case ActionOnboard:
		return "onboard"
	case ActionAllow:
		return "allow"
	case ActionTolerate:
		return "tolerate"
	case ActionInvalidate:
		return "invalidate"
	default:
		return "unknown"
	}
}

// Decision is the result of evaluating one request against a session state.
type Decision struct {
	// Action is the final verdict.
	Action Action

	// Score is the stability score computed for this request (0-100).
	Score int

	// Events contains the per-factor drift events recorded on this request.
	Events []DriftEvent

	// StrongChanged reports whether at least one strong factor changed.
	StrongChanged bool

	// MissingFactors lists factors that could not be observed.
	MissingFactors []string

	// WindowDriftCount is the number of tolerated drift events inside the
	// configured drift window after this request was counted.
	WindowDriftCount int
}

// Config controls the drift tolerance policy.
type Config struct {
	// MinStabilityScore is the score (0-100) below which a session is
	// invalidated. Weak-only drift stays above the default threshold while
	// strong drift drops below it.
	MinStabilityScore int

	// DriftWindow is the period over which repeated drift events are counted.
	DriftWindow time.Duration

	// MaxDriftPerWindow is the number of tolerated drift events allowed inside
	// DriftWindow before the session is invalidated. Zero disables the limit.
	MaxDriftPerWindow int

	// MaxHistory is the maximum number of drift events retained per session.
	MaxHistory int
}

// DefaultConfig returns the recommended tolerance policy.
func DefaultConfig() Config {
	return Config{
		MinStabilityScore: 60,
		DriftWindow:       10 * time.Minute,
		MaxDriftPerWindow: 5,
		MaxHistory:        20,
	}
}

// Engine evaluates request fingerprints against persisted session state.
// It is stateless apart from its configuration and safe for concurrent use.
type Engine struct {
	cfg Config
	now func() time.Time
}

// NewEngine builds an Engine with the given configuration. Non-positive
// values fall back to the defaults so a partially populated config cannot
// disable protection accidentally.
func NewEngine(cfg Config) *Engine {
	defaults := DefaultConfig()
	if cfg.MinStabilityScore <= 0 {
		cfg.MinStabilityScore = defaults.MinStabilityScore
	}
	if cfg.DriftWindow <= 0 {
		cfg.DriftWindow = defaults.DriftWindow
	}
	// Zero is a valid value meaning "disable the per-window limit", so only
	// negative inputs fall back to the default.
	if cfg.MaxDriftPerWindow < 0 {
		cfg.MaxDriftPerWindow = defaults.MaxDriftPerWindow
	}
	if cfg.MaxHistory <= 0 {
		cfg.MaxHistory = defaults.MaxHistory
	}
	return &Engine{cfg: cfg, now: time.Now}
}

// SetClock overrides the time source. It is intended for tests.
func (e *Engine) SetClock(clock func() time.Time) {
	if clock != nil {
		e.now = clock
	}
}
