package sessions

import "time"

// StabilityLevel classifies how stable a fingerprint factor is expected to be
// across the lifetime of a legitimate session.
type StabilityLevel int

const (
	// StabilityWeak factors are expected to change while the same user keeps
	// using the session, for example because the user switched networks. A
	// weak factor change on its own must never invalidate a session.
	StabilityWeak StabilityLevel = 1

	// StabilityStrong factors are expected to remain stable for the lifetime
	// of the session. A strong factor change is treated as takeover risk.
	StabilityStrong StabilityLevel = 2
)

// String returns the human readable name of the stability level.
func (l StabilityLevel) String() string {
	switch l {
	case StabilityWeak:
		return "weak"
	case StabilityStrong:
		return "strong"
	default:
		return "unknown"
	}
}

// FingerprintChangeKind describes how an observed factor relates to its
// baseline.
type FingerprintChangeKind string

const (
	// FingerprintChangeNone means the observed factor matches its baseline.
	FingerprintChangeNone FingerprintChangeKind = "none"
	// FingerprintChangeWeak means a weak factor drifted to a new value.
	FingerprintChangeWeak FingerprintChangeKind = "weak"
	// FingerprintChangeStrong means a strong factor drifted to a new value.
	FingerprintChangeStrong FingerprintChangeKind = "strong"
	// FingerprintChangeMissing means the factor could not be observed.
	FingerprintChangeMissing FingerprintChangeKind = "missing"
)

// FingerprintDriftEvent records a single fingerprint drift observation.
type FingerprintDriftEvent struct {
	// At is when the drift was observed.
	At time.Time `msgpack:"at,omitempty" json:"at"`

	// Factor is the factor that drifted.
	Factor string `msgpack:"factor,omitempty" json:"factor"`

	// Kind is the classified change that triggered the event.
	Kind FingerprintChangeKind `msgpack:"kind,omitempty" json:"kind"`

	// OldValue is the baseline value before the drift.
	OldValue string `msgpack:"old,omitempty" json:"old_value,omitempty"`

	// NewValue is the value observed on the drifting request. It is empty
	// when the factor went missing.
	NewValue string `msgpack:"new,omitempty" json:"new_value,omitempty"`

	// StabilityScore is the session score computed for this request.
	StabilityScore int `msgpack:"score" json:"stability_score"`

	// Invalidate reports whether this event caused the session to be rejected.
	Invalidate bool `msgpack:"inv" json:"invalidate"`
}

// FingerprintState is the persisted device fingerprint state of a session. It
// is embedded in the session record so drift decisions survive proxy restarts
// and work with every session storage backend.
type FingerprintState struct {
	// Baselines maps each factor name to the value treated as normal.
	Baselines map[string]string `msgpack:"bl,omitempty" json:"baselines,omitempty"`

	// FactorStability maps each factor name to its StabilityLevel.
	FactorStability map[string]StabilityLevel `msgpack:"fs,omitempty" json:"factor_stability,omitempty"`

	// FactorWeights maps each factor name to its scoring weight.
	FactorWeights map[string]int `msgpack:"fw,omitempty" json:"factor_weights,omitempty"`

	// StabilityScore is the most recently computed score, from 0 to 100.
	StabilityScore int `msgpack:"ss" json:"stability_score"`

	// LastDrift is the most recent drift event, nil when no drift occurred.
	LastDrift *FingerprintDriftEvent `msgpack:"ld,omitempty" json:"last_drift,omitempty"`

	// DriftHistory retains the most recent drift events for the session.
	DriftHistory []FingerprintDriftEvent `msgpack:"dh,omitempty" json:"drift_history,omitempty"`

	// DriftTimestamps records the time of every drift event, used to detect
	// repeated drift inside a short time window.
	DriftTimestamps []time.Time `msgpack:"dt,omitempty" json:"-"`

	// LastSeen is the last time the fingerprint was evaluated.
	LastSeen time.Time `msgpack:"ls,omitempty" json:"last_seen,omitempty"`
}

// NewFingerprintState returns an empty fingerprint state ready for
// first-time onboarding.
func NewFingerprintState() *FingerprintState {
	return &FingerprintState{
		Baselines:       map[string]string{},
		FactorStability: map[string]StabilityLevel{},
		FactorWeights:   map[string]int{},
	}
}
