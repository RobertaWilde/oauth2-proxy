package options

import (
	"time"

	"github.com/spf13/pflag"
)

// FingerprintOptions configures device fingerprint stability grading and
// drift tolerance. The fingerprint combines strong factors (e.g. User-Agent)
// with weak factors (e.g. client IP); weak factor drift on its own never
// invalidates a session.
type FingerprintOptions struct {
	// Enabled turns on fingerprint based drift detection.
	Enabled bool `flag:"fingerprint-enabled" cfg:"fingerprint_enabled"`

	// MinStabilityScore is the stability score (0-100) below which the
	// session is invalidated. Weak-only drift stays above the default while
	// strong factor drift drops below it.
	MinStabilityScore int `flag:"fingerprint-min-stability-score" cfg:"fingerprint_min_stability_score"`

	// DriftWindow is the period over which repeated drift events are counted.
	DriftWindow time.Duration `flag:"fingerprint-drift-window" cfg:"fingerprint_drift_window"`

	// MaxDriftPerWindow is the number of tolerated drift events allowed inside
	// DriftWindow before the session is invalidated. Zero disables the limit.
	MaxDriftPerWindow int `flag:"fingerprint-max-drift-per-window" cfg:"fingerprint_max_drift_per_window"`

	// MaxDriftHistory bounds the drift events retained per session.
	MaxDriftHistory int `flag:"fingerprint-max-drift-history" cfg:"fingerprint_max_drift_history"`

	// MaxRegistryRows bounds the in-memory fingerprint table. Zero means the
	// table is unbounded.
	MaxRegistryRows int `flag:"fingerprint-max-registry-rows" cfg:"fingerprint_max_registry_rows"`
}

// fingerprintDefaults returns the recommended fingerprint configuration.
func fingerprintDefaults() FingerprintOptions {
	return FingerprintOptions{
		Enabled:           false,
		MinStabilityScore: 60,
		DriftWindow:       10 * time.Minute,
		MaxDriftPerWindow: 5,
		MaxDriftHistory:   20,
		MaxRegistryRows:   100000,
	}
}

// fingerprintFlagSet registers the command line flags for FingerprintOptions.
func fingerprintFlagSet() *pflag.FlagSet {
	flagSet := pflag.NewFlagSet("fingerprint", pflag.ExitOnError)
	defaults := fingerprintDefaults()

	flagSet.Bool("fingerprint-enabled", defaults.Enabled,
		"enable device fingerprint stability grading and drift tolerance; weak factors such as client IP drifting on their own will not invalidate sessions")
	flagSet.Int("fingerprint-min-stability-score", defaults.MinStabilityScore,
		"minimum stability score (0-100) required to keep a session; drift below this score invalidates the session")
	flagSet.Duration("fingerprint-drift-window", defaults.DriftWindow,
		"time window over which repeated fingerprint drift events are counted")
	flagSet.Int("fingerprint-max-drift-per-window", defaults.MaxDriftPerWindow,
		"maximum number of tolerated drift events within the drift window before the session is invalidated; 0 disables the limit")
	flagSet.Int("fingerprint-max-drift-history", defaults.MaxDriftHistory,
		"maximum number of drift events retained per session")
	flagSet.Int("fingerprint-max-registry-rows", defaults.MaxRegistryRows,
		"maximum number of rows kept in the in-memory session fingerprint table; 0 means unbounded")

	return flagSet
}
