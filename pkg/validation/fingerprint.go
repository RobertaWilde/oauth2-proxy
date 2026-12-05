package validation

import (
	"fmt"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
)

// validateFingerprint validates the device fingerprint drift policy.
func validateFingerprint(o *options.Options) []string {
	if !o.Fingerprint.Enabled {
		return nil
	}

	var msgs []string

	score := o.Fingerprint.MinStabilityScore
	if score < 0 || score > 100 {
		msgs = append(msgs, fmt.Sprintf(
			"fingerprint-min-stability-score must be between 0 and 100, got %d", score))
	}

	if o.Fingerprint.DriftWindow <= 0 {
		msgs = append(msgs, "fingerprint-drift-window must be greater than zero when fingerprinting is enabled")
	}

	if o.Fingerprint.MaxDriftPerWindow < 0 {
		msgs = append(msgs, "fingerprint-max-drift-per-window must be zero (disabled) or positive")
	}

	if o.Fingerprint.MaxDriftHistory <= 0 {
		msgs = append(msgs, "fingerprint-max-drift-history must be greater than zero when fingerprinting is enabled")
	}

	if o.Fingerprint.MaxRegistryRows < 0 {
		msgs = append(msgs, "fingerprint-max-registry-rows must be zero (unbounded) or positive")
	}

	return msgs
}
