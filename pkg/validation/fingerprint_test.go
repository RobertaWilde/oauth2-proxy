package validation

import (
	"testing"
	"time"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/stretchr/testify/assert"
)

func validFingerprintOptions() options.FingerprintOptions {
	return options.FingerprintOptions{
		Enabled:           true,
		MinStabilityScore: 60,
		DriftWindow:       10 * time.Minute,
		MaxDriftPerWindow: 5,
		MaxDriftHistory:   20,
		MaxRegistryRows:   100000,
	}
}

func TestValidateFingerprintDisabledSkipsChecks(t *testing.T) {
	opts := &options.Options{Fingerprint: options.FingerprintOptions{Enabled: false}}
	assert.Empty(t, validateFingerprint(opts))
}

func TestValidateFingerprintAcceptsValidConfig(t *testing.T) {
	opts := &options.Options{Fingerprint: validFingerprintOptions()}
	assert.Empty(t, validateFingerprint(opts))
}

func TestValidateFingerprintRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*options.FingerprintOptions)
	}{
		{"score too high", func(f *options.FingerprintOptions) { f.MinStabilityScore = 101 }},
		{"score negative", func(f *options.FingerprintOptions) { f.MinStabilityScore = -1 }},
		{"zero window", func(f *options.FingerprintOptions) { f.DriftWindow = 0 }},
		{"negative drift limit", func(f *options.FingerprintOptions) { f.MaxDriftPerWindow = -1 }},
		{"zero history", func(f *options.FingerprintOptions) { f.MaxDriftHistory = 0 }},
		{"negative registry rows", func(f *options.FingerprintOptions) { f.MaxRegistryRows = -1 }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fingerprint := validFingerprintOptions()
			test.mutate(&fingerprint)
			opts := &options.Options{Fingerprint: fingerprint}
			assert.NotEmpty(t, validateFingerprint(opts))
		})
	}
}

func TestValidateFingerprintAllowsDisabledWindowLimit(t *testing.T) {
	fingerprint := validFingerprintOptions()
	// Zero explicitly disables the per-window drift limit and must validate.
	fingerprint.MaxDriftPerWindow = 0
	opts := &options.Options{Fingerprint: fingerprint}
	assert.Empty(t, validateFingerprint(opts))
}
