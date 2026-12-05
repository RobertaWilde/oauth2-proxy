package sessions

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmihailenco/msgpack/v5"
)

func TestSessionStateFingerprintRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	original := &SessionState{
		ID:    "sess-persist-1",
		Email: "user@example.com",
		Fingerprint: &FingerprintState{
			Baselines: map[string]string{
				"user_agent": "ua-1",
				"client_ip":  "10.0.0.1",
			},
			FactorStability: map[string]StabilityLevel{
				"user_agent": StabilityStrong,
				"client_ip":  StabilityWeak,
			},
			FactorWeights: map[string]int{
				"user_agent": 2,
				"client_ip":  1,
			},
			StabilityScore: 66,
			LastDrift: &FingerprintDriftEvent{
				At:             now,
				Factor:         "client_ip",
				Kind:           FingerprintChangeWeak,
				OldValue:       "10.0.0.1",
				NewValue:       "192.168.1.9",
				StabilityScore: 66,
				Invalidate:     false,
			},
			DriftHistory: []FingerprintDriftEvent{
				{
					At:             now.Add(-time.Minute),
					Factor:         "client_ip",
					Kind:           FingerprintChangeMissing,
					OldValue:       "10.0.0.1",
					StabilityScore: 66,
				},
			},
			DriftTimestamps: []time.Time{now.Add(-time.Minute), now},
			LastSeen:        now,
		},
	}

	packed, err := msgpack.Marshal(original)
	require.NoError(t, err)

	var decoded SessionState
	require.NoError(t, msgpack.Unmarshal(packed, &decoded))

	assert.Equal(t, original.ID, decoded.ID)
	assert.Equal(t, original.Email, decoded.Email)

	require.NotNil(t, decoded.Fingerprint)
	fp := decoded.Fingerprint
	assert.Equal(t, 66, fp.StabilityScore)
	assert.Equal(t, original.Fingerprint.Baselines, fp.Baselines)
	assert.Equal(t, original.Fingerprint.FactorStability, fp.FactorStability)
	assert.Equal(t, original.Fingerprint.FactorWeights, fp.FactorWeights)
	require.Len(t, fp.DriftTimestamps, 2)
	assert.True(t, fp.DriftTimestamps[0].Equal(now.Add(-time.Minute)))
	assert.True(t, fp.DriftTimestamps[1].Equal(now))
	assert.True(t, fp.LastSeen.Equal(now))

	require.NotNil(t, fp.LastDrift)
	assert.Equal(t, FingerprintChangeWeak, fp.LastDrift.Kind)
	assert.Equal(t, "client_ip", fp.LastDrift.Factor)
	assert.Equal(t, "10.0.0.1", fp.LastDrift.OldValue)
	assert.Equal(t, "192.168.1.9", fp.LastDrift.NewValue)

	require.Len(t, fp.DriftHistory, 1)
	assert.Equal(t, FingerprintChangeMissing, fp.DriftHistory[0].Kind)
	assert.True(t, fp.DriftHistory[0].At.Equal(now.Add(-time.Minute)))
}

func TestSessionStateEnsureIDAndFingerprint(t *testing.T) {
	session := &SessionState{}

	first := session.EnsureID()
	assert.NotEmpty(t, first)
	// Repeated calls must return the same stable identifier.
	assert.Equal(t, first, session.EnsureID())

	fingerprint := session.EnsureFingerprint()
	require.NotNil(t, fingerprint)
	assert.Same(t, fingerprint, session.EnsureFingerprint())
	assert.Empty(t, fingerprint.Baselines)
}

func TestStabilityLevelString(t *testing.T) {
	assert.Equal(t, "weak", StabilityWeak.String())
	assert.Equal(t, "strong", StabilityStrong.String())
	assert.Equal(t, "unknown", StabilityLevel(99).String())
}
