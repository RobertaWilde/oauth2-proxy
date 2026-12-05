package fingerprint

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDriftDecisionFor100kSessionsUnder300ms is the acceptance test for the
// performance requirement: evaluating drift for 100,000 sessions must complete
// within 300ms. The table is pre-populated to the target size and every
// session performs a full read + evaluate + upsert cycle with a weak factor
// drift (the expensive tolerated path, which also rewrites the baseline).
func TestDriftDecisionFor100kSessionsUnder300ms(t *testing.T) {
	const (
		sessionCount = 100000
		budget       = 300 * time.Millisecond
	)

	engine := NewEngine(DefaultConfig())
	registry := NewRegistry(0)

	states := make([]*State, sessionCount)
	for i := 0; i < sessionCount; i++ {
		state := NewState()
		_, err := engine.Evaluate(state, []Factor{
			{Name: FactorUserAgent, Value: "ua", Stability: Strong, Weight: 2},
			{Name: FactorClientIP, Value: "10.0.0.1", Stability: Weak, Weight: 1},
		})
		require.NoError(t, err)

		id := sessionID(i)
		registry.Upsert(id, state)
		states[i] = state
	}
	require.Equal(t, sessionCount, registry.Len())

	start := time.Now()
	for i := 0; i < sessionCount; i++ {
		id := sessionID(i)
		if _, ok := registry.Get(id); !ok {
			t.Fatalf("session %s missing from fingerprint table", id)
		}

		decision, err := engine.Evaluate(states[i], []Factor{
			{Name: FactorUserAgent, Value: "ua", Stability: Strong, Weight: 2},
			{Name: FactorClientIP, Value: "10.0.0.2", Stability: Weak, Weight: 1},
		})
		require.NoError(t, err)
		assert.Equal(t, ActionTolerate, decision.Action)

		registry.Upsert(id, states[i])
	}
	elapsed := time.Since(start)

	assert.Less(t, elapsed, budget,
		"drift evaluation for %d sessions took %s, must be below %s", sessionCount, elapsed, budget)
	t.Logf("drift decisions for %d sessions took %s (%.2fµs/session)",
		sessionCount, elapsed, float64(elapsed.Microseconds())/float64(sessionCount))
}
