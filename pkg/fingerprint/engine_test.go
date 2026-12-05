package fingerprint

import (
	"testing"
	"time"

	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testFactors(ua, ip string) []Factor {
	return []Factor{
		{Name: FactorUserAgent, Value: ua, Stability: Strong, Weight: 2},
		{Name: FactorClientIP, Value: ip, Stability: Weak, Weight: 1},
	}
}

func newTestEngine(cfg Config, now time.Time) *Engine {
	engine := NewEngine(cfg)
	current := now
	engine.SetClock(func() time.Time { return current })
	return engine
}

func onboardedState(t *testing.T, engine *Engine, factors []Factor) *State {
	t.Helper()
	state := NewState()
	decision, err := engine.Evaluate(state, factors)
	require.NoError(t, err)
	require.Equal(t, ActionOnboard, decision.Action)
	assert.Equal(t, 100, decision.Score)
	return state
}

func TestOnboardEstablishesBaselineWithoutDrift(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	engine := newTestEngine(DefaultConfig(), now)

	state := NewState()
	decision, err := engine.Evaluate(state, testFactors("ua-1", "10.0.0.1"))
	require.NoError(t, err)

	assert.Equal(t, ActionOnboard, decision.Action)
	assert.Equal(t, 100, state.StabilityScore)
	assert.Equal(t, "ua-1", state.Baselines[FactorUserAgent])
	assert.Equal(t, "10.0.0.1", state.Baselines[FactorClientIP])
	assert.Nil(t, state.LastDrift)
	assert.Empty(t, state.DriftHistory)
	assert.Equal(t, sessionsapi.StabilityStrong, state.FactorStability[FactorUserAgent])
	assert.Equal(t, sessionsapi.StabilityWeak, state.FactorStability[FactorClientIP])
}

func TestExactMatchIsAllowedWithoutDriftEvent(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	engine := newTestEngine(DefaultConfig(), now)
	state := onboardedState(t, engine, testFactors("ua-1", "10.0.0.1"))

	decision, err := engine.Evaluate(state, testFactors("ua-1", "10.0.0.1"))
	require.NoError(t, err)

	assert.Equal(t, ActionAllow, decision.Action)
	assert.Equal(t, 100, decision.Score)
	assert.Empty(t, decision.Events)
	assert.Nil(t, state.LastDrift)
}

// Edge case 1: only a weak factor (client IP) changes. The session must be
// tolerated, stay valid and adopt the new network as the baseline.
func TestWeakFactorOnlyChangeIsTolerated(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	engine := newTestEngine(DefaultConfig(), now)
	state := onboardedState(t, engine, testFactors("ua-1", "10.0.0.1"))

	decision, err := engine.Evaluate(state, testFactors("ua-1", "192.168.1.9"))
	require.NoError(t, err)

	assert.Equal(t, ActionTolerate, decision.Action)
	assert.False(t, decision.StrongChanged)
	// UA weight 2 of total 3 still matches -> floor(200/3) = 66.
	assert.Equal(t, 66, decision.Score)
	require.Len(t, decision.Events, 1)
	assert.Equal(t, ChangeWeak, decision.Events[0].Kind)
	assert.Equal(t, FactorClientIP, decision.Events[0].Factor)
	assert.False(t, decision.Events[0].Invalidate)

	// The weak baseline is adopted so the next identical request is a match.
	assert.Equal(t, "192.168.1.9", state.Baselines[FactorClientIP])
	assert.Equal(t, "ua-1", state.Baselines[FactorUserAgent])

	again, err := engine.Evaluate(state, testFactors("ua-1", "192.168.1.9"))
	require.NoError(t, err)
	assert.Equal(t, ActionAllow, again.Action)
	assert.Equal(t, 100, again.Score)
}

// Edge case 2: a strong factor (User-Agent) changes. The session must be
// invalidated regardless of the score and the old baseline must be retained.
func TestStrongFactorChangeInvalidates(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	engine := newTestEngine(DefaultConfig(), now)
	state := onboardedState(t, engine, testFactors("ua-1", "10.0.0.1"))

	decision, err := engine.Evaluate(state, testFactors("ua-2", "10.0.0.1"))
	require.NoError(t, err)

	assert.Equal(t, ActionInvalidate, decision.Action)
	assert.True(t, decision.StrongChanged)
	// Only the weak IP still matches -> floor(100/3) = 33, below the 60 floor.
	assert.Equal(t, 33, decision.Score)
	require.Len(t, decision.Events, 1)
	assert.Equal(t, ChangeStrong, decision.Events[0].Kind)
	assert.True(t, decision.Events[0].Invalidate)

	// Strong baselines are never adopted on invalidation.
	assert.Equal(t, "ua-1", state.Baselines[FactorUserAgent])
	require.NotNil(t, state.LastDrift)
	assert.Equal(t, ChangeStrong, state.LastDrift.Kind)
}

// When a strong and a weak factor drift on the same request the session is
// invalidated and neither baseline is adopted, so a subsequent request cannot
// silently inherit the attacker's weak factor value.
func TestMixedStrongAndWeakDriftDoesNotAdoptBaseline(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	engine := newTestEngine(DefaultConfig(), now)
	state := onboardedState(t, engine, testFactors("ua-1", "10.0.0.1"))

	decision, err := engine.Evaluate(state, testFactors("ua-2", "192.168.1.9"))
	require.NoError(t, err)

	assert.Equal(t, ActionInvalidate, decision.Action)
	assert.True(t, decision.StrongChanged)
	assert.Equal(t, 0, decision.Score)

	// Both baselines must be retained unchanged after invalidation.
	assert.Equal(t, "ua-1", state.Baselines[FactorUserAgent])
	assert.Equal(t, "10.0.0.1", state.Baselines[FactorClientIP])
}

// Edge case 3a: a weak factor goes missing. It is tolerated, the score stays
// above the threshold and the empty value is adopted as the baseline.
func TestWeakFactorMissingIsTolerated(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	engine := newTestEngine(DefaultConfig(), now)
	state := onboardedState(t, engine, testFactors("ua-1", "10.0.0.1"))

	decision, err := engine.Evaluate(state, testFactors("ua-1", ""))
	require.NoError(t, err)

	assert.Equal(t, ActionTolerate, decision.Action)
	assert.Equal(t, []string{FactorClientIP}, decision.MissingFactors)
	assert.Equal(t, 66, decision.Score)
	require.Len(t, decision.Events, 1)
	assert.Equal(t, ChangeMissing, decision.Events[0].Kind)
	assert.False(t, decision.Events[0].Invalidate)
	assert.Equal(t, "", state.Baselines[FactorClientIP])

	// A second identical request no longer raises drift.
	again, err := engine.Evaluate(state, testFactors("ua-1", ""))
	require.NoError(t, err)
	assert.Equal(t, ActionAllow, again.Action)
}

// Edge case 3b: a strong factor goes missing while the weak factor matches.
// The score drops below the threshold so the session is invalidated, but the
// event is explicitly classified as missing rather than a strong change.
func TestStrongFactorMissingInvalidatesByScore(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	engine := newTestEngine(DefaultConfig(), now)
	state := onboardedState(t, engine, testFactors("ua-1", "10.0.0.1"))

	decision, err := engine.Evaluate(state, testFactors("", "10.0.0.1"))
	require.NoError(t, err)

	assert.Equal(t, ActionInvalidate, decision.Action)
	assert.False(t, decision.StrongChanged)
	assert.Equal(t, []string{FactorUserAgent}, decision.MissingFactors)
	assert.Equal(t, 33, decision.Score)
	require.Len(t, decision.Events, 1)
	assert.Equal(t, ChangeMissing, decision.Events[0].Kind)
	assert.True(t, decision.Events[0].Invalidate)
}

// Edge case 3c: every factor missing on an already onboarded session scores
// zero and must be invalidated.
func TestAllFactorsMissingInvalidates(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	engine := newTestEngine(DefaultConfig(), now)
	state := onboardedState(t, engine, testFactors("ua-1", "10.0.0.1"))

	decision, err := engine.Evaluate(state, testFactors("", ""))
	require.NoError(t, err)

	assert.Equal(t, ActionInvalidate, decision.Action)
	assert.Equal(t, 0, decision.Score)
	assert.ElementsMatch(t, []string{FactorUserAgent, FactorClientIP}, decision.MissingFactors)
}

// A missing factor on a brand-new session is onboarded, not treated as drift.
func TestMissingFactorOnOnboardingDoesNotDrift(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	engine := newTestEngine(DefaultConfig(), now)

	state := NewState()
	decision, err := engine.Evaluate(state, testFactors("ua-1", ""))
	require.NoError(t, err)

	assert.Equal(t, ActionOnboard, decision.Action)
	assert.Equal(t, []string{FactorClientIP}, decision.MissingFactors)
	assert.Empty(t, decision.Events)
	assert.Nil(t, state.LastDrift)
}

// Edge case 4: repeated weak drift inside the drift window. Each individual
// network switch is tolerated, but once the per-window limit is crossed the
// session is invalidated. Drift outside the window ages out.
func TestRepeatedDriftWithinWindowInvalidates(t *testing.T) {
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	cfg := Config{
		MinStabilityScore: 60,
		DriftWindow:       10 * time.Minute,
		MaxDriftPerWindow: 3,
		MaxHistory:        20,
	}
	current := base
	engine := NewEngine(cfg)
	engine.SetClock(func() time.Time { return current })

	state := onboardedState(t, engine, testFactors("ua-1", "10.0.0.1"))

	for i, ip := range []string{"10.0.0.2", "10.0.0.3", "10.0.0.4"} {
		current = base.Add(time.Duration(i+1) * time.Minute)
		decision, err := engine.Evaluate(state, testFactors("ua-1", ip))
		require.NoError(t, err)
		assert.Equal(t, ActionTolerate, decision.Action, "drift %d should be tolerated", i+1)
		assert.Equal(t, i+1, decision.WindowDriftCount)
	}

	// The 4th drift within the window exceeds the limit of 3.
	current = base.Add(4 * time.Minute)
	overLimit, err := engine.Evaluate(state, testFactors("ua-1", "10.0.0.5"))
	require.NoError(t, err)
	assert.Equal(t, ActionInvalidate, overLimit.Action)
	assert.Equal(t, 4, overLimit.WindowDriftCount)

	// More than one window after the last drift, all old timestamps have aged
	// out; a fresh weak drift is tolerated again with a reset counter.
	current = base.Add(15 * time.Minute)
	recovered, err := engine.Evaluate(state, testFactors("ua-1", "10.0.0.6"))
	require.NoError(t, err)
	assert.Equal(t, ActionTolerate, recovered.Action)
	assert.Equal(t, 1, recovered.WindowDriftCount)
}

func TestDriftHistoryIsBounded(t *testing.T) {
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	cfg := Config{
		MinStabilityScore: 60,
		DriftWindow:       time.Hour,
		MaxDriftPerWindow: 0, // disable window-based invalidation
		MaxHistory:        3,
	}
	current := base
	engine := NewEngine(cfg)
	engine.SetClock(func() time.Time { return current })

	state := onboardedState(t, engine, testFactors("ua-1", "10.0.0.1"))

	for i := 0; i < 5; i++ {
		current = base.Add(time.Duration(i+1) * time.Minute)
		_, err := engine.Evaluate(state, testFactors("ua-1", "10.0.0."+string(rune('2'+i))))
		require.NoError(t, err)
	}

	assert.Len(t, state.DriftHistory, 3)
	require.NotNil(t, state.LastDrift)
	assert.Equal(t, state.DriftHistory[len(state.DriftHistory)-1].At, state.LastDrift.At)
}

func TestEvaluateRejectsNilStateAndBadWeights(t *testing.T) {
	engine := NewEngine(DefaultConfig())

	_, err := engine.Evaluate(nil, testFactors("ua", "ip"))
	assert.Error(t, err)

	state := NewState()
	_, err = engine.Evaluate(state, []Factor{{Name: "x", Value: "v", Stability: Weak, Weight: 0}})
	assert.Error(t, err)
}

func TestNewEngineAppliesDefaultsForZeroValues(t *testing.T) {
	engine := NewEngine(Config{})
	expected := DefaultConfig()
	// Zero explicitly disables the per-window drift limit and must be kept.
	expected.MaxDriftPerWindow = 0
	assert.Equal(t, expected, engine.cfg)

	engine = NewEngine(Config{MaxDriftPerWindow: -1})
	assert.Equal(t, DefaultConfig().MaxDriftPerWindow, engine.cfg.MaxDriftPerWindow)
}
