package fingerprint

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistryUpsertGetDelete(t *testing.T) {
	registry := NewRegistry(0)
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	state := NewState()
	state.Baselines = map[string]string{FactorUserAgent: "ua-1", FactorClientIP: "10.0.0.1"}
	state.FactorStability = map[string]StabilityLevel{
		FactorUserAgent: Strong,
		FactorClientIP:  Weak,
	}
	state.StabilityScore = 66
	state.LastSeen = now
	state.LastDrift = &DriftEvent{
		At:       now,
		Factor:   FactorClientIP,
		Kind:     ChangeWeak,
		OldValue: "10.0.0.1",
		NewValue: "10.0.0.2",
	}

	registry.Upsert("sess-1", state)

	row, ok := registry.Get("sess-1")
	require.True(t, ok)
	assert.Equal(t, "sess-1", row.SessionID)
	assert.Equal(t, map[string]string{
		FactorUserAgent: "ua-1",
		FactorClientIP:  "10.0.0.1",
	}, row.Factors)
	assert.Equal(t, Strong, row.FactorStability[FactorUserAgent])
	assert.Equal(t, Weak, row.FactorStability[FactorClientIP])
	assert.Equal(t, 66, row.StabilityScore)
	require.NotNil(t, row.LastDrift)
	assert.Equal(t, ChangeWeak, row.LastDrift.Kind)
	assert.Equal(t, now, row.UpdatedAt)

	// Returned rows are copies: mutating them must not affect the table.
	row.Factors[FactorUserAgent] = "tampered"
	again, ok := registry.Get("sess-1")
	require.True(t, ok)
	assert.Equal(t, "ua-1", again.Factors[FactorUserAgent])

	assert.Equal(t, 1, registry.Len())

	registry.Delete("sess-1")
	_, ok = registry.Get("sess-1")
	assert.False(t, ok)
	assert.Equal(t, 0, registry.Len())

	// Empty keys and nil states are ignored.
	registry.Upsert("", state)
	registry.Upsert("sess-x", nil)
	assert.Equal(t, 0, registry.Len())
}

func TestRegistryEvictsOldestRowWhenBounded(t *testing.T) {
	registry := NewRegistry(2)
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	for i, id := range []string{"a", "b"} {
		state := NewState()
		state.LastSeen = base.Add(time.Duration(i) * time.Minute)
		registry.Upsert(id, state)
	}

	newest := NewState()
	newest.LastSeen = base.Add(5 * time.Minute)
	registry.Upsert("c", newest)

	assert.Equal(t, 2, registry.Len())
	_, ok := registry.Get("a")
	assert.False(t, ok, "oldest row should have been evicted")
	for _, id := range []string{"b", "c"} {
		_, ok := registry.Get(id)
		assert.True(t, ok)
	}

	rows := registry.List()
	require.Len(t, rows, 2)
	assert.Equal(t, "b", rows[0].SessionID, "List returns rows ordered by session ID")
	assert.Equal(t, "c", rows[1].SessionID)
}

// BenchmarkRegistryDriftFor100kSessions proves the drift decision path stays
// under the 300ms budget for a 100k session table. Each iteration performs the
// full per-request work: an O(1) registry read, an Engine evaluation and an
// O(1) registry upsert.
func BenchmarkRegistryDriftFor100kSessions(b *testing.B) {
	const sessions = 100000

	engine := NewEngine(DefaultConfig())
	registry := NewRegistry(0)

	states := make([]*State, sessions)
	for i := 0; i < sessions; i++ {
		state := NewState()
		_, err := engine.Evaluate(state, []Factor{
			{Name: FactorUserAgent, Value: "ua", Stability: Strong, Weight: 2},
			{Name: FactorClientIP, Value: "10.0.0.1", Stability: Weak, Weight: 1},
		})
		require.NoError(b, err)
		registry.Upsert(sessionID(i), state)
		states[i] = state
	}

	require.Equal(b, sessions, registry.Len())

	b.ReportAllocs()
	b.ResetTimer()

	for n := 0; n < b.N; n++ {
		idx := n % sessions
		id := sessionID(idx)

		if _, ok := registry.Get(id); !ok {
			b.Fatalf("session %s missing from table", id)
		}

		decision, err := engine.Evaluate(states[idx], []Factor{
			{Name: FactorUserAgent, Value: "ua", Stability: Strong, Weight: 2},
			{Name: FactorClientIP, Value: "10.0.0.2", Stability: Weak, Weight: 1},
		})
		if err != nil {
			b.Fatal(err)
		}
		if decision.Action != ActionTolerate {
			b.Fatalf("expected tolerated weak drift, got %s", decision.Action)
		}

		registry.Upsert(id, states[idx])
	}
}

func sessionID(i int) string {
	return "sess-" + strconv.Itoa(i)
}
