package sessionpolicy

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTrimLimitZeroRemovesAllAndMarksTombstones(t *testing.T) {
	index := NewIndex()
	base := time.Unix(1700000000, 0)
	for i := 0; i < 5; i++ {
		index.Upsert(Record{
			Account:      "alice@example.com",
			SessionID:    fmt.Sprintf("session-%d", i),
			DeviceID:     "device-lost",
			LastActiveAt: base.Add(time.Duration(i) * time.Second),
			CreatedAt:    base,
		})
	}

	victims := index.TrimOldest("alice@example.com", 0)
	require.Len(t, victims, 5)
	assert.Equal(t, 0, index.SessionCount("alice@example.com"))

	for _, victim := range victims {
		assert.True(t, index.IsRevoked("alice@example.com", victim.SessionID, victim.DeviceID))
	}
}

func TestOldestSelectionWithEqualLastActiveUsesStableTieBreakers(t *testing.T) {
	index := NewIndex()
	sameActivity := time.Unix(1700000100, 0)

	records := []Record{
		{Account: "tie@example.com", SessionID: "tie-newest-created", LastActiveAt: sameActivity, CreatedAt: sameActivity.Add(time.Hour)},
		{Account: "tie@example.com", SessionID: "tie-a", LastActiveAt: sameActivity, CreatedAt: sameActivity},
		{Account: "tie@example.com", SessionID: "tie-b", LastActiveAt: sameActivity, CreatedAt: sameActivity},
	}
	ordered := OldestRecords(records, 2)
	require.Len(t, ordered, 2)
	assert.Equal(t, []string{"tie-a", "tie-b"}, []string{ordered[0].SessionID, ordered[1].SessionID})

	// Insertion order is deliberately different from creation order.
	for _, record := range records {
		index.Upsert(record)
	}

	victims := index.TrimOldest("tie@example.com", 1)
	require.Len(t, victims, 2)
	assert.ElementsMatch(t, []string{"tie-a", "tie-b"}, []string{victims[0].SessionID, victims[1].SessionID})

	remaining, ok := index.Get("tie@example.com", "tie-newest-created")
	require.True(t, ok)
	assert.Equal(t, "tie-newest-created", remaining.SessionID)
}

func TestSameDeviceCanHaveMultipleSessionsAndDeviceRevocationRemovesAll(t *testing.T) {
	index := NewIndex()
	base := time.Unix(1700000200, 0)
	for _, sessionID := range []string{"lost-session-1", "lost-session-2"} {
		index.Upsert(Record{
			Account:      "alice@example.com",
			SessionID:    sessionID,
			DeviceID:     "lost-phone",
			LastActiveAt: base,
			CreatedAt:    base,
		})
	}
	index.Upsert(Record{
		Account:      "alice@example.com",
		SessionID:    "safe-session",
		DeviceID:     "safe-laptop",
		LastActiveAt: base.Add(time.Second),
		CreatedAt:    base,
	})

	summaries := index.DeviceSummaries("alice@example.com")
	var lost *DeviceSummary
	for i := range summaries {
		if summaries[i].DeviceID == "lost-phone" {
			lost = &summaries[i]
		}
	}
	require.NotNil(t, lost)
	assert.Equal(t, 2, lost.SessionCount)
	assert.Len(t, lost.Sessions, 2)

	removed := index.RemoveDevice("alice@example.com", "lost-phone")
	require.Len(t, removed, 2)
	assert.Equal(t, 1, index.SessionCount("alice@example.com"))
	assert.True(t, index.IsRevoked("alice@example.com", "lost-session-1", "lost-phone"))
	assert.True(t, index.IsRevoked("alice@example.com", "lost-session-2", "lost-phone"))
	assert.True(t, index.IsRevoked("alice@example.com", "", "lost-phone"))
	assert.False(t, index.IsRevoked("alice@example.com", "safe-session", "safe-laptop"))
}

func TestDeviceRevocationAcrossAccountsUsesWildcardTombstone(t *testing.T) {
	index := NewIndex()
	index.Upsert(Record{Account: "alice@example.com", SessionID: "a1", DeviceID: "shared-device"})
	index.Upsert(Record{Account: "bob@example.com", SessionID: "b1", DeviceID: "shared-device"})

	removed := index.RemoveDevice("", "shared-device")
	assert.Len(t, removed, 2)
	assert.Equal(t, 0, index.AccountCount())
	assert.True(t, index.IsRevoked("alice@example.com", "a1", "shared-device"))
	assert.True(t, index.IsRevoked("bob@example.com", "b1", "shared-device"))
}

func TestTrim100000SessionsWithin300Milliseconds(t *testing.T) {
	if raceInstrumentationEnabled {
		t.Skip("the 300ms performance gate is measured in non-race builds; race instrumentation perturbs timing")
	}
	index := NewIndex()
	const sessionCount = 100000
	base := time.Unix(1700000000, 0)

	for i := 0; i < sessionCount; i++ {
		index.Upsert(Record{
			Account:      "performance@example.com",
			SessionID:    fmt.Sprintf("perf-session-%06d", i),
			DeviceID:     fmt.Sprintf("perf-device-%03d", i%100),
			LastActiveAt: base.Add(time.Duration(i) * time.Millisecond),
			CreatedAt:    base,
		})
	}

	started := time.Now()
	victims := index.TrimOldest("performance@example.com", 10)
	elapsed := time.Since(started)

	require.Len(t, victims, sessionCount-10)
	assert.Equal(t, 10, index.SessionCount("performance@example.com"))
	assert.Less(t, elapsed, 300*time.Millisecond, "100k session trim took %s", elapsed)
	t.Logf("trimmed %d sessions to 10 in %s", sessionCount, elapsed)
}

func BenchmarkOldestRecords100000(b *testing.B) {
	const sessionCount = 100000
	records := make([]Record, sessionCount)
	base := time.Unix(1700000000, 0)
	for i := range records {
		records[i] = Record{
			SessionID:    fmt.Sprintf("perf-session-%06d", i),
			LastActiveAt: base.Add(time.Duration(i) * time.Millisecond),
			CreatedAt:    base,
		}
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = OldestRecords(records, sessionCount-10)
	}
}
