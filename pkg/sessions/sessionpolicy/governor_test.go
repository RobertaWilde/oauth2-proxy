package sessionpolicy

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGovernorEmitsEvictionAndRevocationAuditEvents(t *testing.T) {
	audit := &RecordingAuditSink{}
	var removals atomic.Int64
	governor := NewGovernor(Options{
		Audit: audit,
		Remover: func(context.Context, Record) error {
			removals.Add(1)
			return nil
		},
	})

	base := time.Unix(1700000300, 0)
	for i := 0; i < 3; i++ {
		governor.Observe(Record{
			Account:      "alice@example.com",
			SessionID:    fmt.Sprintf("audit-session-%d", i),
			DeviceID:     "device-a",
			LastActiveAt: base.Add(time.Duration(i) * time.Second),
			CreatedAt:    base,
		})
	}

	eviction := governor.TrimAccount(context.Background(), "alice@example.com", 1, EventMeta{Actor: "policy-test"})
	require.Len(t, eviction.Records, 2)
	assert.Equal(t, int64(2), removals.Load())

	events := audit.Snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, EventSessionEvicted, events[0].Type)
	assert.Equal(t, 2, events[0].Count)
	assert.Equal(t, "policy-test", events[0].Actor)
	assert.Len(t, events[0].SessionIDs, 2)

	revocation, err := governor.RevokeDevice(context.Background(), "alice@example.com", "device-a", EventMeta{
		Actor:     "admin",
		RequestID: "request-123",
	})
	require.NoError(t, err)
	require.Len(t, revocation.Records, 1)
	assert.Equal(t, int64(3), removals.Load())

	events = audit.Snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, EventSessionRevoked, events[1].Type)
	assert.Equal(t, "device-a", events[1].DeviceID)
	assert.Equal(t, "admin", events[1].Actor)
	assert.Equal(t, "request-123", events[1].RequestID)
}

func TestGovernorConcurrentEvictionAndDeviceRevocationRemovesEachOnce(t *testing.T) {
	const sessionCount = 1000
	audit := &RecordingAuditSink{}
	var removals atomic.Int64
	governor := NewGovernor(Options{
		Audit: audit,
		Remover: func(context.Context, Record) error {
			removals.Add(1)
			return nil
		},
	})

	base := time.Unix(1700000400, 0)
	for i := 0; i < sessionCount; i++ {
		deviceID := "other-device"
		if i%2 == 0 {
			deviceID = "lost-device"
		}
		governor.Observe(Record{
			Account:      "alice@example.com",
			SessionID:    fmt.Sprintf("concurrent-session-%04d", i),
			DeviceID:     deviceID,
			LastActiveAt: base.Add(time.Duration(i) * time.Millisecond),
			CreatedAt:    base,
		})
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var eventCountMu sync.Mutex
	eventCount := 0
	collectEventCount := func(report Report) {
		eventCountMu.Lock()
		defer eventCountMu.Unlock()
		eventCount += report.Event.Count
	}

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			report := governor.TrimAccount(context.Background(), "alice@example.com", 0, EventMeta{Reason: "concurrent-eviction"})
			collectEventCount(report)
		}()
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			report, err := governor.RevokeDevice(context.Background(), "alice@example.com", "lost-device", EventMeta{Reason: "concurrent-revocation"})
			assert.NoError(t, err)
			collectEventCount(report)
		}()
	}

	close(start)
	wg.Wait()

	assert.Equal(t, int64(sessionCount), removals.Load(), "every indexed session must be deleted exactly once")
	eventCountMu.Lock()
	assert.Equal(t, sessionCount, eventCount, "audit counts must account for every session exactly once")
	eventCountMu.Unlock()

	for _, event := range audit.Snapshot() {
		assert.Len(t, event.SessionIDs, event.Count)
	}
	assert.Equal(t, 0, governor.Index.SessionCount("alice@example.com"))
}

func TestRevokeDeviceRequiresDeviceID(t *testing.T) {
	governor := NewGovernor(Options{})
	_, err := governor.RevokeDevice(context.Background(), "alice@example.com", "   ", EventMeta{})
	require.Error(t, err)
}
