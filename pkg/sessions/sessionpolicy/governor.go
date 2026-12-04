package sessionpolicy

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	// ReasonConcurrencyLimit marks oldest-eviction trimming.
	ReasonConcurrencyLimit = "concurrency_limit"
	// ReasonDeviceRevocation marks revocation of all sessions for a device.
	ReasonDeviceRevocation = "device_revocation"
	// ReasonSessionRevocation marks revocation of one explicit session.
	ReasonSessionRevocation = "session_revocation"
	// ReasonLimitChanged marks an administrative runtime limit update.
	ReasonLimitChanged = "limit_changed"
)

// EventMeta carries request/operator context attached to an audit event.
type EventMeta struct {
	Account   string
	DeviceID  string
	Reason    string
	Actor     string
	RequestID string
}

// RemovalFunc deletes the backing session for one index record. A nil remover
// is useful for pure index/benchmark usage.
type RemovalFunc func(context.Context, Record) error

// RemovalFailure describes one backing-store deletion failure.
type RemovalFailure struct {
	SessionID string `json:"session_id"`
	Error     string `json:"error"`
}

// Report describes the index changes, backing-store removals and audit event
// produced by one trim or revocation operation.
type Report struct {
	Event    Event            `json:"event"`
	Records  []Record         `json:"records"`
	Removed  []Record         `json:"removed"`
	Failures []RemovalFailure `json:"failures"`
}

// Options configures a Governor.
type Options struct {
	Clock   func() time.Time
	Audit   AuditSink
	Remover RemovalFunc
}

// Governor coordinates the index, backing-session deletion and audit events.
type Governor struct {
	Index   *Index
	audit   AuditSink
	remover RemovalFunc
	clock   func() time.Time
}

// NewGovernor creates a Governor with an optional pre-populated index.
func NewGovernor(options Options) *Governor {
	index := NewIndex()
	if options.Clock != nil {
		index.SetClock(options.Clock)
	}
	audit := options.Audit
	if audit == nil {
		audit = LoggerAuditSink{}
	}
	return &Governor{
		Index:   index,
		audit:   audit,
		remover: options.Remover,
		clock:   options.Clock,
	}
}

// SetRemover installs or replaces the backing-store removal callback.
func (g *Governor) SetRemover(remover RemovalFunc) {
	g.remover = remover
}

// SetAuditSink replaces the audit sink, primarily for tests.
func (g *Governor) SetAuditSink(sink AuditSink) {
	if sink != nil {
		g.audit = sink
	}
}

// Observe upserts a record in the index.
func (g *Governor) Observe(record Record) Record {
	return g.Index.Upsert(record)
}

// Touch updates the last-active time of a record.
func (g *Governor) Touch(account, sessionID string, at time.Time) bool {
	return g.Index.Touch(account, sessionID, at)
}

// TrimAccount lowers one account to limit active sessions by removing oldest
// records first. The caller controls when a lower configured limit is applied;
// login flow calls this after persisting the new session so login is never
// rejected by the cap.
func (g *Governor) TrimAccount(ctx context.Context, account string, limit int, meta EventMeta) Report {
	meta.Account = NormalizeAccount(account)
	if meta.Reason == "" {
		meta.Reason = ReasonConcurrencyLimit
	}
	victims := g.Index.TrimOldest(account, limit)
	if len(victims) == 0 {
		return Report{}
	}
	return g.removeRecords(ctx, EventSessionEvicted, meta, victims, limit)
}

// RevokeDevice removes all sessions for one device. An empty account revokes
// the device across every indexed account.
func (g *Governor) RevokeDevice(ctx context.Context, account, deviceID string, meta EventMeta) (Report, error) {
	deviceID = NormalizeDevice(deviceID)
	if deviceID == "" {
		return Report{}, fmt.Errorf("device id is required")
	}
	meta.Account = NormalizeAccount(account)
	meta.DeviceID = deviceID
	if meta.Reason == "" {
		meta.Reason = ReasonDeviceRevocation
	}
	victims := g.Index.RemoveDevice(account, deviceID)
	if len(victims) == 0 {
		return Report{}, nil
	}
	return g.removeRecords(ctx, EventSessionRevoked, meta, victims, 0), nil
}

// RevokeSession removes one explicit session and emits a revocation event.
func (g *Governor) RevokeSession(ctx context.Context, account, sessionID string, meta EventMeta) (Report, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return Report{}, fmt.Errorf("session id is required")
	}
	record, ok := g.Index.Get(account, sessionID)
	if !ok {
		return Report{}, fmt.Errorf("session %q not found for account %q", sessionID, account)
	}
	meta.Account = record.Account
	meta.DeviceID = record.DeviceID
	if meta.Reason == "" {
		meta.Reason = ReasonSessionRevocation
	}
	victims := g.Index.RemoveSessions([]SessionRef{{Account: record.Account, SessionID: record.SessionID}})
	return g.removeRecords(ctx, EventSessionRevoked, meta, victims, 0), nil
}

func (g *Governor) removeRecords(ctx context.Context, eventType EventType, meta EventMeta, records []Record, limit int) Report {
	report := Report{Records: records}
	event := newEvent(eventType, meta, records, limit)

	if g.remover == nil {
		report.Removed = append(report.Removed, records...)
		report.Event = event
		g.audit.RecordSessionAuditEvent(ctx, event)
		return report
	}

	for _, record := range records {
		if err := g.remover(ctx, record); err != nil {
			report.Failures = append(report.Failures, RemovalFailure{
				SessionID: record.SessionID,
				Error:     err.Error(),
			})
			event.Errors = append(event.Errors, fmt.Sprintf("%s: %v", record.SessionID, err))
			continue
		}
		report.Removed = append(report.Removed, record)
	}
	if len(report.Failures) > 0 {
		event.Result = "completed_with_errors"
	}
	report.Event = event
	g.audit.RecordSessionAuditEvent(ctx, event)
	return report
}
