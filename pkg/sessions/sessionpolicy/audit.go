package sessionpolicy

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/logger"
)

// Event is the audit record emitted for an eviction or targeted revocation.
type Event struct {
	EventID    string    `json:"event_id"`
	Type       EventType `json:"type"`
	OccurredAt time.Time `json:"occurred_at"`
	Account    string    `json:"account,omitempty"`
	DeviceID   string    `json:"device_id,omitempty"`
	SessionIDs []string  `json:"session_ids"`
	Count      int       `json:"count"`
	Reason     string    `json:"reason,omitempty"`
	Limit      int       `json:"limit,omitempty"`
	Actor      string    `json:"actor,omitempty"`
	RequestID  string    `json:"request_id,omitempty"`
	Result     string    `json:"result"`
	Errors     []string  `json:"errors,omitempty"`
}

// AuditSink receives session policy audit events.
type AuditSink interface {
	RecordSessionAuditEvent(context.Context, Event)
}

// AuditFunc adapts a function to an AuditSink.
type AuditFunc func(context.Context, Event)

// RecordSessionAuditEvent implements AuditSink.
func (f AuditFunc) RecordSessionAuditEvent(ctx context.Context, event Event) {
	f(ctx, event)
}

// RecordingAuditSink stores events for tests and callers that need an in-process audit log.
type RecordingAuditSink struct {
	mu     sync.Mutex
	Events []Event
}

// RecordSessionAuditEvent appends a copy of the event.
func (s *RecordingAuditSink) RecordSessionAuditEvent(_ context.Context, event Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Events = append(s.Events, event)
}

// Snapshot returns a copy of the recorded events.
func (s *RecordingAuditSink) Snapshot() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	events := make([]Event, len(s.Events))
	copy(events, s.Events)
	return events
}

// LoggerAuditSink writes structured JSON audit lines through oauth2-proxy's
// standard logger, which already supports configured log files and rotation.
type LoggerAuditSink struct{}

// RecordSessionAuditEvent writes one JSON object per audit event.
func (LoggerAuditSink) RecordSessionAuditEvent(_ context.Context, event Event) {
	payload, err := json.Marshal(event)
	if err != nil {
		logger.Errorf("failed to marshal session audit event %s: %v", event.Type, err)
		return
	}
	logger.Printf("session_audit event=%s", string(payload))
}

// FileAuditSink appends JSON audit events to a dedicated file.
type FileAuditSink struct {
	mu   sync.Mutex
	file *os.File
}

// NewFileAuditSink opens or creates an append-only JSONL audit file.
func NewFileAuditSink(path string) (*FileAuditSink, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &FileAuditSink{file: file}, nil
}

// RecordSessionAuditEvent encodes one event as a JSON line.
func (s *FileAuditSink) RecordSessionAuditEvent(_ context.Context, event Event) {
	payload, err := json.Marshal(event)
	if err != nil {
		logger.Errorf("failed to marshal session audit event %s: %v", event.Type, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.file.Write(append(payload, '\n')); err != nil {
		logger.Errorf("failed to write session audit event: %v", err)
	}
}

// Close closes the audit file.
func (s *FileAuditSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.file.Close()
}

func newEvent(eventType EventType, meta EventMeta, records []Record, limit int) Event {
	sessionIDs := make([]string, 0, len(records))
	for _, record := range records {
		sessionIDs = append(sessionIDs, record.SessionID)
	}
	return Event{
		EventID:    uuid.NewString(),
		Type:       eventType,
		OccurredAt: time.Now().UTC(),
		Account:    meta.Account,
		DeviceID:   meta.DeviceID,
		SessionIDs: sessionIDs,
		Count:      len(records),
		Reason:     meta.Reason,
		Limit:      limit,
		Actor:      meta.Actor,
		RequestID:  meta.RequestID,
		Result:     "success",
	}
}
