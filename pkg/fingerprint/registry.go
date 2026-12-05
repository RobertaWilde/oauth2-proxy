package fingerprint

import (
	"sort"
	"sync"
	"time"
)

// Entry is one row of the session-fingerprint table: the session identifier,
// its fingerprint factors, the current stability score and the most recent
// drift event.
type Entry struct {
	// SessionID identifies the session the row belongs to.
	SessionID string

	// Factors is the current factor baseline as factor name -> value.
	Factors map[string]string

	// FactorStability records whether each factor is strong or weak.
	FactorStability map[string]StabilityLevel

	// StabilityScore is the most recently computed score (0-100).
	StabilityScore int

	// LastDrift is the most recent drift event, nil when the session never
	// drifted.
	LastDrift *DriftEvent

	// UpdatedAt is when the row was last written.
	UpdatedAt time.Time
}

// Registry is the in-memory "session - fingerprint factors - stability score
// - last drift" table. All operations are O(1) map accesses guarded by a
// read/write mutex, so drift decisions stay cheap even at 100k sessions.
type Registry struct {
	mu      sync.RWMutex
	rows    map[string]*Entry
	maxRows int
}

// NewRegistry creates an empty Registry. maxRows bounds the table; a value of
// zero or less means unbounded.
func NewRegistry(maxRows int) *Registry {
	return &Registry{
		rows:    make(map[string]*Entry),
		maxRows: maxRows,
	}
}

// Upsert creates or replaces the row for sessionID from the given state.
func (r *Registry) Upsert(sessionID string, state *State) {
	if sessionID == "" || state == nil {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.rows[sessionID]; !exists && r.maxRows > 0 && len(r.rows) >= r.maxRows {
		r.evictOldestLocked()
	}

	// Reuse the existing row's maps when present so the hot drift path only
	// pays for the changed entries rather than re-allocating every factor map
	// on each request.
	row, exists := r.rows[sessionID]
	if !exists {
		row = &Entry{SessionID: sessionID}
		r.rows[sessionID] = row
	}

	row.Factors = mergeStringMap(row.Factors, state.Baselines)
	row.FactorStability = mergeStabilityMap(row.FactorStability, state.FactorStability)
	row.StabilityScore = state.StabilityScore
	row.LastDrift = copyDriftEvent(state.LastDrift)
	row.UpdatedAt = state.LastSeen
}

// Get returns a defensive copy of the row for sessionID and whether it exists.
func (r *Registry) Get(sessionID string) (Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	row, ok := r.rows[sessionID]
	if !ok {
		return Entry{}, false
	}

	return Entry{
		SessionID:       row.SessionID,
		Factors:         copyStringMap(row.Factors),
		FactorStability: copyStabilityMap(row.FactorStability),
		StabilityScore:  row.StabilityScore,
		LastDrift:       copyDriftEvent(row.LastDrift),
		UpdatedAt:       row.UpdatedAt,
	}, true
}

// Delete removes the row for sessionID, e.g. when a session is invalidated
// or logged out.
func (r *Registry) Delete(sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.rows, sessionID)
}

// Len returns the number of rows currently held.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.rows)
}

// List returns defensive copies of every row, ordered by session ID so callers
// get deterministic output for diagnostics and tests.
func (r *Registry) List() []Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()

	rows := make([]Entry, 0, len(r.rows))
	for _, row := range r.rows {
		rows = append(rows, Entry{
			SessionID:       row.SessionID,
			Factors:         copyStringMap(row.Factors),
			FactorStability: copyStabilityMap(row.FactorStability),
			StabilityScore:  row.StabilityScore,
			LastDrift:       copyDriftEvent(row.LastDrift),
			UpdatedAt:       row.UpdatedAt,
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		return rows[i].SessionID < rows[j].SessionID
	})
	return rows
}

// evictOldestLocked removes the row that was not updated for the longest
// time. The caller must hold the write lock.
func (r *Registry) evictOldestLocked() {
	var oldestKey string
	var oldestAt time.Time
	for key, row := range r.rows {
		if oldestKey == "" || row.UpdatedAt.Before(oldestAt) {
			oldestKey = key
			oldestAt = row.UpdatedAt
		}
	}
	delete(r.rows, oldestKey)
}

func copyStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

// mergeStringMap updates dst in place with the entries from src, reusing the
// destination map's backing storage. Entries absent from src are dropped so
// the row stays an exact mirror of the session state.
func mergeStringMap(dst, src map[string]string) map[string]string {
	if src == nil {
		return nil
	}
	if dst == nil {
		return copyStringMap(src)
	}
	for key := range dst {
		if _, ok := src[key]; !ok {
			delete(dst, key)
		}
	}
	for key, value := range src {
		dst[key] = value
	}
	return dst
}

// mergeStabilityMap is the in-place stability-level equivalent of
// mergeStringMap.
func mergeStabilityMap(dst, src map[string]StabilityLevel) map[string]StabilityLevel {
	if src == nil {
		return nil
	}
	if dst == nil {
		return copyStabilityMap(src)
	}
	for key := range dst {
		if _, ok := src[key]; !ok {
			delete(dst, key)
		}
	}
	for key, value := range src {
		dst[key] = value
	}
	return dst
}

func copyStabilityMap(in map[string]StabilityLevel) map[string]StabilityLevel {
	if in == nil {
		return nil
	}
	out := make(map[string]StabilityLevel, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func copyDriftEvent(in *DriftEvent) *DriftEvent {
	if in == nil {
		return nil
	}
	event := *in
	return &event
}
