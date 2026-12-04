package sessionpolicy

import (
	"container/heap"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EventType identifies the kind of session policy audit event.
type EventType string

const (
	// EventSessionEvicted is emitted when concurrency trimming removes an old session.
	EventSessionEvicted EventType = "session.evicted"
	// EventSessionRevoked is emitted when one or more sessions are revoked by device or session.
	EventSessionRevoked EventType = "session.revoked"
	// UnknownAccount is used when a session has no usable account identifier.
	UnknownAccount = "unknown-account"
)

// Record is one entry in the account-session-device-last-active index.
type Record struct {
	Account      string     `json:"account"`
	SessionID    string     `json:"session_id"`
	DeviceID     string     `json:"device_id,omitempty"`
	LastActiveAt time.Time  `json:"last_active_at"`
	CreatedAt    time.Time  `json:"created_at,omitempty"`
	ExpiresOn    *time.Time `json:"expires_on,omitempty"`
	Sequence     uint64     `json:"sequence,omitempty"`
}

// DeviceSummary is the read model for one device within an account.
type DeviceSummary struct {
	Account      string    `json:"account"`
	DeviceID     string    `json:"device_id"`
	SessionCount int       `json:"session_count"`
	LastActiveAt time.Time `json:"last_active_at"`
	Sessions     []Record  `json:"sessions"`
}

// SessionRef identifies one session across the account and session indexes.
type SessionRef struct {
	Account   string
	SessionID string
}

type accountIndex struct {
	sessions map[string]*Record
	devices  map[string]map[string]*Record
}

// Index is the required account -> session -> device -> last-active index.
//
// All maps are guarded by one RWMutex so that login trimming and administrative
// revocation can run concurrently without selecting the same session twice.
type Index struct {
	mu sync.RWMutex

	clock    func() time.Time
	sequence uint64

	accounts map[string]*accountIndex

	sessionTombstones map[string]struct{}
	deviceTombstones  map[string]map[string]struct{}
}

// NewIndex creates an empty session policy index.
func NewIndex() *Index {
	return &Index{
		clock:             time.Now,
		accounts:          make(map[string]*accountIndex),
		sessionTombstones: make(map[string]struct{}),
		deviceTombstones:  make(map[string]map[string]struct{}),
	}
}

// SetClock overrides the clock used for deterministic tests.
func (i *Index) SetClock(clock func() time.Time) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if clock != nil {
		i.clock = clock
	}
}

func (i *Index) nowLocked() time.Time {
	if i.clock == nil {
		return time.Now()
	}
	return i.clock()
}

// NormalizeAccount canonicalizes an account identifier. Email addresses are
// case-insensitive; opaque provider user IDs preserve their original case.
func NormalizeAccount(account string) string {
	account = strings.TrimSpace(account)
	if strings.Contains(account, "@") {
		return strings.ToLower(account)
	}
	return account
}

// NormalizeDevice canonicalizes a device identifier without changing its case.
func NormalizeDevice(deviceID string) string {
	return strings.TrimSpace(deviceID)
}

// NewID returns a random identifier with a readable prefix.
func NewID(prefix string) string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return prefix + "_" + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return prefix + "_" + hex.EncodeToString(raw)
}

func sessionTombstoneKey(account, sessionID string) string {
	return NormalizeAccount(account) + "\x00" + sessionID
}

func newAccountIndex() *accountIndex {
	return &accountIndex{
		sessions: make(map[string]*Record),
		devices:  make(map[string]map[string]*Record),
	}
}

func addDeviceLocked(account *accountIndex, record *Record) {
	deviceID := NormalizeDevice(record.DeviceID)
	if account.devices[deviceID] == nil {
		account.devices[deviceID] = make(map[string]*Record)
	}
	account.devices[deviceID][record.SessionID] = record
}

func removeDeviceLocked(account *accountIndex, record *Record) {
	deviceID := NormalizeDevice(record.DeviceID)
	deviceSessions := account.devices[deviceID]
	if deviceSessions == nil {
		return
	}
	delete(deviceSessions, record.SessionID)
	if len(deviceSessions) == 0 {
		delete(account.devices, deviceID)
	}
}

// Upsert inserts a new session record or updates an existing one. Activity
// updates do not change the insertion sequence used as a final tie-breaker.
func (i *Index) Upsert(record Record) Record {
	i.mu.Lock()
	defer i.mu.Unlock()

	record.Account = NormalizeAccount(record.Account)
	record.DeviceID = NormalizeDevice(record.DeviceID)
	if record.Account == "" {
		record.Account = UnknownAccount
	}
	if record.SessionID == "" {
		record.SessionID = NewID("ses")
	}

	account := i.accounts[record.Account]
	if account == nil {
		account = newAccountIndex()
		i.accounts[record.Account] = account
	}

	if existing := account.sessions[record.SessionID]; existing != nil {
		if record.DeviceID != "" && existing.DeviceID != record.DeviceID {
			removeDeviceLocked(account, existing)
			existing.DeviceID = record.DeviceID
			addDeviceLocked(account, existing)
		}
		if !record.LastActiveAt.IsZero() {
			existing.LastActiveAt = record.LastActiveAt
		}
		if !record.CreatedAt.IsZero() {
			existing.CreatedAt = record.CreatedAt
		}
		if record.ExpiresOn != nil {
			existing.ExpiresOn = record.ExpiresOn
		}
		return *existing
	}

	i.sequence++
	record.Sequence = i.sequence
	now := i.nowLocked()
	if record.CreatedAt.IsZero() {
		record.CreatedAt = now
	}
	if record.LastActiveAt.IsZero() {
		record.LastActiveAt = record.CreatedAt
	}
	copied := record
	account.sessions[record.SessionID] = &copied
	addDeviceLocked(account, &copied)
	return copied
}

// Touch updates the last-active time for a session.
func (i *Index) Touch(account, sessionID string, at time.Time) bool {
	i.mu.Lock()
	defer i.mu.Unlock()

	accountIndex := i.accounts[NormalizeAccount(account)]
	if accountIndex == nil {
		return false
	}
	record := accountIndex.sessions[sessionID]
	if record == nil {
		return false
	}
	if at.IsZero() {
		at = i.nowLocked()
	}
	record.LastActiveAt = at
	return true
}

// Get returns a copy of one session record.
func (i *Index) Get(account, sessionID string) (Record, bool) {
	i.mu.RLock()
	defer i.mu.RUnlock()

	accountIndex := i.accounts[NormalizeAccount(account)]
	if accountIndex == nil {
		return Record{}, false
	}
	record, ok := accountIndex.sessions[sessionID]
	if !ok {
		return Record{}, false
	}
	return *record, true
}

// AccountCount returns the number of indexed accounts.
func (i *Index) AccountCount() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return len(i.accounts)
}

// Accounts returns sorted account identifiers.
func (i *Index) Accounts() []string {
	i.mu.RLock()
	defer i.mu.RUnlock()

	accounts := make([]string, 0, len(i.accounts))
	for account := range i.accounts {
		accounts = append(accounts, account)
	}
	sort.Strings(accounts)
	return accounts
}

// SessionCount returns the number of active records in one account, or all accounts.
func (i *Index) SessionCount(account string) int {
	i.mu.RLock()
	defer i.mu.RUnlock()

	if account == "" {
		total := 0
		for _, accountIndex := range i.accounts {
			total += len(accountIndex.sessions)
		}
		return total
	}
	accountIndex := i.accounts[NormalizeAccount(account)]
	if accountIndex == nil {
		return 0
	}
	return len(accountIndex.sessions)
}

// SnapshotAccount returns copies of all records for an account.
func (i *Index) SnapshotAccount(account string) []Record {
	i.mu.RLock()
	defer i.mu.RUnlock()

	accountIndex := i.accounts[NormalizeAccount(account)]
	if accountIndex == nil {
		return []Record{}
	}
	records := make([]Record, 0, len(accountIndex.sessions))
	for _, record := range accountIndex.sessions {
		records = append(records, *record)
	}
	return records
}

// DeviceSummaries returns device-grouped records. An empty account returns all
// accounts and an empty device ID groups clients that did not supply a device.
func (i *Index) DeviceSummaries(account string) []DeviceSummary {
	i.mu.RLock()
	defer i.mu.RUnlock()

	var accounts []string
	if account != "" {
		if _, ok := i.accounts[NormalizeAccount(account)]; !ok {
			return []DeviceSummary{}
		}
		accounts = []string{NormalizeAccount(account)}
	} else {
		accounts = make([]string, 0, len(i.accounts))
		for name := range i.accounts {
			accounts = append(accounts, name)
		}
		sort.Strings(accounts)
	}

	summaries := make([]DeviceSummary, 0)
	for _, accountName := range accounts {
		accountIndex := i.accounts[accountName]
		deviceIDs := make([]string, 0, len(accountIndex.devices))
		for deviceID := range accountIndex.devices {
			deviceIDs = append(deviceIDs, deviceID)
		}
		sort.Strings(deviceIDs)

		for _, deviceID := range deviceIDs {
			deviceSessions := accountIndex.devices[deviceID]
			records := make([]Record, 0, len(deviceSessions))
			var lastActive time.Time
			for _, record := range deviceSessions {
				records = append(records, *record)
				if record.LastActiveAt.After(lastActive) {
					lastActive = record.LastActiveAt
				}
			}
			sortRecordsByActivityDesc(records)
			summaries = append(summaries, DeviceSummary{
				Account:      accountName,
				DeviceID:     deviceID,
				SessionCount: len(records),
				LastActiveAt: lastActive,
				Sessions:     records,
			})
		}
	}
	return summaries
}

// OldestRecords returns the n oldest records. The ordering is last-active time,
// then creation time, then insertion sequence, then session ID. Equal timestamps
// therefore have a deterministic order rather than map iteration order.
func OldestRecords(records []Record, n int) []Record {
	if n <= 0 || len(records) == 0 {
		return nil
	}
	sorted := append([]Record(nil), records...)
	sort.SliceStable(sorted, func(left, right int) bool {
		return compareActivity(sorted[left], sorted[right]) < 0
	})
	if n > len(sorted) {
		n = len(sorted)
	}
	return sorted[:n]
}

func compareActivity(left, right Record) int {
	if !left.LastActiveAt.Equal(right.LastActiveAt) {
		if left.LastActiveAt.Before(right.LastActiveAt) {
			return -1
		}
		return 1
	}
	if !left.CreatedAt.Equal(right.CreatedAt) {
		if left.CreatedAt.Before(right.CreatedAt) {
			return -1
		}
		return 1
	}
	if left.Sequence != right.Sequence {
		if left.Sequence < right.Sequence {
			return -1
		}
		return 1
	}
	return strings.Compare(left.SessionID, right.SessionID)
}

func sortRecordsByActivityDesc(records []Record) {
	sort.SliceStable(records, func(left, right int) bool {
		return compareActivity(records[left], records[right]) > 0
	})
}

// activityHeap keeps the newest limit records while scanning a larger account.
// Its root is the oldest record currently retained.
type activityHeap []*Record

func (h activityHeap) Len() int { return len(h) }

func (h activityHeap) Less(left, right int) bool {
	return compareActivity(*h[left], *h[right]) < 0
}

func (h activityHeap) Swap(left, right int) { h[left], h[right] = h[right], h[left] }

func (h *activityHeap) Push(value any) {
	*h = append(*h, value.(*Record))
}

func (h *activityHeap) Pop() any {
	old := *h
	last := len(old) - 1
	value := old[last]
	*h = old[:last]
	return value
}

// selectOldestVictims returns all records that must be removed so that at most
// limit records remain. It uses a small heap for the retained newest set instead
// of sorting the entire account.
func selectOldestVictims(accountIndex *accountIndex, limit int) []*Record {
	count := len(accountIndex.sessions)
	if limit <= 0 {
		victims := make([]*Record, 0, count)
		for _, record := range accountIndex.sessions {
			victims = append(victims, record)
		}
		return victims
	}

	retainedHeap := make(activityHeap, 0, limit)
	for _, record := range accountIndex.sessions {
		if len(retainedHeap) < limit {
			heap.Push(&retainedHeap, record)
			continue
		}
		if compareActivity(*record, *retainedHeap[0]) > 0 {
			retainedHeap[0] = record
			heap.Fix(&retainedHeap, 0)
		}
	}

	retained := make(map[string]struct{}, limit)
	for _, record := range retainedHeap {
		retained[record.SessionID] = struct{}{}
	}

	victims := make([]*Record, 0, count-limit)
	for _, record := range accountIndex.sessions {
		if _, ok := retained[record.SessionID]; !ok {
			victims = append(victims, record)
		}
	}
	return victims
}

// TrimOldest reduces one account to at most limit active sessions by removing
// exactly the oldest excess records. A negative limit is treated as zero.
func (i *Index) TrimOldest(account string, limit int) []Record {
	i.mu.Lock()
	defer i.mu.Unlock()

	accountName := NormalizeAccount(account)
	accountIndex := i.accounts[accountName]
	if accountIndex == nil {
		return nil
	}
	if limit < 0 {
		limit = 0
	}

	if limit >= len(accountIndex.sessions) {
		return nil
	}
	victims := selectOldestVictims(accountIndex, limit)
	return i.removeRecordsLocked(accountName, victims)
}

// RemoveDevice removes every session belonging to one device. An empty account
// searches every account and also records a wildcard device tombstone.
func (i *Index) RemoveDevice(account, deviceID string) []Record {
	deviceID = NormalizeDevice(deviceID)
	if deviceID == "" {
		return nil
	}

	i.mu.Lock()
	defer i.mu.Unlock()

	if account == "" {
		victims := make([]Record, 0)
		for accountName, accountIndex := range i.accounts {
			deviceSessions := accountIndex.devices[deviceID]
			if len(deviceSessions) == 0 {
				continue
			}
			records := make([]*Record, 0, len(deviceSessions))
			for _, record := range deviceSessions {
				records = append(records, record)
			}
			victims = append(victims, i.removeRecordsLocked(accountName, records)...)
		}
		if i.deviceTombstones["*"] == nil {
			i.deviceTombstones["*"] = make(map[string]struct{})
		}
		i.deviceTombstones["*"][deviceID] = struct{}{}
		return victims
	}

	accountName := NormalizeAccount(account)
	accountIndex := i.accounts[accountName]
	if accountIndex == nil {
		return nil
	}
	deviceSessions := accountIndex.devices[deviceID]
	if len(deviceSessions) == 0 {
		return nil
	}
	records := make([]*Record, 0, len(deviceSessions))
	for _, record := range deviceSessions {
		records = append(records, record)
	}
	victims := i.removeRecordsLocked(accountName, records)
	if i.deviceTombstones[accountName] == nil {
		i.deviceTombstones[accountName] = make(map[string]struct{})
	}
	i.deviceTombstones[accountName][deviceID] = struct{}{}
	return victims
}

// ForgetSession removes an active index entry without creating a revocation
// tombstone. It is used by explicit logout and ordinary store cleanup.
func (i *Index) ForgetSession(account, sessionID string) {
	i.mu.Lock()
	defer i.mu.Unlock()

	accountIndex := i.accounts[NormalizeAccount(account)]
	if accountIndex == nil {
		return
	}
	record := accountIndex.sessions[sessionID]
	if record == nil {
		return
	}
	delete(accountIndex.sessions, sessionID)
	removeDeviceLocked(accountIndex, record)
	if len(accountIndex.sessions) == 0 {
		delete(i.accounts, NormalizeAccount(account))
	}
}

// RemoveSessions removes exactly the referenced sessions and records session
// revocation tombstones.
func (i *Index) RemoveSessions(refs []SessionRef) []Record {
	i.mu.Lock()
	defer i.mu.Unlock()

	removed := make([]Record, 0, len(refs))
	for _, ref := range refs {
		accountName := NormalizeAccount(ref.Account)
		accountIndex := i.accounts[accountName]
		if accountIndex == nil {
			continue
		}
		record := accountIndex.sessions[ref.SessionID]
		if record == nil {
			continue
		}
		removed = append(removed, i.removeRecordsLocked(accountName, []*Record{record})...)
	}
	return removed
}

// IsRevoked reports whether a session or its device has a removal tombstone.
func (i *Index) IsRevoked(account, sessionID, deviceID string) bool {
	i.mu.RLock()
	defer i.mu.RUnlock()

	accountName := NormalizeAccount(account)
	if sessionID != "" {
		if _, ok := i.sessionTombstones[sessionTombstoneKey(accountName, sessionID)]; ok {
			return true
		}
	}
	deviceID = NormalizeDevice(deviceID)
	if deviceID != "" {
		if _, ok := i.deviceTombstones[accountName][deviceID]; ok {
			return true
		}
		if _, ok := i.deviceTombstones["*"][deviceID]; ok {
			return true
		}
	}
	return false
}

func (i *Index) removeRecordsLocked(account string, records []*Record) []Record {
	accountIndex := i.accounts[account]
	if accountIndex == nil {
		return nil
	}
	removed := make([]Record, 0, len(records))
	for _, record := range records {
		current := record
		if accountIndex.sessions[current.SessionID] == nil {
			continue
		}
		delete(accountIndex.sessions, current.SessionID)
		removeDeviceLocked(accountIndex, current)
		i.sessionTombstones[sessionTombstoneKey(account, current.SessionID)] = struct{}{}
		removed = append(removed, *current)
	}
	if len(accountIndex.sessions) == 0 {
		delete(i.accounts, account)
	}
	return removed
}

// StableRequestSessionID derives a stable identifier for legacy sessions that
// predate the SessionID field. It is based on the signed session cookie values.
func StableRequestSessionID(requestCookieHeader string) string {
	sum := sha256.Sum256([]byte(requestCookieHeader))
	return "req_" + hex.EncodeToString(sum[:])[:32]
}
