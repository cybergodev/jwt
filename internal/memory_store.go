package internal

import (
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ErrStoreClosed indicates that an operation was attempted on a closed store.
var ErrStoreClosed = errors.New("blacklist store is closed")

// mapCapacity returns a small initial map capacity hint to reduce early rehashing without wasting memory at processor creation time.
func mapCapacity(maxSize int) int {
	if maxSize <= 0 {
		return 8
	}
	if maxSize < 8 {
		return maxSize
	}
	return min(maxSize, 64)
}

// storeShards is the number of independent lock/map shards.
// Sharding divides reader-writer interaction by this factor:
// a pending writer (Revoke's Add) parks Contains callers only on its own shard instead of every reader in the store.
// 16 covers realistic revoke rates without measurable cache pressure;
// the global capacity bound does NOT rely on the shard count (it is exact by construction —
// every mutation holds globalMu).
const storeShards = 16

// memoryShard is one shard's map behind its own RWMutex. Contains touches exactly one shard;
// mutators hold globalMu for the capacity decision and the shard lock only for the structural map change,
// so readers never wait behind the (potentially long) eviction/cleanup scan.
type memoryShard struct {
	mu     sync.RWMutex
	tokens map[string]time.Time
}

// memoryStore is the built-in in-process blacklist store underlying NewMemoryStore;
// see there for sizing and cleanup semantics.
//
// Locking model: globalMu serializes every MUTATION (Add, Cleanup, eviction, Close's map clear),
// which keeps the maxSize bound and the global-oldest eviction order exact,
// without readers ever queuing behind mutation scans.
// Each shard's RWMutex then serves Contains (RLock) and the short structural change inside a mutation (insert/delete),
// so a mutation only blocks the readers of its own shard.
// counts[i] mirrors len(shards[i].tokens) whenever globalMu is held;
// readers of the sum (Stats) tolerate transient staleness of in-flight inserts —
// the count is a snapshot in time.
type memoryStore struct {
	shards [storeShards]memoryShard
	// size is the total entry count across shards. Every mutation holds globalMu,
	// so a single counter (rather than per-shard counts) costs nothing in lock traffic and makes Stats a true single-load snapshot —
	// a multi-load sum over per-shard counters could assemble mixed-vintage totals that never existed at any instant.
	size atomic.Int32
	// globalMu serializes mutations; readers never take it.
	globalMu sync.Mutex
	maxSize  int
	// closed is monotonic: set once by Close before any teardown. Add/Cleanup check it
	// under globalMu; Contains checks it with an unlocked load ahead of its empty-store
	// fast path — the flag is set before entries are cleared, so the verdict matches the
	// locked check everywhere a caller can observe it (a Contains that slips past the
	// load simply completes on the store's last open state).
	closed           atomic.Bool
	cleanupTicker    *time.Ticker
	stopCleanup      chan struct{}
	cleanupWg        sync.WaitGroup
	nowFunc          func() time.Time
	onActiveEviction func(tokenID string, expiresAt time.Time)
	activeEvictions  atomic.Int64
	evictScratch     []tokenEntry
}

// tokenEntry is one row of evictOldestLocked's sort scratch.
type tokenEntry struct {
	id  string
	exp time.Time
}

// shardIndex maps a token ID to its shard via FNV-1a,
// folding 4 bytes per step (an unaligned 32-bit load; a byte loop handles the 1-3 byte tail).
// Not cryptographic — distribution across shards is all that is needed.
// The word-wise form only changes WHICH shard a key maps to, never the shard count;
// nothing persists the assignment, so no compatibility concern arises. jti keys are 36 bytes:
// 9 load-xor-multiply rounds replace 36 byte rounds on every blacklist lookup.
func shardIndex(tokenID string) int {
	h := uint32(2166136261)
	for len(tokenID) >= 4 {
		h ^= binary.LittleEndian.Uint32(stringToBytes(tokenID))
		h *= 16777619
		tokenID = tokenID[4:]
	}
	for i := 0; i < len(tokenID); i++ {
		h ^= uint32(tokenID[i])
		h *= 16777619
	}
	return int(h % storeShards)
}

// NewMemoryStore constructs the built-in in-process blacklist store, bounded to maxSize entries.
// When enableAutoCleanup is true, a background goroutine evicts expired entries every cleanupInterval;
// production callers always pass true (the public BlacklistConfig no longer exposes the switch),
// and tests pass false to build goroutine-free stores. If nowFunc is nil, time.Now is used.
// onActiveEviction, when non-nil,
// is invoked (outside the store locks) once per entry evicted while its revocation was still active;
// see the onActiveEviction field.
// The concrete type is returned so callers (and tests) can also reach Cleanup();
// Manager consumes it through the narrower storeOps,
// the internal mirror of the public jwt.BlacklistStore.
func NewMemoryStore(maxSize int, cleanupInterval time.Duration, enableAutoCleanup bool, nowFunc func() time.Time, onActiveEviction func(tokenID string, expiresAt time.Time)) *memoryStore {
	// Ensure maxSize is positive to prevent nil map creation
	if maxSize <= 0 {
		maxSize = 10000 // Default to reasonable size
	}

	if nowFunc == nil {
		nowFunc = time.Now
	}

	store := &memoryStore{
		maxSize:          maxSize,
		stopCleanup:      make(chan struct{}),
		nowFunc:          nowFunc,
		onActiveEviction: onActiveEviction,
	}
	hint := max(mapCapacity(maxSize)/storeShards, 8)
	for i := range store.shards {
		store.shards[i].tokens = make(map[string]time.Time, hint)
	}

	if enableAutoCleanup && cleanupInterval > 0 {
		store.startAutoCleanup(cleanupInterval)
	}

	return store
}

// totalCount reports the total entry count. Exact while globalMu is held (the only writer);
// Stats' lock-free load is a true single-load snapshot of the last completed mutation.
func (m *memoryStore) totalCount() int {
	return int(m.size.Load())
}

// Add inserts or refreshes the entry for tokenID.
// At capacity, expired entries are cleaned first, then the oldest ~10% are evicted;
// still-active evictions are reported via onActiveEviction. A closed store reports ErrStoreClosed.
func (m *memoryStore) Add(tokenID string, expiresAt time.Time) error {
	dropped, err := m.addEntry(tokenID, expiresAt)
	if err != nil {
		return err
	}

	// Report dropped active revocations AFTER releasing the locks:
	// user code must never run under a store lock (a callback that re-enters the store —
	// e.g. an IsRevoked lookup — would otherwise deadlock on the non-reentrant mutexes).
	if len(dropped) > 0 && m.onActiveEviction != nil {
		for _, e := range dropped {
			m.onActiveEviction(e.id, e.exp)
		}
	}
	return nil
}

// addEntry performs the Add mutation with globalMu held for its whole body (defer-released,
// so a panic cannot strand the store) and returns the still-active entries evicted to make room,
// if any.
func (m *memoryStore) addEntry(tokenID string, expiresAt time.Time) (dropped []tokenEntry, err error) {
	m.globalMu.Lock()
	defer m.globalMu.Unlock()

	if m.closed.Load() {
		return nil, ErrStoreClosed
	}

	// A re-revocation of an existing ID overwrites in place and needs no room:
	// skip the eviction scan entirely —
	// evicting then overwriting would drop unrelated entries and misreport still-active revocations via onActiveEviction.
	// The peek is sound under globalMu alone: every mutator holds it, and Contains only reads.
	sh := &m.shards[shardIndex(tokenID)]
	sh.mu.Lock()
	_, exists := sh.tokens[tokenID]
	sh.mu.Unlock()

	if !exists && m.totalCount() >= m.maxSize {
		m.cleanupExpiredLocked()
		if m.totalCount() >= m.maxSize {
			// Evict at least one entry so a small maxSize still makes room.
			// Matches the RateLimiter's eviction strategy (max(count, 1)); without the floor,
			// maxSize < 10 would evict zero and reject forever. count >= 1 over a non-empty store,
			// so eviction always frees space —
			// there is no "store full" rejection path after this point.
			// skipID keeps the incoming ID out of eviction and the active-eviction report as defense-in-depth:
			// the existence peek above already routes re-revocations away from this branch.
			dropped = m.evictOldestLocked(max(m.maxSize/10, 1), tokenID)
		}
	}

	// The insert ALWAYS runs — eviction only makes room;
	// it must never replace the write (a skipped insert would silently drop the new revocation).
	// Re-adding an existing ID (double revoke of one token) overwrites in place:
	// the count only covers NEW keys so size stays exactly the total entry count.
	// exists was captured under globalMu,
	// and no mutator can intervene before this insert (cleanupExpiredLocked in the !exists branch cannot touch an absent ID).
	sh.mu.Lock()
	if !exists {
		m.size.Add(1)
	}
	sh.tokens[tokenID] = expiresAt
	sh.mu.Unlock()

	return dropped, nil
}

// Contains reports whether tokenID has an unexpired entry.
// An absent or expired entry reports false; a closed store reports ErrStoreClosed.
func (m *memoryStore) Contains(tokenID string) (bool, error) {
	// closed is monotonic and every writer sets it before clearing entries, so an
	// unlocked read reproduces the locked check's verdict (the common reject case, a
	// closed store, never re-opens).
	if m.closed.Load() {
		return false, ErrStoreClosed
	}
	// Empty-store fast path: size is maintained exactly (single writer domain under
	// globalMu, increments precede the corresponding map insert), so zero entries means
	// no shard can hold tokenID — skip the shard hash, lock, and map probe. A
	// concurrently inserting writer has already incremented size before its insert is
	// visible, so the miss verdict stays correct.
	if m.totalCount() == 0 {
		return false, nil
	}

	sh := &m.shards[shardIndex(tokenID)]
	sh.mu.RLock()
	defer sh.mu.RUnlock()

	expiresAt, exists := sh.tokens[tokenID]
	if !exists {
		return false, nil
	}

	// Capture current time once to avoid TOCTOU issues
	now := m.nowFunc()
	if now.After(expiresAt) {
		return false, nil
	}

	return true, nil
}

// Cleanup removes every expired entry and returns how many were removed.
// A closed store reports ErrStoreClosed.
func (m *memoryStore) Cleanup() (int, error) {
	m.globalMu.Lock()
	defer m.globalMu.Unlock()

	if m.closed.Load() {
		return 0, ErrStoreClosed
	}

	return m.cleanupExpiredLocked(), nil
}

// Close stops auto-cleanup, clears all entries, and is idempotent.
// Later calls return nil without re-running the teardown.
func (m *memoryStore) Close() error {
	if m.closed.Swap(true) {
		return nil
	}

	if m.cleanupTicker != nil {
		m.cleanupTicker.Stop()
		close(m.stopCleanup)
		m.cleanupWg.Wait()
	}

	m.globalMu.Lock()
	for i := range m.shards {
		sh := &m.shards[i]
		sh.mu.Lock()
		clear(sh.tokens)
		sh.tokens = nil
		sh.mu.Unlock()
	}
	m.size.Store(0)
	m.evictScratch = nil
	m.globalMu.Unlock()

	return nil
}

// cleanupExpiredLocked removes every expired entry across all shards. Called under globalMu;
// the per-shard lock is taken only around the structural deletes so concurrent readers of other shards keep running.
func (m *memoryStore) cleanupExpiredLocked() int {
	cleaned := 0
	now := m.nowFunc()
	for i := range m.shards {
		sh := &m.shards[i]
		sh.mu.Lock()
		for tokenID, expiresAt := range sh.tokens {
			if now.After(expiresAt) {
				delete(sh.tokens, tokenID)
				cleaned++
			}
		}
		sh.mu.Unlock()
	}
	m.size.Add(-int32(cleaned))
	return cleaned
}

// evictOldestLocked removes the count entries with the earliest expiry (globally,
// across shards) and returns those whose revocation was still active (expiry after now) —
// the entries whose dropped coverage the caller must report via onActiveEviction.
// skipID is never evicted and never reported:
// the caller re-inserts it immediately (in-place overwrite),
// so evicting it would only misreport a still-covered revocation as dropped.
// Evicting a batch (rather than one at a time) amortizes the O(n) scan:
// at capacity this makes room for ~10% of maxSize inserts before the next scan,
// turning per-insert eviction from O(n) into amortized O(log n). Called under globalMu,
// which already excludes all other mutators, so the snapshot phase needs no shard locks;
// the delete phase takes each victim's shard lock because Contains may run concurrently.
func (m *memoryStore) evictOldestLocked(count int, skipID string) []tokenEntry {
	tokensTotal := m.totalCount()
	if tokensTotal == 0 || count <= 0 {
		return nil
	}

	if count > tokensTotal {
		count = tokensTotal
	}

	// Reuse the scratch slice across batches:
	// a saturated store would otherwise allocate up to maxSize entries per eviction.
	// Guarded by globalMu, so sequential reuse is safe; grown once,
	// it persists for the next batch.
	entries := m.evictScratch[:0]
	if cap(entries) < tokensTotal {
		entries = make([]tokenEntry, 0, tokensTotal)
	}
	for i := range m.shards {
		for id, exp := range m.shards[i].tokens {
			entries = append(entries, tokenEntry{id, exp})
		}
	}
	m.evictScratch = entries

	// Use slices.SortFunc for O(n log n) instead of O(n²) selection sort
	slices.SortFunc(entries, func(a, b tokenEntry) int {
		switch {
		case a.exp.Before(b.exp):
			return -1
		case b.exp.Before(a.exp):
			return 1
		}
		return 0
	})

	now := m.nowFunc()
	var active []tokenEntry
	for i := 0; i < count && i < len(entries); i++ {
		e := entries[i]
		if e.id == skipID {
			continue
		}
		si := shardIndex(e.id)
		sh := &m.shards[si]
		sh.mu.Lock()
		delete(sh.tokens, e.id)
		m.size.Add(-1)
		sh.mu.Unlock()
		if now.Before(e.exp) {
			active = append(active, e)
		}
	}
	if len(active) > 0 {
		m.activeEvictions.Add(int64(len(active)))
	}
	return active
}

// storeStats is a point-in-time snapshot of a store's saturation state.
type storeStats struct {
	Size            int
	MaxSize         int
	ActiveEvictions int64
}

// statsReporter is implemented by stores that can report their saturation state.
// Manager asserts it optionally,
// so custom stores without it report "stats unsupported" instead of failing.
type statsReporter interface {
	Stats() storeStats
}

// Stats reports the store's saturation snapshot. Size is the lock-free sum of per-shard counts —
// a snapshot that may transiently lag an in-flight insert by microseconds;
// ActiveEvictions is an atomic cumulative counter of still-active revocations dropped under saturation —
// the same events onActiveEviction reports.
func (m *memoryStore) Stats() storeStats {
	return storeStats{
		Size:            m.totalCount(),
		MaxSize:         m.maxSize,
		ActiveEvictions: m.activeEvictions.Load(),
	}
}

func (m *memoryStore) startAutoCleanup(interval time.Duration) {
	m.cleanupTicker = time.NewTicker(interval)

	// WaitGroup.Go (Go 1.26) handles Add(1)/Done() around f,
	// so the body only holds the select loop. Equivalent to the prior Add+go+defer Done form.
	m.cleanupWg.Go(func() {
		for {
			select {
			case <-m.cleanupTicker.C:
				// Contained: nowFunc may be a user-injected clock,
				// and this goroutine has no caller-side recover —
				// a panicking tick is skipped and cleanup resumes on the next tick.
				func() {
					defer func() { _ = recover() }()
					_, _ = m.Cleanup() // best-effort background cleanup
				}()
			case <-m.stopCleanup:
				return
			}
		}
	})
}
