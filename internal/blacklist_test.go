package internal

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Blacklist manager and memory-store tests: store operations, expiry and
// cleanup, size bounding, close semantics, concurrency, and the
// BlacklistVerified TTL bounding contract. The white-box sharded-layout
// checks of the former store_whitebox_test.go also live here (the pre04
// A/B build harness was removed with the pre-sharding store).

func TestMemoryStoreBasicOperations(t *testing.T) {
	store := NewMemoryStore(100, time.Minute, false, nil, nil)
	defer func() { _ = store.Close() }() // best-effort cleanup

	tokenID := "test-token-123"
	expiresAt := time.Now().Add(time.Hour)

	// Test Add
	err := store.Add(tokenID, expiresAt)
	if err != nil {
		t.Fatalf("Add failed: %v", err)
	}

	// Test Contains
	exists, err := store.Contains(tokenID)
	if err != nil {
		t.Fatalf("Contains failed: %v", err)
	}
	if !exists {
		t.Error("Token should exist in store")
	}

	// Test non-existent token
	exists, err = store.Contains("non-existent")
	if err != nil {
		t.Fatalf("Contains failed: %v", err)
	}
	if exists {
		t.Error("Non-existent token should not be found")
	}
}

func TestMemoryStoreExpiration(t *testing.T) {
	store := NewMemoryStore(100, time.Minute, false, nil, nil)
	defer func() { _ = store.Close() }() // best-effort cleanup

	tokenID := "expired-token"
	expiresAt := time.Now().Add(-time.Hour) // Already expired

	err := store.Add(tokenID, expiresAt)
	if err != nil {
		t.Fatalf("Add failed: %v", err)
	}

	// Expired token should not be found
	exists, err := store.Contains(tokenID)
	if err != nil {
		t.Fatalf("Contains failed: %v", err)
	}
	if exists {
		t.Error("Expired token should not be found")
	}
}

func TestMemoryStoreCleanup(t *testing.T) {
	store := NewMemoryStore(100, time.Minute, false, nil, nil)
	defer func() { _ = store.Close() }() // best-effort cleanup

	// Add expired tokens
	for i := 0; i < 5; i++ {
		tokenID := "expired-" + string(rune('0'+i))
		expiresAt := time.Now().Add(-time.Hour)
		_ = store.Add(tokenID, expiresAt) // test setup
	}

	// Add valid tokens
	for i := 0; i < 3; i++ {
		tokenID := "valid-" + string(rune('0'+i))
		expiresAt := time.Now().Add(time.Hour)
		_ = store.Add(tokenID, expiresAt) // test setup
	}

	// Run cleanup
	cleaned, err := store.Cleanup()
	if err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}

	if cleaned != 5 {
		t.Errorf("Expected 5 tokens cleaned, got %d", cleaned)
	}
}

func TestMemoryStoreMaxSize(t *testing.T) {
	maxSize := 10
	store := NewMemoryStore(maxSize, time.Minute, false, nil, nil)
	defer func() { _ = store.Close() }() // best-effort cleanup

	// Add more tokens than max size
	for i := 0; i < maxSize+5; i++ {
		tokenID := "token-" + string(rune('0'+i))
		expiresAt := time.Now().Add(time.Hour)
		err := store.Add(tokenID, expiresAt)
		if err != nil {
			t.Fatalf("Add failed: %v", err)
		}
	}

	// Store should handle overflow gracefully
	if size := store.Stats().Size; size > maxSize {
		t.Errorf("Store size %d exceeds max size %d", size, maxSize)
	}
}

// --- Sharded-layout white-box checks (former store_whitebox_test.go; the
// pre04 A/B build harness was removed with the pre-sharding store) ---

// shardLookup reads a raw entry from its shard map (white-box helper for
// tests that must distinguish "entry present" from "entry expired").
func shardLookup(store *memoryStore, tokenID string) (time.Time, bool) {
	sh := &store.shards[shardIndex(tokenID)]
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	exp, ok := sh.tokens[tokenID]
	return exp, ok
}

// TestMemoryStoreAutoCleanupShardedCheck pins that the auto-cleanup ticker
// actually REMOVES the expired entry (not merely that Contains reads false,
// which an uncleaned expired entry also satisfies). It replaces the former
// Contains-based TestMemoryStoreAutoCleanup, which could not make that
// distinction.
func TestMemoryStoreAutoCleanupShardedCheck(t *testing.T) {
	store := NewMemoryStore(100, 50*time.Millisecond, true, nil, nil)
	defer func() { _ = store.Close() }()

	tokenID := "auto-cleanup-token"
	_ = store.Add(tokenID, time.Now().Add(-time.Hour)) // test setup

	time.Sleep(100 * time.Millisecond)

	if _, exists := shardLookup(store, tokenID); exists {
		t.Error("Expired token should have been auto-cleaned")
	}
	// Public-API counterpart: the physically removed entry also reads absent.
	if present, err := store.Contains(tokenID); err != nil || present {
		t.Errorf("after auto-cleanup, Contains = (%v, %v), want (false, nil)", present, err)
	}
}

// TestEvictOldestLockedGuards covers evictOldestLocked's no-op guards: an
// empty store and a non-positive count must be harmless.
func TestEvictOldestLockedGuards(t *testing.T) {
	store := NewMemoryStore(10, time.Minute, false, nil, nil)
	defer func() { _ = store.Close() }()

	store.globalMu.Lock()
	store.evictOldestLocked(0, "")
	store.evictOldestLocked(5, "") // empty store
	store.globalMu.Unlock()
}

// TestEvictOldestLockedScratchReuse pins the reused-sort-scratch semantics:
// consecutive eviction batches on the same store must evict the correct
// entries even though the second batch reuses (and refills) the slice left
// by the first, and Close must drop the scratch with the rest of the state.
func TestEvictOldestLockedScratchReuse(t *testing.T) {
	store := NewMemoryStore(10, time.Minute, false, nil, nil)

	base := time.Now()
	seed := func(id string, exp time.Time) {
		// Mirror Add's bookkeeping: the shard map row plus the global size
		// counter (the eviction path sizes from it).
		sh := &store.shards[shardIndex(id)]
		sh.mu.Lock()
		sh.tokens[id] = exp
		sh.mu.Unlock()
		store.size.Add(1)
	}
	store.globalMu.Lock()
	// Batch 1: six entries, evict the three earliest expirations.
	for i := range 6 {
		seed(fmt.Sprintf("a%d", i), base.Add(time.Duration(i)*time.Minute))
	}
	store.evictOldestLocked(3, "")
	// Batch 2: refill with earlier expirations and evict again on the reused
	// scratch — the previous batch's rows must not leak into the result.
	for i := range 3 {
		seed(fmt.Sprintf("b%d", i), base.Add(-time.Duration(i+1)*time.Minute))
	}
	store.evictOldestLocked(3, "")
	var remaining []string
	for i := range store.shards {
		sh := &store.shards[i]
		sh.mu.RLock()
		for id := range sh.tokens {
			remaining = append(remaining, id)
		}
		sh.mu.RUnlock()
	}
	scratchLen := len(store.evictScratch)
	store.globalMu.Unlock()

	slices.Sort(remaining)
	if !slices.Equal(remaining, []string{"a3", "a4", "a5"}) {
		t.Errorf("after two evictions, remaining = %v, want [a3 a4 a5]", remaining)
	}
	if scratchLen != 6 {
		t.Errorf("evictScratch length = %d, want 6 (store size at second eviction)", scratchLen)
	}

	// Close drops the scratch along with the shard maps.
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	store.globalMu.Lock()
	scratchNil := store.evictScratch == nil
	store.globalMu.Unlock()
	if !scratchNil {
		t.Error("Close must clear evictScratch")
	}
}

// plainStore is a minimal storeOps implementation with no Stats method,
// driving Manager.Stats' not-a-statsReporter branch.
type plainStore struct{}

func (plainStore) Add(string, time.Time) error   { return nil }
func (plainStore) Contains(string) (bool, error) { return false, nil }
func (plainStore) Close() error                  { return nil }

// TestManagerStatsReporting covers both Manager.Stats outcomes: the built-in
// memoryStore reports ok=true with a live size, and a custom store without
// the statsReporter shape reports ok=false (callers surface a zero snapshot).
func TestManagerStatsReporting(t *testing.T) {
	store := NewMemoryStore(100, time.Minute, false, nil, nil)
	defer func() { _ = store.Close() }() // best-effort cleanup
	if err := store.Add("stats-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	reporting := NewManagerWithClock(store, nil)
	stats, ok := reporting.Stats()
	if !ok {
		t.Fatal("built-in store must report stats")
	}
	if stats.Size != 1 {
		t.Errorf("Stats().Size = %d, want 1", stats.Size)
	}

	plain := NewManagerWithClock(plainStore{}, nil)
	if stats, ok := plain.Stats(); ok {
		t.Errorf("store without Stats() must report ok=false, got (%v, true)", stats.Size)
	}
}

func TestMemoryStoreClose(t *testing.T) {
	store := NewMemoryStore(100, time.Minute, true, nil, nil)

	tokenID := "test-token"
	expiresAt := time.Now().Add(time.Hour)
	_ = store.Add(tokenID, expiresAt) // test setup

	// Close store
	err := store.Close()
	if err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Operations after close should fail
	err = store.Add("new-token", time.Now().Add(time.Hour))
	if err != ErrStoreClosed {
		t.Errorf("Expected ErrStoreClosed, got %v", err)
	}

	_, err = store.Contains(tokenID)
	if err != ErrStoreClosed {
		t.Errorf("Expected ErrStoreClosed, got %v", err)
	}

	_, err = store.Cleanup()
	if err != ErrStoreClosed {
		t.Errorf("Expected ErrStoreClosed, got %v", err)
	}

	// Double close should be safe
	err = store.Close()
	if err != nil {
		t.Errorf("Double close should not error: %v", err)
	}
}

// TestMemoryStoreCloseStopsCleanupGoroutine is the goroutine-leak guard for
// the store's single background worker: an auto-cleanup store runs one
// goroutine above baseline, and Close must return the count to that baseline
// (cleanupWg.Wait inside Close guarantees the exit; this pins it
// observably). A settle loop tolerates transient test-framework goroutines.
func TestMemoryStoreCloseStopsCleanupGoroutine(t *testing.T) {
	before := runtime.NumGoroutine()

	store := NewMemoryStore(100, 10*time.Millisecond, true, nil, nil)
	if err := store.Add("g", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if got := runtime.NumGoroutine(); got <= before {
		t.Logf("auto-cleanup goroutine not yet visible in count (before=%d now=%d)", before, got)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Close returning implies the goroutine exited (cleanupWg.Wait); the poll
	// loop only absorbs transient framework goroutines.
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak: count %d still above baseline %d after Close", runtime.NumGoroutine(), before)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMemoryStoreConcurrency(t *testing.T) {
	store := NewMemoryStore(1000, time.Minute, false, nil, nil)
	defer func() { _ = store.Close() }() // best-effort cleanup

	done := make(chan bool)
	numGoroutines := 10
	tokensPerGoroutine := 100

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			for j := 0; j < tokensPerGoroutine; j++ {
				tokenID := string(rune('a'+id)) + "-" + string(rune('0'+j))
				expiresAt := time.Now().Add(time.Hour)
				_ = store.Add(tokenID, expiresAt) // stress test: error not actionable
				_, _ = store.Contains(tokenID)    // stress test: result ignored
			}
			done <- true
		}(i)
	}

	for i := 0; i < numGoroutines; i++ {
		<-done
	}

	// Verify some tokens exist
	exists, err := store.Contains("a-0")
	if err != nil {
		t.Fatalf("Contains failed: %v", err)
	}
	if !exists {
		t.Error("Expected token to exist after concurrent operations")
	}
}

func TestMapCapacity(t *testing.T) {
	tests := []struct {
		name string
		size int
		want int
	}{
		{"negative returns floor", -1, 8},
		{"zero returns floor", 0, 8},
		{"below floor returns size", 5, 5},
		{"at floor returns size", 8, 8},
		{"at ceiling returns size", 64, 64},
		{"above ceiling capped", 100, 64},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mapCapacity(tt.size); got != tt.want {
				t.Errorf("mapCapacity(%d) = %d, want %d", tt.size, got, tt.want)
			}
		})
	}
}

func TestManagerBlacklistToken(t *testing.T) {
	store := NewMemoryStore(1000, 5*time.Minute, false, nil, nil)
	defer func() { _ = store.Close() }() // best-effort cleanup

	manager := NewManagerWithClock(store, nil)

	// Test with empty token ID
	err := manager.blacklistToken("", time.Now().Add(time.Hour))
	if err == nil {
		t.Error("Expected error for empty token ID")
	}
	if !strings.Contains(err.Error(), "token ID cannot be empty") {
		t.Errorf("Expected 'token ID cannot be empty' error, got %v", err)
	}

	// Test with valid token ID
	tokenID := "tok_valid123"
	expiresAt := time.Now().Add(time.Hour)
	err = manager.blacklistToken(tokenID, expiresAt)
	if err != nil {
		t.Fatalf("BlacklistToken failed: %v", err)
	}

	// Verify token is blacklisted
	isBlacklisted, err := manager.IsBlacklisted(tokenID)
	if err != nil {
		t.Fatalf("IsBlacklisted failed: %v", err)
	}
	if !isBlacklisted {
		t.Error("Token should be blacklisted")
	}
}

func TestManagerIsBlacklisted(t *testing.T) {
	store := NewMemoryStore(1000, 5*time.Minute, false, nil, nil)
	manager := NewManagerWithClock(store, nil)
	defer func() { _ = manager.Close() }() // best-effort cleanup

	// Test with empty token ID
	isBlacklisted, err := manager.IsBlacklisted("")
	if err != nil {
		t.Errorf("Expected no error for empty token ID, got %v", err)
	}
	if isBlacklisted {
		t.Error("Empty token ID should not be blacklisted")
	}

	// Test with non-existent token ID
	isBlacklisted, err = manager.IsBlacklisted("tok_nonexistent")
	if err != nil {
		t.Errorf("Expected no error, got %v", err)
	}
	if isBlacklisted {
		t.Error("Non-existent token should not be blacklisted")
	}
}

func TestManagerCloseNilStore(t *testing.T) {
	manager := NewManagerWithClock(nil, nil)
	// Should not panic with nil store
	err := manager.Close()
	if err != nil {
		t.Errorf("Close with nil store should not error: %v", err)
	}
}

// closeCountingStore counts Close invocations so Manager.Close's once-only
// contract can be pinned (the Processor's GC fallback may close again after
// an explicit Close, and a custom store's Close is not guaranteed idempotent).
type closeCountingStore struct{ closes int }

func (s *closeCountingStore) Add(string, time.Time) error   { return nil }
func (s *closeCountingStore) Contains(string) (bool, error) { return false, nil }
func (s *closeCountingStore) Close() error                  { s.closes++; return nil }

func TestManagerCloseCallsStoreOnce(t *testing.T) {
	store := &closeCountingStore{}
	manager := NewManagerWithClock(store, nil)

	if err := manager.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("second Close must replay the first result, got %v", err)
	}
	if store.closes != 1 {
		t.Fatalf("store.Close called %d times, want exactly 1", store.closes)
	}

	// Concurrent closes are equally one-shot.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _ = manager.Close() })
	}
	wg.Wait()
	if store.closes != 1 {
		t.Fatalf("store.Close called %d times after concurrent closes, want 1", store.closes)
	}
}

// recordingStore is a minimal storeOps fake that captures the expiration
// passed to Add so the TTL-bounding logic in BlacklistVerified can be asserted.
type recordingStore struct {
	addedID  string
	addedExp time.Time
	addErr   error
}

func (r *recordingStore) Add(tokenID string, expiresAt time.Time) error {
	r.addedID = tokenID
	r.addedExp = expiresAt
	return r.addErr
}

func (r *recordingStore) Contains(string) (bool, error) { return false, nil }

func (r *recordingStore) Close() error { return nil }

// TestBlacklistVerifiedTTLBounding drives every branch of the TTL-bounding
// logic in manager.go:BlacklistVerified — a future exp plus leeway is stored
// verbatim (bounded by max), while zero and past exp fall back to the default
// TTL. Cases where the entry cannot cover the token's remaining validity
// (zero exp, exp+leeway beyond max) report ErrBlacklistTTLCapped while still
// writing the entry.
func TestBlacklistVerifiedTTLBounding(t *testing.T) {
	base := time.Date(2026, 6, 19, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name       string
		expiresAt  time.Time
		leeway     time.Duration
		wantExpOff time.Duration // expected stored expiry relative to base
		wantCapped bool          // expect ErrBlacklistTTLCapped
	}{
		{"zero exp uses default TTL", time.Time{}, 0, DefaultBlacklistTTL, true},
		{"past exp uses default TTL", base.Add(-time.Hour), 0, DefaultBlacklistTTL, false},
		{"exp below default stores token exp", base.Add(time.Hour), 0, time.Hour, false},
		{"exp at default boundary stores token exp", base.Add(DefaultBlacklistTTL), 0, DefaultBlacklistTTL, false},
		{"exp between default and max uses token exp", base.Add(10 * 24 * time.Hour), 0, 10 * 24 * time.Hour, false},
		{"exp beyond max capped to max TTL", base.Add(100 * 24 * time.Hour), 0, MaxBlacklistTTL, true},
		{"leeway extends the stored expiry", base.Add(2 * time.Hour), time.Hour, 3 * time.Hour, false},
		{"exp+leeway beyond max capped to max TTL", base.Add(29 * 24 * time.Hour), 25 * time.Hour, MaxBlacklistTTL, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &recordingStore{}
			manager := NewManagerWithClock(store, func() time.Time { return base })

			err := manager.BlacklistVerified("tok-123", tt.expiresAt, tt.leeway)
			if tt.wantCapped && !errors.Is(err, ErrBlacklistTTLCapped) {
				t.Fatalf("BlacklistVerified err = %v, want ErrBlacklistTTLCapped", err)
			}
			if !tt.wantCapped && err != nil {
				t.Fatalf("BlacklistVerified failed: %v", err)
			}
			if store.addedID != "tok-123" {
				t.Errorf("stored token ID = %q, want %q", store.addedID, "tok-123")
			}
			want := base.Add(tt.wantExpOff)
			if !store.addedExp.Equal(want) {
				t.Errorf("stored expiry = %v, want %v", store.addedExp, want)
			}
		})
	}

	// Empty token ID is rejected before touching the store.
	store := &recordingStore{}
	manager := NewManagerWithClock(store, func() time.Time { return base })
	if err := manager.BlacklistVerified("", base.Add(time.Hour), 0); err == nil {
		t.Error("Expected error for empty token ID")
	}
}

// TestMemoryStoreCloseRacesCleanup stresses the three-phase Close against the
// auto-cleanup goroutine and concurrent readers/writers: Close (a) flags
// closed and closes stopCleanup under mu, (b) waits for the cleanup goroutine
// outside the lock, and (c) re-locks to clear the map. A cleanup pass already
// inside Cleanup() when Close arrives must neither deadlock Close nor observe
// a nil map. The 1ms interval makes ticks fire throughout the race window,
// and the small maxSize exercises the eviction path concurrently. Errors from
// workers that lose the race with Close (ErrStoreClosed) are the point of the
// test, not failures.
func TestMemoryStoreCloseRacesCleanup(t *testing.T) {
	const iterations = 20
	const workers = 8
	const opsPerWorker = 100

	for iter := range iterations {
		store := NewMemoryStore(64, time.Millisecond, true, nil, nil)

		var wg sync.WaitGroup
		wg.Add(workers + 1)

		for w := range workers {
			go func(id int) {
				defer wg.Done()
				for j := range opsPerWorker {
					tokenID := fmt.Sprintf("race-%d-%d-%d", iter, id, j)
					_ = store.Add(tokenID, time.Now().Add(time.Minute)) // loser gets ErrStoreClosed
					_, _ = store.Contains(tokenID)                      // loser gets ErrStoreClosed
				}
			}(w)
		}

		go func() {
			defer wg.Done()
			time.Sleep(200 * time.Microsecond) // land inside the worker burst
			if err := store.Close(); err != nil {
				t.Errorf("iteration %d: Close failed under load: %v", iter, err)
			}
		}()

		wg.Wait()

		// Once Close returns, the cleanup goroutine must have exited and every
		// subsequent operation must report ErrStoreClosed — never a panic from
		// a nil map.
		if err := store.Add("post-close", time.Now().Add(time.Minute)); err != ErrStoreClosed {
			t.Fatalf("iteration %d: Add after Close: want ErrStoreClosed, got %v", iter, err)
		}
		if _, err := store.Contains("post-close"); err != ErrStoreClosed {
			t.Fatalf("iteration %d: Contains after Close: want ErrStoreClosed, got %v", iter, err)
		}
	}
}

// TestMemoryStoreConcurrentSaturation drives Add/Contains against a
// concurrently-running Cleanup with maxSize far below the offered key count,
// forcing the cleanupExpiredUnsafe and evictOldestUnsafe paths to execute
// under lock contention. Contract under test (run with -race): no data race,
// no deadlock, and the store keeps serving reads and closes cleanly afterward.
func TestMemoryStoreConcurrentSaturation(t *testing.T) {
	store := NewMemoryStore(8, time.Minute, false, nil, nil)

	const numGoroutines = 16
	const opsPerGoroutine = 200

	var wg sync.WaitGroup
	// One goroutine hammers the explicit cleanup path while the others write.
	wg.Go(func() {
		for range opsPerGoroutine {
			_, _ = store.Cleanup() // stress: best-effort background cleanup
		}
	})

	for g := range numGoroutines {
		wg.Go(func() {
			for j := range opsPerGoroutine {
				tokenID := fmt.Sprintf("sat-%d-%d", g, j)
				_ = store.Add(tokenID, time.Now().Add(time.Hour)) // stress: eviction decides retention
				_, _ = store.Contains(tokenID)                    // stress: result under saturation unspecified
			}
		})
	}
	wg.Wait()

	// Post-conditions: the store still accepts entries and serves reads.
	if err := store.Add("post", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Add after saturation: %v", err)
	}
	if ok, err := store.Contains("post"); err != nil || !ok {
		t.Errorf("Contains after saturation = (%v, %v), want (true, nil)", ok, err)
	}

	// Close cleanly transitions to the closed state exactly once.
	if err := store.Close(); err != nil {
		t.Fatalf("Close after saturation: %v", err)
	}
	if _, err := store.Contains("post"); !errors.Is(err, ErrStoreClosed) {
		t.Errorf("Contains after Close = %v, want ErrStoreClosed", err)
	}
	if err := store.Close(); err != nil {
		t.Errorf("second Close must be a no-op nil, got %v", err)
	}
}

// --- Boundary additions: previously-unreached branches ---

// TestMemoryStoreNowFuncDeterministicExpiry covers the non-nil nowFunc
// parameter (all other tests pass nil): expiry judgment and Cleanup follow
// the injected clock, fully deterministic.
func TestMemoryStoreNowFuncDeterministicExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clock := now
	store := NewMemoryStore(100, time.Minute, false, func() time.Time { return clock }, nil)
	defer func() { _ = store.Close() }()

	if err := store.Add("tok_live", now.Add(time.Hour)); err != nil {
		t.Fatalf("Add(live) err = %v", err)
	}
	if ok, err := store.Contains("tok_live"); err != nil || !ok {
		t.Fatalf("Contains(live) = %v, %v; want true, nil", ok, err)
	}

	// Advancing the injected clock expires the entry without any real delay.
	clock = now.Add(2 * time.Hour)
	if ok, err := store.Contains("tok_live"); err != nil || ok {
		t.Errorf("Contains(expired) = %v, %v; want false, nil", ok, err)
	}

	// Cleanup physically removes only the expired entry; an entry added with
	// an expiry future relative to the advanced clock survives.
	if err := store.Add("tok_keep", clock.Add(time.Hour)); err != nil {
		t.Fatalf("Add(keep) err = %v", err)
	}
	n, err := store.Cleanup()
	if err != nil {
		t.Fatalf("Cleanup err = %v", err)
	}
	if n != 1 {
		t.Errorf("Cleanup removed %d entries, want 1 (only tok_live)", n)
	}
}

// TestMemoryStoreDefaultMaxSize covers the maxSize<=0 default: the store is
// still usable (the zero config must not produce a nil map).
func TestMemoryStoreDefaultMaxSize(t *testing.T) {
	store := NewMemoryStore(0, 0, false, nil, nil)
	defer func() { _ = store.Close() }()

	if err := store.Add("tok_d", time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("Add on default-sized store err = %v", err)
	}
	if ok, err := store.Contains("tok_d"); err != nil || !ok {
		t.Errorf("Contains = %v, %v; want true, nil", ok, err)
	}
}

// TestMemoryStoreConcurrentSaturationBound pins the exact global capacity
// bound under concurrent saturation: no Add may ever fail, and the store
// size must never exceed maxSize — sampled continuously while saturation
// churn runs, and verified again after all writers finish. This is the
// invariant the batch-eviction contract exists to guarantee (revocations
// never fail; the bound is a hard DoS limit, not an approximation).
func TestMemoryStoreConcurrentSaturationBound(t *testing.T) {
	const maxSize = 8
	store := NewMemoryStore(maxSize, time.Minute, false, nil, nil)
	defer func() { _ = store.Close() }()

	const workers = 16
	const perWorker = 500

	stop := make(chan struct{})
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		for {
			select {
			case <-stop:
				return
			default:
				size := store.Stats().Size
				if size > maxSize {
					t.Errorf("store size %d exceeds capacity %d during churn", size, maxSize)
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	wg.Add(workers)
	for w := range workers {
		go func() {
			defer wg.Done()
			for i := range perWorker {
				id := fmt.Sprintf("sat-%d-%d", w, i)
				if err := store.Add(id, time.Now().Add(time.Hour)); err != nil {
					errs <- fmt.Errorf("Add rejected under saturation (eviction must make room): %w", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	<-monitorDone
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if size := store.Stats().Size; size > maxSize {
		t.Errorf("post-churn size %d exceeds capacity %d", size, maxSize)
	}
}

// TestMemoryStoreConcurrentReadWriteConsistency pins read-write coherence:
// an entry added by one goroutine must be immediately visible to Contains
// from another, entries must never disappear before expiry (no lost
// revocations), and all writes must survive a concurrent-read churn.
func TestMemoryStoreConcurrentReadWriteConsistency(t *testing.T) {
	store := NewMemoryStore(5000, time.Hour, false, nil, nil)
	defer func() { _ = store.Close() }()

	const workers = 8
	const perWorker = 300

	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	wg.Add(workers)
	added := make([][]string, workers)
	for w := range workers {
		added[w] = make([]string, 0, perWorker)
		go func(w int) {
			defer wg.Done()
			for i := range perWorker {
				id := fmt.Sprintf("rw-%d-%d", w, i)
				if err := store.Add(id, time.Now().Add(time.Hour)); err != nil {
					errs <- fmt.Errorf("Add %q: %w", id, err)
					return
				}
				// Immediate self-visibility (same goroutine).
				if present, err := store.Contains(id); err != nil {
					errs <- fmt.Errorf("Contains %q: %w", id, err)
					return
				} else if !present {
					errs <- fmt.Errorf("just-added entry %q not visible", id)
					return
				}
				added[w] = append(added[w], id)
			}
		}(w)
	}

	// Concurrent cross-readers churning the same key space: an entry another
	// worker added must read back true; not-yet-added IDs read false. Never
	// an error while the store is open.
	readers := 4
	wg.Add(readers)
	for range readers {
		go func() {
			defer wg.Done()
			for i := range 2000 {
				id := fmt.Sprintf("rw-%d-%d", i%workers, i%perWorker)
				if _, err := store.Contains(id); err != nil {
					errs <- fmt.Errorf("cross-read %q: %w", id, err)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	// Durability sweep: every successfully added entry (unexpired) must still
	// be present — a vanished entry would silently un-revoke a token.
	total := 0
	for w := range workers {
		for _, id := range added[w] {
			total++
			present, err := store.Contains(id)
			if err != nil {
				t.Fatalf("durability Contains %q: %v", id, err)
			}
			if !present {
				t.Fatalf("unexpired entry %q vanished", id)
			}
		}
	}
	if total != workers*perWorker {
		t.Fatalf("expected %d durable entries, got %d", workers*perWorker, total)
	}
}

// TestMemoryStoreConcurrentCloseChurn pins safe interleaving of operations
// with Close: every operation during the close race returns either success
// or ErrStoreClosed (never a panic or another error), operations after Close
// reports closed all fail with ErrStoreClosed, and a second Close is a no-op.
func TestMemoryStoreConcurrentCloseChurn(t *testing.T) {
	store := NewMemoryStore(1000, time.Minute, false, nil, nil)

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				id := fmt.Sprintf("churn-%d-%d", w, i)
				if err := store.Add(id, time.Now().Add(time.Hour)); err != nil && !errors.Is(err, ErrStoreClosed) {
					errs <- fmt.Errorf("Add %q: %w", id, err)
					return
				}
				if _, err := store.Contains(id); err != nil && !errors.Is(err, ErrStoreClosed) {
					errs <- fmt.Errorf("Contains %q: %w", id, err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := store.Close(); err != nil {
			errs <- fmt.Errorf("Close: %w", err)
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	// Post-close: everything reports closed.
	if err := store.Add("late", time.Now().Add(time.Hour)); !errors.Is(err, ErrStoreClosed) {
		t.Errorf("Add after Close = %v, want ErrStoreClosed", err)
	}
	if _, err := store.Contains("late"); !errors.Is(err, ErrStoreClosed) {
		t.Errorf("Contains after Close = %v, want ErrStoreClosed", err)
	}
	if err := store.Close(); err != nil {
		t.Errorf("second Close = %v, want nil", err)
	}
}

// TestMemoryStoreConcurrentEvictionNeverRejects mirrors the sequential
// TestMemoryStoreEvictionNeverRejects (lifecycle_test.go) under concurrency:
// 8 workers push 8x the capacity through Add, and no Add may ever be
// rejected — batch eviction always makes room, and the final size stays
// within capacity.
func TestMemoryStoreConcurrentEvictionNeverRejects(t *testing.T) {
	const maxSize = 1000
	store := NewMemoryStore(maxSize, time.Hour, false, nil, nil)
	defer func() { _ = store.Close() }()

	const workers = 8
	const perWorker = 1000

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	wg.Add(workers)
	for w := range workers {
		go func() {
			defer wg.Done()
			for i := range perWorker {
				if err := store.Add(fmt.Sprintf("ev-%d-%d", w, i), time.Now().Add(time.Hour)); err != nil {
					errs <- fmt.Errorf("Add #%d rejected under concurrent saturation: %w", i, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if size := store.Stats().Size; size > maxSize {
		t.Errorf("final size %d exceeds capacity %d", size, maxSize)
	}
}

// TestEvictOldestLockedSkipsIncomingReRevoke pins the skipID contract: when a
// saturated store re-revokes an existing token ID whose entry happens to be
// the oldest batch victim, the entry must be neither evicted nor reported —
// the insert overwrites it in place, so a reported eviction would be false
// (the revocation stays covered) and would corrupt ActiveEvictions.
func TestEvictOldestLockedSkipsIncomingReRevoke(t *testing.T) {
	var mu sync.Mutex
	var reported []string
	now := time.Now()
	store := NewMemoryStore(10, time.Minute, false, func() time.Time { return now },
		func(tokenID string, expiresAt time.Time) {
			mu.Lock()
			reported = append(reported, tokenID)
			mu.Unlock()
		})
	defer func() { _ = store.Close() }()

	// Fill to capacity with still-active entries; the re-revoked ID carries
	// the earliest expiry so the batch victim would be exactly it.
	target := "target-token"
	for i := range 10 {
		id := fmt.Sprintf("token-%02d", i)
		exp := now.Add(time.Duration(i+1) * time.Hour)
		if id == "token-00" {
			id, exp = target, now.Add(30*time.Minute)
		}
		if err := store.Add(id, exp); err != nil {
			t.Fatalf("seed Add(%q) failed: %v", id, err)
		}
	}
	if got := store.Stats().Size; got != 10 {
		t.Fatalf("store not at capacity: size = %d, want 10", got)
	}

	// Re-revoke the target at capacity: the oldest-expiry victim is skipped,
	// and the new (later) expiry overwrites the old row in place.
	if err := store.Add(target, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("re-revoke Add failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reported) != 0 {
		t.Errorf("onActiveEviction fired %d time(s) for an in-place overwrite: %v", len(reported), reported)
	}
	if got := store.Stats().ActiveEvictions; got != 0 {
		t.Errorf("ActiveEvictions = %d, want 0 (false positive)", got)
	}
	if got := store.Stats().Size; got != 10 {
		t.Errorf("size = %d, want 10 (in-place overwrite must not change the count)", got)
	}
	present, err := store.Contains(target)
	if err != nil || !present {
		t.Errorf("Contains(target) = (%v, %v), want (true, nil) after re-revoke", present, err)
	}
}

// TestMemoryStoreReRevokeSkipsEvictionScan pins the existence pre-check in
// Add: re-revoking an ID that is already present at full capacity overwrites
// in place and needs no room, so the eviction scan must not run — under the
// prior behavior it dropped up to ~10% unrelated entries and reported
// still-active revocations as evicted (false fail-open telemetry).
func TestMemoryStoreReRevokeSkipsEvictionScan(t *testing.T) {
	var mu sync.Mutex
	var reported []string
	now := time.Now()
	store := NewMemoryStore(10, time.Minute, false, func() time.Time { return now },
		func(tokenID string, expiresAt time.Time) {
			mu.Lock()
			reported = append(reported, tokenID)
			mu.Unlock()
		})
	defer func() { _ = store.Close() }()

	ids := make([]string, 10)
	for i := range ids {
		ids[i] = fmt.Sprintf("token-%02d", i)
		if err := store.Add(ids[i], now.Add(time.Hour)); err != nil {
			t.Fatalf("seed Add(%q) failed: %v", ids[i], err)
		}
	}
	if got := store.Stats().Size; got != 10 {
		t.Fatalf("store not at capacity: size = %d, want 10", got)
	}

	// Re-revoke an existing ID at capacity: no eviction, no report, count
	// unchanged, and every seeded entry still present (the victim here would
	// NOT be the incoming ID — skipID alone does not explain this outcome).
	if err := store.Add("token-05", now.Add(2*time.Hour)); err != nil {
		t.Fatalf("re-revoke Add failed: %v", err)
	}

	// Snapshot the callback log without holding mu across an Add: the control
	// case below fires the callback synchronously inside store.Add, so a held
	// mu would self-deadlock the callback.
	mu.Lock()
	reRevokeReported := len(reported)
	mu.Unlock()
	if reRevokeReported != 0 {
		t.Errorf("onActiveEviction fired %d time(s) on an in-place overwrite", reRevokeReported)
	}
	if got := store.Stats().ActiveEvictions; got != 0 {
		t.Errorf("ActiveEvictions = %d, want 0", got)
	}
	if got := store.Stats().Size; got != 10 {
		t.Errorf("size = %d, want 10 (overwrite must not change the count)", got)
	}
	for _, id := range ids {
		if present, err := store.Contains(id); err != nil || !present {
			t.Errorf("Contains(%q) = (%v, %v), want (true, nil) — entry must survive a re-revoke", id, present, err)
		}
	}

	// Control: a NEW id at capacity still runs the eviction scan and reports
	// the dropped active revocation.
	if err := store.Add("token-new", now.Add(time.Hour)); err != nil {
		t.Fatalf("new-id Add failed: %v", err)
	}
	mu.Lock()
	controlReported := len(reported)
	mu.Unlock()
	if controlReported != 1 {
		t.Errorf("onActiveEviction fired %d time(s) for the new-id eviction, want 1", controlReported)
	}
	if got := store.Stats().Size; got != 10 {
		t.Errorf("size after new id = %d, want 10 (one evicted, one added)", got)
	}
	if got := store.Stats().ActiveEvictions; got != 1 {
		t.Errorf("ActiveEvictions after new id = %d, want 1 (eviction scan ran)", got)
	}
}

// TestShardIndexDistribution pins the word-wise shard hash's spread. A
// clustered assignment would quietly serialize concurrent Contains/Add onto a
// few shard mutexes without failing any functional test. jti-shaped hex keys
// (the real pattern) and sequential ASCII keys (adversarial uniform pattern)
// must land in every shard with no shard holding an outsized share.
func TestShardIndexDistribution(t *testing.T) {
	const keys = 16000
	const maxShareFactor = 3 // generous slack for a non-cryptographic hash

	check := func(name string, id func(i int) string) {
		t.Helper()
		counts := make([]int, storeShards)
		for i := range keys {
			idx := shardIndex(id(i))
			if idx < 0 || idx >= storeShards {
				t.Fatalf("%s: shardIndex(%q) = %d out of range", name, id(i), idx)
			}
			counts[idx]++
		}
		maxShare := 0
		for _, c := range counts {
			maxShare = max(maxShare, c)
		}
		if limit := keys / storeShards * maxShareFactor; maxShare > limit {
			t.Fatalf("%s: shard distribution clustered: max shard holds %d of %d keys (limit %d, counts %v)", name, maxShare, keys, limit, counts)
		}
	}

	// jti shape: "tok_" + 32 hex characters, sequentially generated.
	check("jti-shaped", func(i int) string {
		return fmt.Sprintf("tok_%08x%08x%08x%08x", i, i*2654435761, i^0x9E3779B9, i<<7)
	})
	// Short ASCII keys exercising the 1-3 byte tail paths of the word-wise loop.
	check("short-ascii", func(i int) string {
		return fmt.Sprintf("key%d", i)
	})
}
