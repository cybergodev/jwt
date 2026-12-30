package jwt

import (
	"math"
	"math/bits"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// defaultMaxKeys is the key capacity used when RateLimiter.MaxKeys is unset.
const defaultMaxKeys = 10000

// rlShards is the number of independent lock/map shards (same rationale as the blacklist store's sharding):
// AllowN serializes per shard instead of globally,
// dividing mutex contention by rlShards under parallel traffic.
const rlShards = 16

// rlShard is one shard's bucket map behind its own mutex.
// Every bucket operation locks exactly one shard;
// the capacity-critical cold path additionally holds globalMu.
type rlShard struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens     int
	lastRefill time.Time
}

// RateLimiter provides rate limiting for JWT operations using token bucket algorithm.
// All methods are nil-receiver safe: Allow/AllowN on a nil limiter deny the request (fail-closed),
// Reset and Close are no-ops.
// A typed-nil *RateLimiter injected through Config.RateLimiter is rejected at construction time (Config.Validate's typed-nil guard,
// ErrInvalidConfig) —
// the per-request nil-receiver guards below remain as defense-in-depth for direct callers.
//
// Locking model: each shard's mutex serves the per-key bucket work;
// globalMu serializes only the capacity-critical section (at-capacity inserts,
// the global eviction scans, Reset, Close).
// Readers and writers of a shard are mutually exclusive — a token bucket is read-modify-write —
// so sharding, not reader/writer splitting, is the concurrency lever here.
type RateLimiter struct {
	shards [rlShards]rlShard
	// size is the total bucket count across shards.
	// Cold inserts below capacity and all globalMu-section mutations maintain it;
	// Stats-style readers get a single-load snapshot.
	// Concurrent below-capacity inserts on different shards can transiently overshoot MaxKeys by the number of in-flight cold inserts;
	// the next at-capacity insert runs the eviction section and brings the count back under the bound (sequential behavior —
	// what the tests pin — is exact).
	size atomic.Int32
	// globalMu serializes the capacity-critical cold path; see size.
	globalMu sync.Mutex
	maxRate  int
	window   time.Duration
	// MaxKeys caps the number of keys tracked (defaultMaxKeys when zero). When full,
	// stale buckets are evicted first, then the oldest ~10% are dropped in batches.
	// Set it immediately after NewRateLimiter and before first use;
	// later writes would race concurrent reads of the field.
	// Values are clamped to math.MaxInt32 so the size counter cannot overflow past the cap.
	MaxKeys int
	closed  atomic.Bool
	nowFunc func() time.Time
	// evictScratch is evictOldestLocked's sort-entry slice,
	// reused across eviction batches so a limiter at capacity does not allocate (and drop) up to maxBuckets entries per batch.
	// Grown lazily under globalMu; cleared on Close.
	evictScratch []evictEntry
}

// evictEntry is one row of evictOldestLocked's sort scratch.
type evictEntry struct {
	key string
	ts  time.Time
}

// NewRateLimiter creates a new rate limiter with the specified rate and window. If maxRate <= 0,
// defaults to 100. If window <= 0, defaults to 1 minute;
// a window above maxRateLimitWindow (30 days) is clamped to that bound,
// keeping the eviction-threshold Duration arithmetic overflow-free (the same ceiling Config.Validate enforces for processor-built limiters).
//
// The limiter tracks at most defaultMaxKeys keys (override via the MaxKeys field right after construction);
// when full, stale buckets are evicted first, then the oldest ~10% are dropped in batches.
//
// Most callers do not need this constructor: to rate-limit token creation,
// set Config.EnableRateLimit (with Config.RateLimitRate and Config.RateLimitWindow) and the Processor builds its limiter internally.
// Use NewRateLimiter directly only for a standalone limiter or to inject a pre-configured one via Config.RateLimiter —
// note that Processor.Close closes an injected limiter.
func NewRateLimiter(maxRate int, window time.Duration) *RateLimiter {
	if maxRate <= 0 {
		maxRate = 100
	}
	if window <= 0 {
		window = time.Minute
	}
	if window > maxRateLimitWindow {
		window = maxRateLimitWindow
	}

	rl := &RateLimiter{
		maxRate: maxRate,
		window:  window,
		nowFunc: time.Now,
	}
	hint := max(defaultMaxKeys/rlShards, 8)
	for i := range rl.shards {
		rl.shards[i].buckets = make(map[string]*bucket, hint)
	}
	return rl
}

// rlShardIndex maps a key to its shard via FNV-1a. Not cryptographic —
// distribution across shards is all that is needed.
func rlShardIndex(key string) int {
	h := uint32(2166136261)
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return int(h % rlShards)
}

// maxKeys returns the effective key capacity: MaxKeys when set, else the built-in default.
// Called under globalMu and in the lock-free below-capacity pre-check (the field is documented write-before-first-use).
// Clamped to int32 so an oversized MaxKeys cannot overflow the atomic.Int32 size counter past the cap.
func (rl *RateLimiter) maxKeys() int {
	if rl.MaxKeys > 0 {
		return min(rl.MaxKeys, math.MaxInt32)
	}
	return defaultMaxKeys
}

// Allow checks if a single request is allowed for the given key.
// It is AllowN(key, 1); see AllowN for the failure semantics.
func (rl *RateLimiter) Allow(key string) bool {
	return rl.AllowN(key, 1)
}

// AllowN checks if n requests are allowed for the given key. Returns false if n is negative,
// exceeds the configured max rate, or the rate limit has been exceeded.
// An empty key always returns false.
// A zero n returns true without creating or consuming from a bucket.
// A nil limiter denies the request (fail-closed) instead of panicking.
// A zero-value limiter (declared as `var rl RateLimiter` without NewRateLimiter) denies all
// requests: the zero maxRate fails the n > maxRate check before any clock read, so no
// method on it can panic either.
func (rl *RateLimiter) AllowN(key string, n int) bool {
	if rl == nil {
		return false
	}
	if n < 0 {
		return false
	}
	if n == 0 {
		return true
	}
	if key == "" {
		return false
	}

	// Early rejection if request exceeds max rate
	if n > rl.maxRate {
		return false
	}

	now := rl.nowFunc()
	sh := &rl.shards[rlShardIndex(key)]

	// Hot path: an existing bucket refills and consumes under the shard lock alone —
	// no global lock, no capacity arithmetic.
	sh.mu.Lock()
	if b, exists := sh.buckets[key]; exists {
		if rl.closed.Load() {
			sh.mu.Unlock()
			return false
		}
		allowed := rl.takeFromBucket(b, n, now)
		sh.mu.Unlock()
		return allowed
	}
	sh.mu.Unlock()

	if rl.closed.Load() {
		return false
	}

	// Cold path below capacity: insert under the shard lock alone.
	// Concurrent boundary inserts on different shards can transiently overshoot MaxKeys by the number of in-flight cold inserts;
	// the next at-capacity insert runs the eviction section and restores the bound.
	if int(rl.size.Load()) < rl.maxKeys() {
		sh.mu.Lock()
		if b, exists := sh.buckets[key]; exists {
			allowed := rl.takeFromBucket(b, n, now)
			sh.mu.Unlock()
			return allowed
		}
		if rl.closed.Load() {
			sh.mu.Unlock()
			return false
		}
		sh.buckets[key] = &bucket{tokens: rl.maxRate - n, lastRefill: now}
		rl.size.Add(1)
		sh.mu.Unlock()
		return true
	}

	// At capacity: the globalMu section evicts, then inserts —
	// always making room (never rejecting). The eviction scan takes the shard locks themselves,
	// so it MUST run before this caller takes its own shard lock (taking sh.mu first would self-deadlock when the scan reaches this shard).
	rl.globalMu.Lock()
	defer rl.globalMu.Unlock()
	if rl.closed.Load() {
		return false
	}
	if int(rl.size.Load()) >= rl.maxKeys() {
		rl.evictExpiredLocked(now)
		if int(rl.size.Load()) >= rl.maxKeys() {
			// Batch-evict the oldest ~10% (at least 1) so the full store is not scanned on every insert while at capacity.
			// Mirrors the blacklist store's eviction strategy and amortizes the O(n) scan across many inserts rather than paying it per insert.
			rl.evictOldestLocked(max(rl.maxKeys()/10, 1))
		}
	}
	sh.mu.Lock()
	if b, exists := sh.buckets[key]; exists {
		// Another caller created this bucket while this one waited —
		// treat the insert as a hot-path consumption.
		allowed := rl.takeFromBucket(b, n, now)
		sh.mu.Unlock()
		return allowed
	}
	sh.buckets[key] = &bucket{tokens: rl.maxRate - n, lastRefill: now}
	rl.size.Add(1)
	sh.mu.Unlock()
	return true
}

// takeFromBucket applies the token-bucket refill arithmetic and consumes n tokens,
// reporting whether the bucket had enough. Called with the bucket's shard lock held.
// The arithmetic is the single source of refill semantics for all three AllowN paths (hot,
// cold-below-capacity, cold-at-capacity).
func (rl *RateLimiter) takeFromBucket(b *bucket, n int, now time.Time) bool {
	// Monotonic when both sides carry a monotonic reading (time.Now and the default SystemClock do):
	// a backwards wall-clock step (NTP correction, VM resume) can no longer freeze refill,
	// nor a forward step grant an early burst.
	// FixedClock-injected times carry no monotonic reading and fall back to wall-clock subtraction.
	elapsed := now.Sub(b.lastRefill)
	windowNano := int64(rl.window)

	if elapsed >= rl.window {
		b.tokens = rl.maxRate
		b.lastRefill = now
	} else if elapsed > 0 {
		// Overflow guard: the int64 product maxRate*elapsed wraps negative for extreme (rate,
		// window) configurations (e.g. rate=1<<31 with a 16s window),
		// which permanently stalled the bucket. Compute in uint64 —
		// products up to 2^64 are exact — and treat a 128-bit overflow as a full refill,
		// matching the elapsed >= window branch above.
		hi, lo := bits.Mul64(uint64(rl.maxRate), uint64(elapsed.Nanoseconds()))
		if hi != 0 {
			b.tokens = rl.maxRate
			b.lastRefill = now
		} else {
			// The quotient is bounded by maxRate (this branch requires elapsed < window),
			// so the int conversion cannot wrap on any platform;
			// the min() keeps that bound explicit against future arithmetic changes.
			tokensToAdd := int(min(lo/uint64(windowNano), uint64(rl.maxRate)))
			if tokensToAdd > 0 {
				// Saturate the grant at the bucket's headroom BEFORE adding:
				// maxRate is unbounded above for direct NewRateLimiter users, so for
				// maxRate > MaxInt64/2 the sum b.tokens+tokensToAdd wraps negative —
				// a wrapped value cannot exceed maxRate, so the former post-add clamp never
				// fired and the bucket stayed denied until the next full refill.
				// grant ≤ headroom makes the addition overflow-free and reproduces exactly
				// the level the clamp produced whenever the sum was representable.
				grant := min(tokensToAdd, rl.maxRate-b.tokens)
				b.tokens += grant
				// Preserve residual time instead of resetting. All math in uint64:
				// floor(tokensToAdd*window) ≤ maxRate*elapsed < 2^64 in this branch (the quotient is bounded by maxRate because elapsed < window here —
				// not by elapsed itself),
				// so the product below cannot overflow and consumedNano fits int64.
				// tokensToAdd (not grant) keeps the residual-time accounting identical.
				consumedNano := time.Duration((uint64(tokensToAdd) * uint64(windowNano)) / uint64(rl.maxRate))
				b.lastRefill = b.lastRefill.Add(consumedNano)
			}
		}
	}

	if b.tokens >= n {
		b.tokens -= n
		return true
	}

	return false
}

// Reset removes the rate limit bucket for the given key.
// A nil limiter is a no-op.
func (rl *RateLimiter) Reset(key string) {
	if rl == nil {
		return
	}
	if key == "" {
		return
	}

	rl.globalMu.Lock()
	defer rl.globalMu.Unlock()
	if rl.closed.Load() {
		return
	}

	sh := &rl.shards[rlShardIndex(key)]
	sh.mu.Lock()
	if _, exists := sh.buckets[key]; exists {
		delete(sh.buckets, key)
		rl.size.Add(-1)
	}
	sh.mu.Unlock()
}

// Close closes the rate limiter and releases all resources.
// A nil limiter is a no-op.
func (rl *RateLimiter) Close() {
	if rl == nil {
		return
	}
	if rl.closed.Swap(true) {
		return
	}

	rl.globalMu.Lock()
	defer rl.globalMu.Unlock()
	for i := range rl.shards {
		sh := &rl.shards[i]
		sh.mu.Lock()
		clear(sh.buckets)
		sh.buckets = nil
		sh.mu.Unlock()
	}
	rl.size.Store(0)
	rl.evictScratch = nil
}

// evictExpiredLocked removes all buckets whose last activity is older than 2x the window duration,
// indicating they are stale and unlikely to be used again.
// The threshold is computed in Duration space and compared via time.Time,
// so it cannot overflow for absurd windows (windows are additionally clamped at construction).
// Called under globalMu;
// each shard's lock guards its structural scan/deletes against concurrent shard users (below-capacity cold inserts do not hold globalMu).
func (rl *RateLimiter) evictExpiredLocked(now time.Time) {
	staleThreshold := now.Add(-2 * rl.window)
	removed := 0
	for i := range rl.shards {
		sh := &rl.shards[i]
		sh.mu.Lock()
		for key, b := range sh.buckets {
			if b.lastRefill.Before(staleThreshold) {
				delete(sh.buckets, key)
				removed++
			}
		}
		sh.mu.Unlock()
	}
	if removed > 0 {
		rl.size.Add(-int32(removed))
	}
}

// evictOldestLocked removes the count buckets with the oldest lastRefill in a single pass.
// Evicting a batch (rather than one at a time) amortizes the O(n) scan:
// at capacity this makes room for ~10% of maxKeys inserts before the next scan,
// turning per-insert eviction from O(n) into amortized O(log n). Called under globalMu;
// unlike the blacklist store's eviction, the snapshot here MUST take the shard locks —
// below-capacity cold inserts mutate shard maps without holding globalMu.
func (rl *RateLimiter) evictOldestLocked(count int) {
	bucketsTotal := int(rl.size.Load())
	if bucketsTotal == 0 || count <= 0 {
		return
	}
	if count > bucketsTotal {
		count = bucketsTotal
	}

	// Reuse the scratch slice across batches:
	// a limiter at capacity would otherwise allocate up to maxKeys entries per eviction.
	// Guarded by globalMu, so sequential reuse is safe; grown once,
	// it persists for the next batch.
	entries := rl.evictScratch[:0]
	if cap(entries) < bucketsTotal {
		entries = make([]evictEntry, 0, bucketsTotal)
	}
	for i := range rl.shards {
		sh := &rl.shards[i]
		sh.mu.Lock()
		for key, b := range sh.buckets {
			entries = append(entries, evictEntry{key, b.lastRefill})
		}
		sh.mu.Unlock()
	}
	rl.evictScratch = entries

	slices.SortFunc(entries, func(a, b evictEntry) int {
		return a.ts.Compare(b.ts)
	})
	for i := 0; i < count && i < len(entries); i++ {
		e := entries[i]
		sh := &rl.shards[rlShardIndex(e.key)]
		sh.mu.Lock()
		// The delete normally lands on the snapshotted entry:
		// a same-key below-capacity cold insert sees the still-present bucket and takes the hot path.
		// Narrow window: once the in-loop decrements drop size below maxKeys,
		// a racing same-key insert can create a fresh bucket that this delete then removes.
		// Accounting stays exact (both sides book size);
		// the worst case is that caller's one-time limit reset.
		delete(sh.buckets, e.key)
		rl.size.Add(-1)
		sh.mu.Unlock()
	}
}
