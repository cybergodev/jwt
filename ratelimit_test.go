package jwt

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// RateLimiter unit, eviction, overflow, and concurrency tests, consolidated from coverage_test.go,
// resource_leak_test.go, concurrent_test.go,
// and the former ratelimit_overflow_test.go / ratelimit_batch_test.go.
// The white-box helpers and sharded-layout test also live here.

// totalBuckets reports the total bucket count across all shards (white-box:
// the bucket map is not otherwise observable through the public API).
func totalBuckets(rl *RateLimiter) int {
	total := 0
	for i := range rl.shards {
		sh := &rl.shards[i]
		sh.mu.Lock()
		total += len(sh.buckets)
		sh.mu.Unlock()
	}
	return total
}

// rawBucket returns the bucket for key (nil if absent),
// reaching into the shard map directly for tests that must inspect refill bookkeeping.
func rawBucket(rl *RateLimiter, key string) *bucket {
	sh := &rl.shards[rlShardIndex(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sh.buckets[key]
}

func TestRateLimiterBasic(t *testing.T) {
	t.Run("Allow", func(t *testing.T) {
		rl := NewRateLimiter(10, time.Second)
		defer rl.Close()

		for i := range 10 {
			if !rl.Allow("key") {
				t.Errorf("Allow should succeed at iteration %d", i)
			}
		}
		if rl.Allow("key") {
			t.Error("Should be rate limited after max")
		}
	})

	t.Run("AllowN", func(t *testing.T) {
		rl := NewRateLimiter(10, time.Second)
		defer rl.Close()

		tests := []struct {
			n    int
			want bool
		}{
			{0, true},
			{-1, false},
			{5, true},
			{5, true},
			{1, false},
			{100, false},
		}
		for _, tt := range tests {
			if got := rl.AllowN("key", tt.n); got != tt.want {
				t.Errorf("AllowN(%d) = %v, want %v", tt.n, got, tt.want)
			}
		}
	})

	t.Run("AllowN_EmptyKey", func(t *testing.T) {
		rl := NewRateLimiter(10, time.Second)
		defer rl.Close()

		if rl.AllowN("", 1) {
			t.Error("AllowN should reject empty key with n > 0")
		}
		// n=0 always returns true regardless of key
		if !rl.AllowN("", 0) {
			t.Error("AllowN with n=0 should return true")
		}
	})

	t.Run("Reset", func(t *testing.T) {
		rl := NewRateLimiter(10, time.Second)
		defer rl.Close()

		for range 10 {
			rl.Allow("key")
		}
		rl.Reset("key")
		for i := range 10 {
			if !rl.Allow("key") {
				t.Errorf("Should allow after reset, failed at %d", i)
			}
		}

		// Reset non-existent key should not panic
		rl.Reset("nonexistent")
		// Reset empty key should not panic
		rl.Reset("")
	})

	t.Run("TokenRefill", func(t *testing.T) {
		now := time.Now()
		rl := NewRateLimiter(10, 100*time.Millisecond)
		defer rl.Close()
		rl.nowFunc = func() time.Time { return now } // deterministic refill clock

		for range 10 {
			rl.Allow("key")
		}
		if rl.Allow("key") {
			t.Error("Should be rate limited")
		}
		now = now.Add(150 * time.Millisecond)
		if !rl.Allow("key") {
			t.Error("Should have tokens after refill")
		}
	})

	t.Run("ClosedOperations", func(t *testing.T) {
		rl := NewRateLimiter(10, time.Second)
		rl.Close()

		if rl.Allow("test") {
			t.Error("Should not allow after close")
		}
		if rl.AllowN("test", 1) {
			t.Error("AllowN should not allow after close")
		}
		rl.Close() // double close should be safe
	})

	t.Run("Eviction", func(t *testing.T) {
		rl := NewRateLimiter(10, time.Second)
		defer rl.Close()

		rl.MaxKeys = 5

		for i := range 6 {
			rl.Allow(fmt.Sprintf("key-%d", i))
			time.Sleep(time.Millisecond)
		}

		if size := totalBuckets(rl); size > 5 {
			t.Errorf("Expected max 5 buckets, got %d", size)
		}
	})

	t.Run("ZeroParameters", func(t *testing.T) {
		// NewRateLimiter tolerates zero rate/window; construction must not panic.
		rl := NewRateLimiter(0, 0)
		rl.Close()
		rl = NewRateLimiter(100, 0)
		rl.Close()
	})
}

// TestRateLimiterExpiredBucketEviction verifies that stale buckets are evicted when the rate limiter reaches max capacity.
func TestRateLimiterExpiredBucketEviction(t *testing.T) {
	rl := NewRateLimiter(100, time.Second)
	rl.MaxKeys = 10
	defer rl.Close()

	// Use injectable clock for deterministic time control
	now := time.Now()
	rl.nowFunc = func() time.Time { return now }

	// Fill buckets to max capacity
	for i := 0; i < 10; i++ {
		key := fmt.Sprintf("old-user-%d", i)
		if !rl.Allow(key) {
			t.Fatalf("Allow(%q) should succeed for initial fill", key)
		}
	}

	if got := totalBuckets(rl); got != 10 {
		t.Fatalf("Expected 10 buckets, got %d", got)
	}

	// Advance time past the stale threshold (2x window = 2 seconds)
	now = now.Add(3 * time.Second)

	// Adding a new key should trigger expired bucket eviction
	if !rl.Allow("new-user") {
		t.Fatal("Allow(new-user) should succeed after eviction")
	}

	// Old buckets should have been evicted; only the new one should remain
	count := totalBuckets(rl)

	if count > 1 {
		t.Errorf("Expected at most 1 bucket after stale eviction, got %d", count)
	}
}

// TestRateLimiterStaleBucketsNotCleanedBelowCapacity verifies that stale buckets are not evicted while the map is below max capacity.
func TestRateLimiterStaleBucketsNotCleanedBelowCapacity(t *testing.T) {
	rl := NewRateLimiter(100, time.Second)
	rl.MaxKeys = 100 // High limit, won't trigger capacity eviction
	defer rl.Close()

	now := time.Now()
	rl.nowFunc = func() time.Time { return now }

	// Create a few buckets
	rl.Allow("user-a")
	rl.Allow("user-b")

	if got := totalBuckets(rl); got != 2 {
		t.Fatalf("Expected 2 buckets, got %d", got)
	}

	// Advance time but don't trigger capacity eviction
	now = now.Add(3 * time.Second)

	// Stale buckets remain because capacity isn't reached
	rl.Allow("user-c")

	count := totalBuckets(rl)

	// user-a and user-b are stale but not evicted since capacity was never hit.
	// user-c is new. All 3 should exist.
	if count != 3 {
		t.Errorf("Expected 3 buckets (stale eviction only at capacity), got %d", count)
	}
}

// TestAllowNRefillOverflow guards the refill arithmetic against int64 overflow:
// with maxRate=1<<31 and window=16s,
// advancing the clock by half a window makes maxRate*elapsed ≈ 1.7e19 > MaxInt64,
// which used to wrap negative and permanently stall the bucket instead of refilling it.
// The limiter is constructed directly (not via Config),
// because this is exactly the "direct NewRateLimiter user" case the AllowN guard must cover without relying on Config bounds.
func TestAllowNRefillOverflow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rl := NewRateLimiter(1<<31, 16*time.Second)
	rl.nowFunc = func() time.Time { return now }
	defer rl.Close()

	const key = "overflow-user"
	if !rl.AllowN(key, 1<<31) {
		t.Fatal("initial burst should drain the whole bucket")
	}
	if rl.AllowN(key, 1) {
		t.Fatal("bucket must be empty right after draining")
	}

	now = now.Add(8 * time.Second) // half a window: product overflows int64
	if !rl.AllowN(key, 1) {
		t.Fatal("overflowing refill must refill the bucket, not stall it")
	}

	// The residual-time update must stay exact: tokensToAdd*window ≈ 1.7e19 exceeds MaxInt64,
	// and the int64 form of the computation wrapped negative and moved lastRefill backwards (observed as a past timestamp).
	if got := rawBucket(rl, key).lastRefill; !got.Equal(now) {
		t.Fatalf("lastRefill = %s, want %s (residual time corrupted)", got, now)
	}
}

// TestAllowNRefillGrantAdditionOverflow guards the second half of the refill arithmetic:
// the grant ADDITION itself. With maxRate=MaxInt64 and window=3ns, elapsed=2ns keeps the
// Mul64 product below 2^64 (no full-refill escape) while tokensToAdd ≈ MaxInt64*2/3 makes
// b.tokens+tokensToAdd wrap negative; a wrapped level cannot exceed maxRate, so the old
// post-add clamp never fired and the bucket stayed denied until the next full refill.
// Like TestAllowNRefillOverflow, constructed directly: this is the "direct NewRateLimiter
// user" case the Config bounds (maxRateLimitRate) do not cover.
func TestAllowNRefillGrantAdditionOverflow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rl := NewRateLimiter(math.MaxInt64, 3*time.Nanosecond)
	rl.nowFunc = func() time.Time { return now }
	defer rl.Close()

	const key = "grant-overflow-user"
	if !rl.AllowN(key, 1) {
		t.Fatal("initial allow should create a full bucket")
	}

	// Advance 2ns: elapsed < window=3ns and maxRate*elapsed < 2^64,
	// so the partial-refill branch runs with tokensToAdd ≈ MaxInt64*2/3.
	now = now.Add(2 * time.Nanosecond)
	if !rl.AllowN(key, 1) {
		t.Fatal("refill must keep the bucket usable; wrapped-negative tokens denied it instead")
	}
	if got := rawBucket(rl, key).tokens; got < 0 {
		t.Fatalf("bucket tokens = %d, must never go negative", got)
	}
}

// TestRateLimiterBatchEvictionAtCapacity verifies that when the bucket map is at capacity,
// a batch of the oldest entries is evicted in a single pass (not one at a time),
// keeping the map bounded and letting new distinct keys proceed.
// This is the regression guard for the O(n)->amortized-O(log n) eviction fix.
func TestRateLimiterBatchEvictionAtCapacity(t *testing.T) {
	rl := NewRateLimiter(1000, time.Minute)
	rl.MaxKeys = 100
	// Monotonic, distinct clock so lastRefill values are strictly increasing:
	// the oldest buckets are unambiguously the earliest inserted.
	var tick int64
	rl.nowFunc = func() time.Time {
		tick++
		return time.Unix(0, tick).UTC()
	}
	defer rl.Close()

	for i := range rl.MaxKeys {
		if !rl.Allow(fmt.Sprintf("u%d", i)) {
			t.Fatalf("Allow(u%d) failed during fill", i)
		}
	}
	if got := totalBuckets(rl); got != rl.MaxKeys {
		t.Fatalf("after fill: got %d buckets, want %d", got, rl.MaxKeys)
	}

	// One more distinct key triggers eviction. MaxKeys/10 == 10,
	// so the 10 oldest buckets go in a single pass, then the new one is inserted: 100-10+1.
	if !rl.Allow("overflow") {
		t.Fatal("Allow(overflow) should succeed after batch eviction")
	}
	if got, want := totalBuckets(rl), rl.MaxKeys-10+1; got != want {
		t.Errorf("after overflow: got %d buckets, want %d (batch should evict 10)", got, want)
	}

	// Sustained over-capacity traffic must keep the map bounded at MaxKeys.
	for i := range 5000 {
		if !rl.Allow(fmt.Sprintf("v%d", i)) {
			t.Fatalf("Allow(v%d) failed under sustained load", i)
		}
		if got := totalBuckets(rl); got > rl.MaxKeys {
			t.Fatalf("map exceeded MaxKeys: got %d > %d", got, rl.MaxKeys)
		}
	}
}

// TestRateLimiterKeyCap pins the bucket-count bound in both configurations:
// the built-in defaultMaxKeys cap and an explicit MaxKeys override (the former two single-assertion tests merged).
func TestRateLimiterKeyCap(t *testing.T) {
	tests := []struct {
		name     string
		override int
		keys     int
		cap      int
	}{
		{"default cap", 0, 50000, defaultMaxKeys},
		{"explicit override", 50, 5000, 50},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rl := NewRateLimiter(10, time.Minute)
			defer rl.Close()
			if tt.override > 0 {
				rl.MaxKeys = tt.override
			}
			for i := range tt.keys {
				rl.Allow(strconv.Itoa(i))
			}
			if n := totalBuckets(rl); n > tt.cap {
				t.Fatalf("rate limiter unbounded: %d buckets > %d", n, tt.cap)
			}
		})
	}
}

// TestRateLimiterEvictScratchReuse is the white-box twin of the batch-eviction tests above:
// the sort scratch grown by the first eviction batch is reused by later batches (capacity never regrows),
// and holds the buckets present at eviction time; Close clears it.
// Uses a monotonic clock so oldest-victim order is insertion order.
func TestRateLimiterEvictScratchReuse(t *testing.T) {
	rl := NewRateLimiter(10, time.Minute)
	rl.MaxKeys = 10
	var tick int64
	rl.nowFunc = func() time.Time {
		tick++
		return time.Unix(0, tick).UTC()
	}

	for i := range 10 {
		if !rl.Allow(fmt.Sprintf("u%d", i)) {
			t.Fatalf("fill Allow(u%d) denied", i)
		}
	}
	if got := totalBuckets(rl); got != 10 {
		t.Fatalf("after fill: %d buckets, want 10", got)
	}

	// First overflow grows the scratch to full capacity and evicts u0.
	if !rl.Allow("x0") {
		t.Fatal("first overflow Allow denied")
	}
	if got := totalBuckets(rl); got != 10 {
		t.Fatalf("after first eviction: %d buckets, want 10", got)
	}
	if rawBucket(rl, "u0") != nil {
		t.Fatal("oldest bucket u0 must be evicted first")
	}
	scratchCap := cap(rl.evictScratch)
	if scratchCap < 10 {
		t.Fatalf("evictScratch capacity = %d, want >= 10 (grown to size)", scratchCap)
	}

	// Two more batches must reuse the slice, not regrow it.
	if !rl.Allow("x1") || !rl.Allow("x2") {
		t.Fatal("overflow Allows denied")
	}
	if got := cap(rl.evictScratch); got != scratchCap {
		t.Errorf("evictScratch capacity regrew across batches: %d -> %d", scratchCap, got)
	}
	if got := len(rl.evictScratch); got != 10 {
		t.Errorf("evictScratch length = %d, want 10 (snapshot of all buckets)", got)
	}

	rl.Close()
	if rl.evictScratch != nil {
		t.Error("Close must clear evictScratch")
	}
}

// BenchmarkRateLimiterAtCapacity measures Allow() cost for distinct keys while the bucket map is at capacity —
// the eviction hot path. Before the batch fix this was O(n) per insert (full-map scan each time);
// it is now amortized O(log n) (one scan per ~MaxKeys/10 inserts).
// Allocs/op is the deterministic signal;
// ns/op varies with thermal throttling (see benchmark-thermal-variance).
func BenchmarkRateLimiterAtCapacity(b *testing.B) {
	rl := NewRateLimiter(1000, time.Minute)
	rl.MaxKeys = 10000
	defer rl.Close()
	for i := range rl.MaxKeys {
		rl.Allow(fmt.Sprintf("seed-%d", i))
	}
	b.ResetTimer()
	i := 0
	for b.Loop() {
		rl.Allow(fmt.Sprintf("k-%d", i))
		i++
	}
}

// ============================================================================= Concurrency tests =============================================================================

func TestRateLimiterHighConcurrency(t *testing.T) {
	rl := NewRateLimiter(1000, time.Minute)
	defer rl.Close()

	const numGoroutines = 200
	const numRequests = 100

	var wg sync.WaitGroup
	var allowedCount atomic.Int64
	var deniedCount atomic.Int64

	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			key := fmt.Sprintf("user-%d", id%26)

			for j := 0; j < numRequests; j++ {
				if rl.Allow(key) {
					allowedCount.Add(1)
				} else {
					deniedCount.Add(1)
				}
			}
		}(i)
	}

	wg.Wait()

	// Budget bound: 26 distinct keys,
	// each capped at the 1000-token burst plus refill headroom (the window is a minute;
	// the test runs far shorter). The former total-count assertion was a tautology —
	// Allow always returns a bool — so the real invariant is this ceiling.
	budget := int64(26 * (1000 + 100))
	if got := allowedCount.Load(); got > budget {
		t.Errorf("allowed = %d exceeds the per-key budget %d — limiter not bounding", got, budget)
	}
	if got := allowedCount.Load(); got == 0 {
		t.Error("allowed = 0 — limiter denies everything")
	}
}

func TestRateLimiterConcurrentAllowN(t *testing.T) {
	rl := NewRateLimiter(100, time.Minute)
	defer rl.Close()

	const numGoroutines = 50

	var wg sync.WaitGroup
	var successCount atomic.Int64

	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			key := "batch-user"

			for j := 0; j < 20; j++ {
				n := (j % 5) + 1
				if rl.AllowN(key, n) {
					successCount.Add(1)
				}
			}
		}(i)
	}

	wg.Wait()

	if successCount.Load() == 0 {
		t.Error("Expected at least one successful AllowN batch")
	}
}

func TestRateLimiterConcurrentResetAndAllow(t *testing.T) {
	rl := NewRateLimiter(10, time.Second)
	defer rl.Close()

	const numGoroutines = 100
	const numOperations = 50

	var wg sync.WaitGroup
	var allowedCount atomic.Int64

	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			key := "shared-key"

			for j := 0; j < numOperations; j++ {
				switch j % 3 {
				case 0:
					if rl.Allow(key) {
						allowedCount.Add(1)
					}
				case 1:
					rl.Reset(key)
				case 2:
					if rl.AllowN(key, 2) {
						allowedCount.Add(1)
					}
				}
			}
		}(i)
	}

	wg.Wait()

	// After Reset clears the bucket, Allow should succeed again.
	// With 100 goroutines doing 50 ops each, some Allow/AllowN must succeed.
	if allowedCount.Load() == 0 {
		t.Error("Expected at least one successful allow after resets")
	}
}

func TestRateLimiterConcurrentClose(t *testing.T) {
	const numIterations = 30

	for iter := 0; iter < numIterations; iter++ {
		rl := NewRateLimiter(100, time.Minute)

		const numGoroutines = 20
		var wg sync.WaitGroup
		var closeOnce sync.Once
		var opsSuccess atomic.Int64

		wg.Add(numGoroutines + 1)

		for i := 0; i < numGoroutines; i++ {
			go func(id int) {
				defer wg.Done()
				key := fmt.Sprintf("user-%d", id)
				for j := 0; j < 50; j++ {
					if rl.Allow(key) {
						opsSuccess.Add(1)
					}
				}
			}(i)
		}

		go func() {
			defer wg.Done()
			time.Sleep(time.Microsecond * 10)
			closeOnce.Do(func() {
				rl.Close()
			})
		}()

		wg.Wait()
	}
}

// ============================================================================= Processor integration =============================================================================

// TestProcessorRateLimiting covers rate limiting wired through Config,
// both with the built-in limiter (EnableRateLimit) and a custom RateLimiter injected via Config.RateLimiter.
func TestProcessorRateLimiting(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T) (*Processor, func())
	}{
		{
			name: "built-in limiter",
			setup: func(t *testing.T) (*Processor, func()) {
				p := newTestProcessorWithConfig(t, func(c *Config) {
					c.EnableRateLimit = true
					c.RateLimitRate = 5
					c.RateLimitWindow = time.Minute
				})
				return p, func() { _ = p.Close() }
			},
		},
		{
			name: "custom limiter",
			setup: func(t *testing.T) (*Processor, func()) {
				rl := NewRateLimiter(5, time.Minute)
				p := newTestProcessorWithConfig(t, func(c *Config) {
					c.RateLimiter = rl
				})
				return p, func() { _ = p.Close(); rl.Close() }
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			processor, cleanup := tt.setup(t)
			defer cleanup()

			// Rate-limit key falls back to UserID when Subject is empty.
			claims := Claims{UserID: "rl-user", Username: "test"}

			for range 5 {
				if _, err := processor.Create(&claims); err != nil {
					t.Fatalf("Should succeed within rate limit: %v", err)
				}
			}
			if _, err := processor.Create(&claims); err == nil {
				t.Error("Expected rate limit error after exhausting allowance")
			}
		})
	}
}

// TestRateLimitKeyer covers the RateLimitKeyer fallback:
// a custom claims type that implements neither RateLimitKeyer nor carries a Subject disables rate limiting for its requests entirely.
func TestRateLimitKeyer(t *testing.T) {
	p := newTestProcessorWithConfig(t, func(c *Config) {
		c.EnableRateLimit = true
		c.RateLimitRate = 3
		c.RateLimitWindow = time.Minute
	})
	defer func() { _ = p.Close() }() // best-effort cleanup

	// TestCustomClaims doesn't implement RateLimitKeyer,
	// so rate limiting should be skipped (no Subject set)
	claims := &TestCustomClaims{UserID: "rlk-user", Email: "rlk@example.com"}
	for range 10 {
		if _, err := p.Create(claims); err != nil {
			t.Fatalf("Should not be rate limited without rate limit key: %v", err)
		}
	}
}

// --- Boundary additions: key resolution, provider contract, injected clock ---

// keyerClaims implements RateLimitKeyer to prove the keyer branch is wired.
type keyerClaims struct {
	TestCustomClaims
}

func (c *keyerClaims) RateLimitKey() string { return c.UserID }

// TestRateLimitKeyResolution covers rateLimitKeyFor's resolution order: Subject wins,
// then *Claims UserID, then *Claims Username, then RateLimitKeyer, else empty.
func TestRateLimitKeyResolution(t *testing.T) {
	subjectRC := RegisteredClaims{Subject: "sub-1"}
	if got := rateLimitKeyFor(&Claims{}, &subjectRC); got != "sub-1" {
		t.Errorf("subject key = %q, want sub-1", got)
	}
	if got := rateLimitKeyFor(&Claims{UserID: "u9"}, &RegisteredClaims{}); got != "u9" {
		t.Errorf("UserID fallback = %q, want u9", got)
	}
	// Username fallback closes the per-subject limiter bypass for username-only claims:
	// Claims.Validate accepts them, so the key must resolve instead of disabling rate limiting.
	if got := rateLimitKeyFor(&Claims{Username: "n9"}, &RegisteredClaims{}); got != "n9" {
		t.Errorf("Username fallback = %q, want n9", got)
	}
	if got := rateLimitKeyFor(&Claims{UserID: "u9", Username: "n9"}, &RegisteredClaims{}); got != "u9" {
		t.Errorf("UserID must outrank Username = %q, want u9", got)
	}
	keyed := &keyerClaims{TestCustomClaims: TestCustomClaims{UserID: "k1"}}
	if got := rateLimitKeyFor(keyed, &RegisteredClaims{}); got != "k1" {
		t.Errorf("RateLimitKeyer key = %q, want k1", got)
	}
	if got := rateLimitKeyFor(&TestCustomClaims{UserID: "ignored"}, &RegisteredClaims{}); got != "" {
		t.Errorf("non-keyer custom claims = %q, want empty", got)
	}
	if got := rateLimitKeyFor(&Claims{}, &RegisteredClaims{}); got != "" {
		t.Errorf("empty claims = %q, want empty", got)
	}
}

// TestRateLimitKeySourceLimiting pins the fill-then-limit contract for both key sources —
// username-only claims and a custom RateLimitKeyer —
// with the shared skeleton written once (the former two copy-paste tests merged;
// the username branch keeps the distinct-bucket control).
func TestRateLimitKeySourceLimiting(t *testing.T) {
	newProc := func(t *testing.T) *Processor {
		t.Helper()
		return newTestProcessorWithConfig(t, func(c *Config) {
			c.EnableRateLimit = true
			c.RateLimitRate = 2
			c.RateLimitWindow = time.Minute
		})
	}

	t.Run("username-only claims", func(t *testing.T) {
		// Claims with an empty UserID (but a valid Username,
		// the shape Claims.Validate accepts) share one per-subject bucket and are limited by it;
		// distinct usernames get distinct buckets.
		p := newProc(t)
		defer func() { _ = p.Close() }() // best-effort cleanup

		for range 2 {
			if _, err := p.Create(&Claims{Username: "named"}); err != nil {
				t.Fatalf("Create within limit err = %v", err)
			}
		}
		if _, err := p.Create(&Claims{Username: "named"}); !errors.Is(err, ErrRateLimitExceeded) {
			t.Errorf("third username-only Create must be limited, err = %v", err)
		}
		// A different username is a different bucket.
		if _, err := p.Create(&Claims{Username: "other"}); err != nil {
			t.Errorf("distinct username must get its own bucket, err = %v", err)
		}
	})

	t.Run("custom keyer claims", func(t *testing.T) {
		// Claims whose key comes from RateLimitKey() share one bucket and are limited by it.
		p := newProc(t)
		defer func() { _ = p.Close() }() // best-effort cleanup

		for range 2 {
			if _, err := p.Create(&keyerClaims{TestCustomClaims: TestCustomClaims{UserID: "keyed", Email: "keyed@example.com"}}); err != nil {
				t.Fatalf("Create within limit err = %v", err)
			}
		}
		if _, err := p.Create(&keyerClaims{TestCustomClaims: TestCustomClaims{UserID: "keyed", Email: "keyed@example.com"}}); !errors.Is(err, ErrRateLimitExceeded) {
			t.Errorf("third request via the same keyer key must be limited, err = %v", err)
		}
	})
}

// fakeRateLimiter is a minimal RateLimiter fake for the provider-contract test:
// Allow returns the scripted verdict, Close records the call.
type fakeRateLimiter struct {
	allow  bool
	closed bool
}

func (f *fakeRateLimiter) Allow(string) bool { return f.allow }
func (f *fakeRateLimiter) Reset(string)      {}
func (f *fakeRateLimiter) Close()            { f.closed = true }

// TestRateLimitProviderFakeInjectable proves the RateLimitProvider contract:
// a custom limiter's Allow gates Create, and Processor.Close invokes the limiter's Close.
func TestRateLimitProviderFakeInjectable(t *testing.T) {
	rl := &fakeRateLimiter{allow: true}
	p := newTestProcessorWithConfig(t, func(c *Config) { c.RateLimiter = rl })

	if _, err := p.Create(&Claims{UserID: "fake"}); err != nil {
		t.Fatalf("Create with allowing fake limiter err = %v", err)
	}

	rl.allow = false
	if _, err := p.Create(&Claims{UserID: "fake"}); !errors.Is(err, ErrRateLimitExceeded) {
		t.Errorf("denying limiter must surface ErrRateLimitExceeded, err = %v", err)
	}

	_ = p.Close()
	if !rl.closed {
		t.Error("Processor.Close must invoke the injected limiter's Close")
	}
}

// TestRateLimitClockInjection pins that both limiter dimensions follow the injected Config.Clock:
// the subject bucket and the global bucket each refill only when the injected clock advances past the window (the former two isomorphic tests merged).
func TestRateLimitClockInjection(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*Config)
		label     string
	}{
		{"subject bucket", func(c *Config) {
			c.EnableRateLimit = true
			c.RateLimitRate = 1
			c.RateLimitWindow = time.Hour
		}, "subject refill"},
		{"global bucket", func(c *Config) {
			c.EnableGlobalRateLimit = true
			c.GlobalRateLimitRate = 1
			c.GlobalRateLimitWindow = time.Hour
		}, "global refill"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := &testClock{t: time.Unix(1_700_000_000, 0)}
			p := newTestProcessorWithConfig(t, func(c *Config) {
				tt.configure(c)
				c.Clock = clock
			})
			defer func() { _ = p.Close() }() // best-effort cleanup

			claims := Claims{UserID: "clocked-" + tt.name}
			if _, err := p.Create(&claims); err != nil {
				t.Fatalf("first Create err = %v", err)
			}
			if _, err := p.Create(&claims); !errors.Is(err, ErrRateLimitExceeded) {
				t.Errorf("second Create must be limited by the %s bucket, err = %v", tt.name, err)
			}
			clock.Advance(time.Hour)
			if _, err := p.Create(&claims); err != nil {
				t.Errorf("%s must follow the injected clock, err = %v", tt.label, err)
			}
		})
	}
}

// TestRateLimiterClosedColdPaths extends the closed-operations coverage to the paths a fresh key takes after Close:
// cold Allow denies without touching the (cleared) shard maps,
// and Reset on a closed limiter is a documented no-op rather than a panic.
func TestRateLimiterClosedColdPaths(t *testing.T) {
	rl := NewRateLimiter(10, time.Second)
	rl.Allow("existing")
	rl.Close()

	if rl.Allow("existing") {
		t.Error("hot path: Allow must deny after Close")
	}
	if rl.Allow("fresh-key") {
		t.Error("cold path: Allow must deny a fresh key after Close")
	}
	if got := totalBuckets(rl); got != 0 {
		t.Errorf("closed limiter must hold no buckets, got %d", got)
	}

	rl.Reset("existing")  // no-op on a closed limiter
	rl.Reset("fresh-key") // must not resurrect a bucket
	if got := totalBuckets(rl); got != 0 {
		t.Errorf("Reset after Close must not resurrect buckets, got %d", got)
	}
}

// BenchmarkRateLimiterConcurrentDistinctKeys measures parallel Allow() cost for distinct keys —
// the cold-insert path under contention, the shape rate-limited multi-tenant traffic actually has.
// This is the benchmark the shard split targets:
// the single-mutex limiter serialized every Allow on one lock,
// the sharded limiter serializes per shard.
func BenchmarkRateLimiterConcurrentDistinctKeys(b *testing.B) {
	rl := NewRateLimiter(1_000_000, time.Minute)
	rl.MaxKeys = 1_000_000
	defer rl.Close()

	var seq atomic.Int64
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			key := fmt.Sprintf("k-%d", seq.Add(1))
			if !rl.Allow(key) {
				b.Fatalf("Allow(%q) denied", key)
			}
		}
	})
}

// BenchmarkRateLimiterConcurrentHotKeys measures parallel Allow() cost when all workers hammer a small shared key set —
// the per-shard mutex contention ceiling for hot traffic.
func BenchmarkRateLimiterConcurrentHotKeys(b *testing.B) {
	rl := NewRateLimiter(1_000_000, time.Minute)
	defer rl.Close()

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			// Denial is legitimate limiter behavior once a bucket's budget is exhausted;
			// this benchmark measures Allow cost, not admission.
			_ = rl.Allow(fmt.Sprintf("shared-%d", i%8))
			i++
		}
	})
}

// TestRateLimiterWindowClampedToMax pins the construction-time window clamp:
// a window above maxRateLimitWindow is clamped to 30 days,
// both bounding the stale-eviction Duration arithmetic (the old int64-nanos form overflowed for windows beyond ~146 years),
// and matching the ceiling Config.Validate enforces for processor-built limiters.
// Observable discriminator:
// after exactly 30 days of elapsed time a clamped window fully refills the bucket,
// while an unclamped 200-year window would refill a sub-token fraction (Allow fails).
func TestRateLimiterWindowClampedToMax(t *testing.T) {
	rl := NewRateLimiter(10, 200*365*24*time.Hour)
	defer rl.Close()
	now := time.Unix(1_700_000_000, 0)
	rl.nowFunc = func() time.Time { return now }

	const key = "clamp-user"
	if !rl.AllowN(key, 10) {
		t.Fatal("initial burst should drain the whole bucket")
	}
	now = now.Add(maxRateLimitWindow + time.Nanosecond)
	if !rl.Allow(key) {
		t.Fatal("window must be clamped to maxRateLimitWindow: full refill expected after 30d")
	}
}

// --- Global rate-limit backstop (the hardening audit's A3 pins) ---

// --- A3: global rate limit ---

func TestGlobalRateLimitBackstopsSubjectRotation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.EnableRateLimit = true
	cfg.RateLimitRate = 5
	cfg.RateLimitWindow = time.Minute
	cfg.EnableGlobalRateLimit = true
	cfg.GlobalRateLimitRate = 8
	cfg.GlobalRateLimitWindow = time.Minute
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	// Distinct subjects keep the per-subject limiter quiet;
	// the global bucket must trip on the 9th operation (rate 8).
	for i := 0; i < 8; i++ {
		claims := &Claims{UserID: "user-" + strconv.Itoa(i), Username: "u"}
		if _, err := p.Create(claims); err != nil {
			t.Fatalf("Create(%d) error = %v, want global budget to cover it", i, err)
		}
	}
	_, err = p.Create(&Claims{UserID: "user-over", Username: "u"})
	if err == nil || !errors.Is(err, ErrRateLimitExceeded) {
		t.Fatalf("Create(9th) error = %v, want ErrRateLimitExceeded from the global bucket", err)
	}
}

func TestGlobalRateLimitDisabledByDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.EnableRateLimit = true
	cfg.RateLimitRate = 3
	cfg.RateLimitWindow = time.Minute
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	// With the global dimension off, distinct subjects are limited only by their own buckets —
	// 20 distinct creates must all pass.
	for i := 0; i < 20; i++ {
		claims := &Claims{UserID: "u-" + strconv.Itoa(i), Username: "u"}
		if _, err := p.Create(claims); err != nil {
			t.Fatalf("Create(%d) error = %v, want success without global limit", i, err)
		}
	}
}

// TestNilRateLimiterNoPanic guards nil-receiver safety on RateLimiter:
// Allow and AllowN deny (fail-closed), Reset and Close are no-ops.
// TestNilRateLimiterNoPanic guards nil-receiver safety on RateLimiter:
// Allow and AllowN deny (fail-closed), Reset and Close are no-ops.
func TestNilRateLimiterNoPanic(t *testing.T) {
	var rl *RateLimiter

	mustNotPanic(t, "Allow", func() {
		if rl.Allow("key") {
			t.Error("Allow on nil limiter: want denial")
		}
	})
	mustNotPanic(t, "AllowN", func() {
		if rl.AllowN("key", 1) {
			t.Error("AllowN on nil limiter: want denial")
		}
	})
	mustNotPanic(t, "Reset", func() { rl.Reset("key") })
	mustNotPanic(t, "Close", func() { rl.Close() })
}
