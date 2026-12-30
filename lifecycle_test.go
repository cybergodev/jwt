package jwt

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Processor concurrency and resource-lifecycle tests.
// RateLimiter concurrency lives in ratelimit_test.go;
// internal store/pool concurrency in internal/.
// This file consolidates the former concurrency_test.go, panic_guard_test.go,
// and the resource-lifecycle (SSP-003) tests.
//
// Lifecycle invariants pinned here (SSP-003):
// the package owns exactly one background goroutine per Processor (the blacklist store's auto-cleanup loop),
// torn down by memoryStore.Close's cleanupWg.Wait before Close returns;
// a Processor dropped without Close is reclaimed by the runtime cleanup hook without leaking that goroutine;
// and both containment barriers (GC-fallback store.Close panics,
// background cleanup clock panics) hold.

// lifecycleConfig builds a config whose Processor owns a blacklist cleanup goroutine (built-in store,
// fast tick so it is observable) plus a rate limiter —
// the union of the former leakTestConfig/lifecycleConfig builders.
func lifecycleConfig() Config {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.EnableRateLimit = true
	cfg.Blacklist = DefaultBlacklistConfig()
	cfg.Blacklist.CleanupInterval = 5 * time.Millisecond
	return cfg
}

// goroutinesSettled polls until the goroutine count returns to baseline+tolerance (tolerating scheduler lag in NumGoroutine's visibility,
// and transient test-framework goroutines); reports false when it never settles.
func goroutinesSettled(baseline, tolerance int) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline+tolerance {
			return true
		}
		runtime.Gosched()
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// TestProcessorConcurrentCreateValidate drives concurrent Create/Validate pairs with rich claims (permissions,
// scopes, extra map), which also exercises the pooled Claims reset path under contention.
func TestProcessorConcurrentCreateValidate(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	const numGoroutines = 100
	const numOperations = 50

	var wg sync.WaitGroup
	var errorCount atomic.Int64

	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				claims := Claims{
					UserID:      fmt.Sprintf("g%d_op%d", id, j),
					Username:    fmt.Sprintf("user_g%d_op%d", id, j),
					Role:        "user",
					Permissions: []string{"read", "write"},
					Scopes:      []string{"api", "admin"},
					Extra: map[string]any{
						"department": "engineering",
						"level":      fmt.Sprintf("%d", id%10),
					},
				}

				token, err := processor.Create(&claims)
				if err != nil {
					errorCount.Add(1)
					continue
				}

				validated, err := processor.Parse(token)
				if err != nil {
					errorCount.Add(1)
					continue
				}

				if validated.UserID != claims.UserID || validated.Extra == nil {
					errorCount.Add(1)
					continue
				}
			}
		}(i)
	}

	wg.Wait()

	if errorCount.Load() > 0 {
		t.Errorf("Concurrent operations had %d errors out of %d operations",
			errorCount.Load(), numGoroutines*numOperations)
	}
}

// TestProcessorAllMethodsVsClose hammers every public Processor method against a concurrent Close and a concurrent second Close.
// Contract under test: no panic and no data race under -race;
// every returned error is ErrProcessorClosed (the close won) or one of the method's documented outcomes (the operation won);
// and exactly one of the two racing Close calls succeeds (CAS).
// This is the authoritative close-race test;
// the weaker exactly-one-winner variant was removed as a strict subset of the CAS assertion here.
func TestProcessorAllMethodsVsClose(t *testing.T) {
	const iterations = 30

	for iter := range iterations {
		cfg := DefaultConfig()
		cfg.SecretKey = testSecretKey
		cfg.Blacklist = DefaultBlacklistConfig()
		cfg.RotateRefreshTokens = true
		processor, err := New(cfg)
		if err != nil {
			t.Fatalf("Failed to create processor: %v", err)
		}

		// Pre-mint every input the methods need, so outcomes depend only on the close race,
		// never on token availability.
		basic := &Claims{UserID: "stress", Username: "stress"}
		custom := &TestCustomClaims{UserID: "stress", Email: "stress@example.com"}
		access, err := processor.Create(basic)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		refresh, err := processor.CreateRefresh(basic)
		if err != nil {
			t.Fatalf("CreateRefresh: %v", err)
		}
		accessCustom, err := processor.Create(custom)
		if err != nil {
			t.Fatalf("Create (custom): %v", err)
		}
		refreshCustom, err := processor.CreateRefresh(custom)
		if err != nil {
			t.Fatalf("CreateRefresh (custom): %v", err)
		}

		// allowed verifies an operation error is a documented outcome. Besides ErrProcessorClosed,
		// Refresh may see ErrTokenRevoked:
		// rotation blacklists the refresh token after the first racing Refresh wins.
		allowed := func(method string, err error) {
			switch {
			case err == nil, errors.Is(err, ErrProcessorClosed), errors.Is(err, ErrTokenRevoked):
			default:
				t.Errorf("%s: unexpected error: %v", method, err)
			}
		}

		var wg sync.WaitGroup
		start := make(chan struct{})
		run := func(op func()) {
			wg.Go(func() {
				<-start
				op()
			})
		}

		for range 4 {
			run(func() {
				_, err := processor.Create(basic)
				allowed("Create", err)
			})
			run(func() {
				_, err := processor.CreateRefresh(basic)
				allowed("CreateRefresh", err)
			})
			run(func() {
				_, err := processor.Parse(access)
				allowed("Parse", err)
			})
			run(func() {
				_, err := processor.ParseInto(accessCustom, &TestCustomClaims{})
				allowed("ParseInto", err)
			})
			run(func() {
				_, err := processor.Refresh(refresh)
				allowed("Refresh", err)
			})
			run(func() {
				_, err := processor.RefreshInto(refreshCustom, &TestCustomClaims{})
				allowed("RefreshInto", err)
			})
			run(func() {
				err := processor.Revoke(refresh)
				allowed("Revoke", err)
			})
			run(func() {
				_, err := processor.IsRevoked(refresh)
				allowed("IsRevoked", err)
			})
			run(func() {
				var out Claims
				err := processor.ParseUnverified(access, &out)
				allowed("ParseUnverified", err)
			})
		}

		// Two racing Closes: the atomic.Bool CAS must let exactly one win.
		closeErrs := make(chan error, 2)
		for range 2 {
			wg.Go(func() {
				<-start
				closeErrs <- processor.Close()
			})
		}

		close(start)
		wg.Wait()
		close(closeErrs)

		nilCloses := 0
		for err := range closeErrs {
			switch {
			case err == nil:
				nilCloses++
			case errors.Is(err, ErrProcessorClosed):
			default:
				t.Fatalf("Close returned undocumented error in iteration %d: %v", iter, err)
			}
		}
		if nilCloses != 1 {
			t.Fatalf("iteration %d: exactly one racing Close must win the CAS, got %d", iter, nilCloses)
		}
	}
}

// TestProcessorConcurrentIsRevokedRevokeValidate drives the blacklist read path (IsRevoked,
// Validate) against concurrent writes (Revoke) on a shared token,
// asserting the eventual-consistency contract: once Revoke reports success,
// every subsequent IsRevoked/Validate must observe the revocation.
// This is the authoritative concurrent-revoke test;
// the plain per-token variant was removed as the same scenario without the consistency assertions.
func TestProcessorConcurrentIsRevokedRevokeValidate(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist = DefaultBlacklistConfig()
	processor, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	const numTokens = 40
	tokens := make([]string, numTokens)
	for i := range numTokens {
		token, err := processor.Create(&Claims{UserID: fmt.Sprintf("rr-%d", i)})
		if err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
		tokens[i] = token
	}

	var wg sync.WaitGroup
	for i := range numTokens {
		wg.Add(3)
		go func(token string) {
			defer wg.Done()
			if err := processor.Revoke(token); err != nil {
				t.Errorf("Revoke: %v", err)
			}
		}(tokens[i])
		go func(token string) {
			defer wg.Done()
			if _, err := processor.IsRevoked(token); err != nil {
				t.Errorf("IsRevoked: %v", err)
			}
		}(tokens[i])
		go func(token string) {
			defer wg.Done()
			if _, err := processor.Parse(token); err != nil && !errors.Is(err, ErrTokenRevoked) {
				t.Errorf("Parse: %v", err)
			}
		}(tokens[i])
	}
	wg.Wait()

	// After all revocations complete, every token must be observed revoked.
	for i, token := range tokens {
		revoked, err := processor.IsRevoked(token)
		if err != nil {
			t.Fatalf("IsRevoked %d after revoke: %v", i, err)
		}
		if !revoked {
			t.Errorf("token %d must be revoked after successful Revoke", i)
		}
	}
}

// --- Goroutine lifecycle ---

// quiesceGoroutines forces pending GC-time reclamation to complete before the caller captures its baseline:
// earlier tests may have dropped Processors whose AddCleanup reclamation is still pending, and under -shuffle
// this test can precede them — a reclaim firing inside the caller's measurement window exits one of those
// goroutines and skews the deltas the assertions here are built on (observed: 29 counted vs the expected 32).
// Each round runs two GC cycles (one frees the object, the next runs its cleanups);
// the loop stops once the count is stable across two consecutive rounds, or after 10 rounds.
func quiesceGoroutines() {
	prev := runtime.NumGoroutine()
	for range 10 {
		runtime.GC()
		runtime.GC()
		runtime.Gosched()
		time.Sleep(20 * time.Millisecond)
		cur := runtime.NumGoroutine()
		if cur == prev {
			return
		}
		prev = cur
	}
}

// TestCloseReleasesBlacklistGoroutines pins the goroutine lifecycle:
// each Processor's blacklist cleanup goroutine is gone once Close returns (Close waits on the store's WaitGroup,
// so the release is synchronous).
func TestCloseReleasesBlacklistGoroutines(t *testing.T) {
	// Background noise from the test harness itself;
	// a leak of n processors must exceed any plausible harness jitter.
	const goroutineTolerance = 2

	quiesceGoroutines()
	before := runtime.NumGoroutine()
	const n = 32
	ps := make([]*Processor, 0, n)
	for range n {
		p, err := New(lifecycleConfig())
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, p)
	}
	// The tolerance absorbs residual reclaim jitter if quiesceGoroutines hits its round cap;
	// a real regression (cleanup goroutines not started) loses all n and still fails by a wide margin.
	if got := runtime.NumGoroutine() - before; got < n-goroutineTolerance {
		t.Fatalf("expected >=%d cleanup goroutines, got %d", n-goroutineTolerance, got)
	}

	for _, p := range ps {
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if !goroutinesSettled(before, goroutineTolerance) {
		t.Fatalf("goroutine leak after Close: %d extra", runtime.NumGoroutine()-before)
	}
}

// TestNewFailureStartsNoGoroutine pins the ordering guarantee inside New:
// validation fails before createManager,
// so a rejected config leaves no store and no cleanup goroutine behind.
func TestNewFailureStartsNoGoroutine(t *testing.T) {
	// A real leak would add one goroutine per rejected New (16 here),
	// far above the harness jitter this tolerance absorbs.
	const goroutineTolerance = 2

	before := runtime.NumGoroutine()
	bad := lifecycleConfig()
	bad.SecretKey = "short"
	for range 16 {
		if _, err := New(bad); err == nil {
			t.Fatal("expected validation failure")
		}
	}
	if !goroutinesSettled(before, goroutineTolerance) {
		t.Fatalf("New failure leaked goroutines: %d extra", runtime.NumGoroutine()-before)
	}
}

// TestDroppedProcessorGoroutineReclaimed pins the GC last-resort reclamation (runtime.AddCleanup):
// a Processor dropped without Close must not leak the store's cleanup goroutine.
// Explicit Close semantics live above;
// this is the dropped-reference path documented as fixed in v1.3.0.
func TestDroppedProcessorGoroutineReclaimed(t *testing.T) {
	const goroutineTolerance = 2
	const n = 16

	before := runtime.NumGoroutine()
	for range n {
		p, err := New(lifecycleConfig())
		if err != nil {
			t.Fatal(err)
		}
		_ = p // dropped without Close — the cleanup hook must reclaim it
	}

	// AddCleanup runs on GC of the Processor object;
	// a couple of cycles plus a settle window absorbs scheduler and finalizer-queue latency.
	for range 20 {
		runtime.GC()
		runtime.GC() // one cycle frees the object, the next runs cleanups
		if runtime.NumGoroutine()-before <= goroutineTolerance {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	if leaked := runtime.NumGoroutine() - before; leaked > goroutineTolerance {
		t.Fatalf("dropped processors leaked %d cleanup goroutines (GC reclamation missing)", leaked)
	}
}

// TestCleanupGoroutineExitsOnClose pins the explicit teardown path: after Close returns,
// the store's auto-cleanup goroutine and ticker are gone.
// memoryStore.Close blocks on cleanupWg.Wait before returning,
// so the goroutine has already exited — the poll only tolerates count-visibility lag.
func TestCleanupGoroutineExitsOnClose(t *testing.T) {
	baseline := runtime.NumGoroutine()

	p, err := New(lifecycleConfig())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if !goroutinesSettled(baseline, 0) {
		t.Fatalf("cleanup goroutine leaked after Close: %d goroutines, baseline %d",
			runtime.NumGoroutine(), baseline)
	}
}

// TestProcessorLifecycleGoroutinesBounded pins the per-Processor resource budget across repeated construct-use-close cycles:
// goroutines must return to the baseline after every cycle,
// so a regression that spawns one goroutine (or ticker loop) per Processor without stopping it in Close accumulates visibly instead of passing.
func TestProcessorLifecycleGoroutinesBounded(t *testing.T) {
	// Warm-up cycle: one-time lazy runtime state (pools' first allocation,
	// testing framework goroutines) lands in the baseline, not the delta.
	warm, err := New(lifecycleConfig())
	if err != nil {
		t.Fatalf("warm-up New: %v", err)
	}
	if _, err := warm.Create(&Claims{UserID: "warm"}); err != nil {
		t.Fatalf("warm-up Create: %v", err)
	}
	if err := warm.Close(); err != nil {
		t.Fatalf("warm-up Close: %v", err)
	}
	if !goroutinesSettled(runtime.NumGoroutine(), 0) {
		t.Fatal("goroutine count did not settle after warm-up cycle")
	}

	baseline := runtime.NumGoroutine()

	for i := range 25 {
		p, err := New(lifecycleConfig())
		if err != nil {
			t.Fatalf("cycle %d: New: %v", i, err)
		}
		token, err := p.Create(&Claims{UserID: "cycle"})
		if err != nil {
			t.Fatalf("cycle %d: Create: %v", i, err)
		}
		if _, err := p.Parse(token); err != nil {
			t.Fatalf("cycle %d: Parse: %v", i, err)
		}
		if err := p.Close(); err != nil {
			t.Fatalf("cycle %d: Close: %v", i, err)
		}
		if !goroutinesSettled(baseline, 0) {
			t.Fatalf("cycle %d: goroutines did not return to baseline: %d > %d — a per-Processor goroutine is not being stopped by Close",
				i, runtime.NumGoroutine(), baseline)
		}
	}
}

// --- GC containment (moved from panic_guard_test.go) ---

// gcPanicStore is a BlacklistStore whose Close panics — the sharp edge of the GC fallback:
// Processor's last-resort reclamation invokes store.Close on a runtime goroutine where no caller-side recover can catch a panic.
type gcPanicStore struct {
	closeCalls atomic.Int32
}

func (s *gcPanicStore) Add(_ string, _ time.Time) error { return nil }
func (s *gcPanicStore) Contains(_ string) (bool, error) { return false, nil }
func (s *gcPanicStore) Close() error {
	s.closeCalls.Add(1)
	panic("gcPanicStore.Close")
}

// TestGCFallbackStoreClosePanicContained pins the GC fallback's containment:
// dropping a Processor backed by a custom store that panics in Close must not crash the process when the runtime reclamation goroutine fires.
// A containment regression fails the whole run with a runtime panic, not a t.Error.
func TestGCFallbackStoreClosePanicContained(t *testing.T) {
	store := &gcPanicStore{}
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist = DefaultBlacklistConfig()
	cfg.Blacklist.Store = store

	reclaimed := make(chan struct{})
	func() {
		p, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		// Sibling probe cleanup on the same object: when it fires,
		// p has been reclaimed and the manager close (store.Close) has run or is running.
		runtime.AddCleanup(p, func(ch chan struct{}) { close(ch) }, reclaimed)
	}() // p unreachable when the closure returns

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-reclaimed:
			// The manager close may run just after the probe; poll briefly.
			inner := time.Now().Add(2 * time.Second)
			for time.Now().Before(inner) {
				if store.closeCalls.Load() >= 1 {
					return
				}
				time.Sleep(time.Millisecond)
			}
			t.Fatalf("store.Close not invoked after reclamation: %d calls", store.closeCalls.Load())
		default:
		}
		runtime.GC()
		time.Sleep(time.Millisecond)
	}
	t.Fatal("processor was never reclaimed; GC fallback never ran")
}

// TestDroppedProcessorWithEvictionCallbackReclaimed pins the complement of the OnActiveEviction
// capture warning: a callback that captures nothing (the documented contract — count-only here)
// must not keep a dropped Processor alive, so the GC last-resort reclamation still fires and the
// store's cleanup goroutine is released.
func TestDroppedProcessorWithEvictionCallbackReclaimed(t *testing.T) {
	var callbacks atomic.Int32
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist = DefaultBlacklistConfig()
	cfg.Blacklist.CleanupInterval = 5 * time.Millisecond
	// Built before the Processor exists, so it cannot capture one even accidentally.
	cfg.Blacklist.OnActiveEviction = func(string, time.Time) { callbacks.Add(1) }

	reclaimed := make(chan struct{})
	func() {
		p, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_ = p // dropped without Close — the cleanup hook must still reclaim it
		runtime.AddCleanup(p, func(ch chan struct{}) { close(ch) }, reclaimed)
	}()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-reclaimed:
			return
		default:
		}
		runtime.GC()
		time.Sleep(time.Millisecond)
	}
	t.Fatal("processor with a non-capturing eviction callback was never reclaimed; GC fallback defeated")
}

// cleanupPanicClock panics after a fixed number of calls:
// the foreground test budget stays well below the threshold while the store's background cleanup ticks accumulate calls and trip it —
// placing the panic on the cleanup goroutine, which no caller-side recover can reach.
type cleanupPanicClock struct {
	calls  atomic.Int32
	panics atomic.Int32
}

func (c *cleanupPanicClock) Now() time.Time {
	if c.calls.Add(1) > 500 {
		c.panics.Add(1)
		panic("cleanupPanicClock.Now")
	}
	return time.Now()
}

// TestAutoCleanupClockPanicContained pins the store cleanup goroutine's containment:
// a panicking user-injected clock must not crash the process from the background tick,
// and the processor must keep serving requests and close cleanly afterward.
// A containment regression fails the run with a runtime panic, not a t.Error.
func TestAutoCleanupClockPanicContained(t *testing.T) {
	clock := &cleanupPanicClock{}
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Clock = clock
	cfg.Blacklist = DefaultBlacklistConfig()
	cfg.Blacklist.CleanupInterval = 5 * time.Millisecond

	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup; no-op after the explicit Close below

	// Burn a small slice of the foreground clock budget;
	// every later foreground call must stay under the panic threshold.
	token, err := p.Create(&Claims{UserID: "gc-clock"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Wait for a background tick to trip the clock (500-call threshold, one call per 5ms tick —
	// tripped well inside the deadline).
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if clock.panics.Load() >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if clock.panics.Load() == 0 {
		t.Fatal("cleanup goroutine never tripped the panicking clock; auto-cleanup did not run")
	}

	// The goroutine survived the panic: foreground service still works.
	// IsRevoked on a non-blacklisted ID avoids the clock entirely (the parse needs none and Contains reads it only for existing entries),
	// unlike Create, whose clock budget the background ticks have consumed by now.
	revoked, err := p.IsRevoked(token)
	if err != nil {
		t.Errorf("IsRevoked after contained panic: %v", err)
	}
	if revoked {
		t.Error("IsRevoked: fresh token reported revoked")
	}

	if err := p.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// panickyClaims is a CustomClaims whose Validate panics — user code, outside the library's control.
type panickyClaims struct {
	TestCustomClaims
}

func (c *panickyClaims) Validate() error {
	panic("boom from Validate")
}

// TestParseIntoResetsOnPanic pins the reset contract on the panic path:
// Validate runs after decoding, so token data is already in the caller's struct when it panics,
// and err is still nil during unwinding, so the error-guarded reset alone would skip it.
// The struct must be zeroed BEFORE the panic propagates; the panic itself is re-thrown unchanged.
func TestParseIntoResetsOnPanic(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // Close after the re-panic would not run; the recover lives in the inner closure

	tok, err := p.Create(&TestCustomClaims{UserID: "u1", Email: "u1@example.com"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	claims := &panickyClaims{TestCustomClaims{UserID: "caller-state", Email: "caller@example.com"}}
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Error("Validate panic did not propagate out of ParseInto")
			}
		}()
		// The panic is the tested outcome; the error return never materializes.
		_, _ = p.ParseInto(tok, claims)
	}()

	if claims.UserID != "" || claims.Email != "" || claims.IsAdmin {
		t.Errorf("claims not reset after panicking Validate: UserID=%q Email=%q IsAdmin=%v", claims.UserID, claims.Email, claims.IsAdmin)
	}
}
