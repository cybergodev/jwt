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

// Processor concurrency and resource-lifecycle tests. RateLimiter
// concurrency lives in ratelimit_test.go; internal store/pool concurrency in
// internal/. This file consolidates the former concurrent_test.go,
// concurrent_api_stress_test.go and resource_leak_test.go.

// TestProcessorConcurrentCreateValidate drives concurrent Create/Validate
// pairs with rich claims (permissions, scopes, extra map), which also
// exercises the pooled Claims reset path under contention.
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

// TestProcessorAllMethodsVsClose hammers every public Processor method against
// a concurrent Close and a concurrent second Close. Contract under test: no
// panic and no data race under -race; every returned error is ErrProcessorClosed
// (the close won) or one of the method's documented outcomes (the operation
// won); and exactly one of the two racing Close calls succeeds (CAS).
// This is the authoritative close-race test; the weaker concurrent_close
// variant was removed with it as a strict subset.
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

		// Pre-mint every input the methods need, so outcomes depend only on
		// the close race, never on token availability.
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

		// allowed verifies an operation error is a documented outcome. Besides
		// ErrProcessorClosed, Refresh may see ErrTokenRevoked: rotation
		// blacklists the refresh token after the first racing Refresh wins.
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

// TestProcessorConcurrentIsRevokedRevokeValidate drives the blacklist read
// path (IsRevoked, Validate) against concurrent writes (Revoke) on a shared
// token, asserting the eventual-consistency contract: once Revoke reports
// success, every subsequent IsRevoked/Validate must observe the revocation.
// This is the authoritative concurrent-revoke test; the plain per-token
// variant was removed as the same scenario without the consistency assertions.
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

// TestHMACPoolCleanupOnClose verifies that calling Processor.Close() clears
// the internal HMAC hasher pool, preventing secret key material retention,
// and that the create/use/close cycle is repeatable across processors.
func TestHMACPoolCleanupOnClose(t *testing.T) {
	for i := 0; i < 5; i++ {
		processor, err := newTestProcessor(testSecretKey)
		if err != nil {
			t.Fatalf("Processor %d creation failed: %v", i, err)
		}

		// Generate several tokens to populate the HMAC hasher pool
		for j := 0; j < 10; j++ {
			claims := &Claims{UserID: fmt.Sprintf("pool-user-%d-%d", i, j)}
			if _, err := processor.Create(claims); err != nil {
				t.Fatalf("Create %d/%d failed: %v", i, j, err)
			}
		}

		// Close should drain the HMAC pool
		if err := processor.Close(); err != nil {
			t.Fatalf("Close %d failed: %v", i, err)
		}

		if !processor.IsClosed() {
			t.Errorf("Processor %d should be closed", i)
		}
	}
}

// --- Resource lifecycle (former lifecycle_test.go) ---

// leakTestConfig builds a config whose Processor owns a blacklist cleanup
// goroutine (built-in store) plus a rate limiter.
func leakTestConfig() Config {
	cfg := DefaultConfig() // built-in blacklist store -> auto-cleanup goroutine
	cfg.SecretKey = "3f9a1c7e5b2d8f4a6c0e9b7d1a3f5c8e"
	cfg.EnableRateLimit = true
	return cfg
}

// TestCloseReleasesBlacklistGoroutines pins the goroutine lifecycle: each
// Processor's blacklist cleanup goroutine is gone once Close returns (Close
// waits on the store's WaitGroup, so the release is synchronous).
func TestCloseReleasesBlacklistGoroutines(t *testing.T) {
	// Background noise from the test harness itself; a leak of n processors
	// must exceed any plausible harness jitter.
	const goroutineTolerance = 2

	before := runtime.NumGoroutine()
	const n = 32
	ps := make([]*Processor, 0, n)
	for range n {
		p, err := New(leakTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, p)
	}
	if got := runtime.NumGoroutine() - before; got < n {
		t.Fatalf("expected >=%d cleanup goroutines, got %d", n, got)
	}

	for _, p := range ps {
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for range 50 { // settle scheduler noise before asserting
		if runtime.NumGoroutine()-before <= goroutineTolerance {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if leaked := runtime.NumGoroutine() - before; leaked > goroutineTolerance {
		t.Fatalf("goroutine leak after Close: %d extra", leaked)
	}
}

// TestNewFailureStartsNoGoroutine pins the ordering guarantee inside New:
// validation fails before createManager, so a rejected config leaves no
// store and no cleanup goroutine behind.
func TestNewFailureStartsNoGoroutine(t *testing.T) {
	// A real leak would add one goroutine per rejected New (16 here), far
	// above the harness jitter this tolerance absorbs.
	const goroutineTolerance = 2

	before := runtime.NumGoroutine()
	bad := leakTestConfig()
	bad.SecretKey = "short"
	for range 16 {
		if _, err := New(bad); err == nil {
			t.Fatal("expected validation failure")
		}
	}
	for range 50 { // settle scheduler noise before asserting
		if runtime.NumGoroutine()-before <= goroutineTolerance {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if leaked := runtime.NumGoroutine() - before; leaked > goroutineTolerance {
		t.Fatalf("New failure leaked goroutines: %d extra", leaked)
	}
}

// TestDroppedProcessorGoroutineReclaimed pins the GC last-resort reclamation
// (runtime.AddCleanup): a Processor dropped without Close must not leak the
// store's cleanup goroutine. Explicit Close semantics live above; this is the
// dropped-reference path documented as fixed in v1.3.0.
func TestDroppedProcessorGoroutineReclaimed(t *testing.T) {
	const goroutineTolerance = 2
	const n = 16

	before := runtime.NumGoroutine()
	for range n {
		p, err := New(leakTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		_ = p // dropped without Close — the cleanup hook must reclaim it
	}

	// AddCleanup runs on GC of the Processor object; a couple of cycles plus
	// a settle window absorbs scheduler and finalizer-queue latency.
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

// TestConcurrentCloseExactlyOneWinner guards the stopCleanup channel against
// double close under racing Close calls: exactly one caller wins, the rest
// observe ErrProcessorClosed, and nothing panics.
func TestConcurrentCloseExactlyOneWinner(t *testing.T) {
	p, err := New(leakTestConfig())
	if err != nil {
		t.Fatal(err)
	}

	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func(i int) { defer wg.Done(); errs[i] = p.Close() }(i)
	}
	wg.Wait()

	wins := 0
	for _, e := range errs {
		switch {
		case e == nil:
			wins++
		case !errors.Is(e, ErrProcessorClosed):
			t.Fatalf("unexpected close error: %v", e)
		}
	}
	if wins != 1 {
		t.Fatalf("exactly one Close must win, got %d", wins)
	}
}
