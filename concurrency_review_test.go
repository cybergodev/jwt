package jwt

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// SSP-002 concurrency-safety review regression tests.
// These pin the three combinations the pre-existing concurrency suite did not cover:
// a recovered panic from user code inside Close (lock must be released),
// the global+subject dual-limiter path under parallel traffic,
// and parallel asymmetric sign/verify (rsa/ecdsa hasher and signature pools).

// panicCloseStore is a BlacklistStore whose Close panics —
// the documented propagation policy for custom store user code (Processor.Close's doc).
type panicCloseStore struct{ closed atomic.Bool }

func (s *panicCloseStore) Add(string, time.Time) error   { return nil }
func (s *panicCloseStore) Contains(string) (bool, error) { return false, nil }
func (s *panicCloseStore) Close() error                  { s.closed.Store(true); panic("store close panic") }

// TestClosePanicReleasesLock pins the Close lock-release invariant:
// a panic from user-injected store code (or a custom RateLimitProvider) must not strand the
// processor's write lock. The panic itself still propagates to the caller (documented);
// afterwards every method must report ErrProcessorClosed instead of deadlocking in beginOp's
// read lock behind an abandoned writer.
func TestClosePanicReleasesLock(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist = DefaultBlacklistConfig()
	cfg.Blacklist.Store = &panicCloseStore{}

	processor, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}

	func() {
		// The panic propagates per the documented user-code policy; contain it here.
		defer func() { _ = recover() }()
		_ = processor.Close()
	}()

	if !processor.IsClosed() {
		t.Fatal("processor should report closed after Close")
	}

	// Any later operation must return ErrProcessorClosed promptly, not block forever
	// on the read lock. Two seconds is far past any legitimate scheduling delay.
	done := make(chan error, 1)
	go func() {
		_, err := processor.Parse("arbitrary")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrProcessorClosed) {
			t.Fatalf("expected ErrProcessorClosed after recovered Close panic, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("operation deadlocked after a recovered Close panic: Close did not release the write lock")
	}
}

// TestConcurrentGlobalAndSubjectRateLimit exercises both limiter dimensions in parallel
// (global bucket first, then per-subject), the exact path EnableGlobalRateLimit enables.
// Contract: no panic, no data race under -race; every rejection is ErrRateLimitExceeded.
func TestConcurrentGlobalAndSubjectRateLimit(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.EnableRateLimit = true
	cfg.RateLimitRate = 100000 // subject dimension effectively unlimited: this pins the global path
	cfg.EnableGlobalRateLimit = true
	cfg.GlobalRateLimitRate = 1000000
	cfg.GlobalRateLimitWindow = time.Minute

	processor, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }()

	const numGoroutines = 32
	const numOperations = 100

	var wg sync.WaitGroup
	var rejected atomic.Int64

	wg.Add(numGoroutines)
	for i := range numGoroutines {
		go func(id int) {
			defer wg.Done()
			for range numOperations {
				claims := &Claims{UserID: "user", Username: "dual-limiter"}
				if _, err := processor.Create(claims); err != nil {
					if errors.Is(err, ErrRateLimitExceeded) {
						rejected.Add(1)
						continue
					}
					t.Errorf("unexpected create error: %v", err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

// TestConcurrentAsymmetricSignVerify drives parallel RS256 and ES256 round trips,
// covering the RSA/ECDSA hasher pools, the ECDSA signature pool and the pooled big.Int
// verification path under contention (the symmetric pools were already covered in internal/).
func TestConcurrentAsymmetricSignVerify(t *testing.T) {
	for _, method := range []SigningMethod{SigningMethodRS256, SigningMethodES256} {
		t.Run(string(method), func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.SigningMethod = method
			cfg.SigningKey, cfg.VerificationKey = asymKeyFor(t, method)

			processor, err := New(cfg)
			if err != nil {
				t.Fatalf("Failed to create processor: %v", err)
			}
			defer func() { _ = processor.Close() }()

			const numGoroutines = 16
			const numOperations = 20

			var wg sync.WaitGroup
			var errorsCount atomic.Int64

			wg.Add(numGoroutines)
			for i := range numGoroutines {
				go func(id int) {
					defer wg.Done()
					for range numOperations {
						claims := &Claims{UserID: "asym", Username: "concurrent"}
						token, err := processor.Create(claims)
						if err != nil {
							errorsCount.Add(1)
							continue
						}
						if _, err := processor.Parse(token); err != nil {
							errorsCount.Add(1)
						}
					}
				}(i)
			}
			wg.Wait()

			if n := errorsCount.Load(); n > 0 {
				t.Errorf("%d/%d operations errored", n, numGoroutines*numOperations)
			}
		})
	}
}
