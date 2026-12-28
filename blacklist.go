package jwt

import (
	"fmt"
	"time"

	"github.com/cybergodev/jwt/internal"
)

// BlacklistStore defines the interface for token blacklist storage backends.
// Implementations must be safe for concurrent use by multiple goroutines.
//
// Example implementation:
//
//	type RedisStore struct {
//	    client *redis.Client
//	}
//
//	func (s *RedisStore) Add(tokenID string, expiresAt time.Time) error {
//	    return s.client.Set(context.Background(),
//	        "blacklist:"+tokenID, "1", time.Until(expiresAt)).Err()
//	}
type BlacklistStore interface {
	// Add adds a token ID to the blacklist with the given expiration time.
	Add(tokenID string, expiresAt time.Time) error

	// Contains checks if a token ID exists in the blacklist and has not expired.
	// Returns false if the token is not blacklisted or has expired.
	Contains(tokenID string) (bool, error)

	// Close releases any resources used by the store.
	// After Close is called, all other methods should return errors.
	Close() error
}

// BlacklistConfig configures the token blacklist behavior.
type BlacklistConfig struct {
	// CleanupInterval specifies how often expired tokens are removed.
	// Only used when EnableAutoCleanup is true and Store is nil.
	CleanupInterval time.Duration

	// MaxSize is the maximum number of tokens in the in-memory store.
	// Only used when Store is nil. When the store saturates, expired entries
	// are removed first; if it is still full, the entries with the earliest
	// expiry are evicted — which may drop still-active revocations (fail-open
	// under saturation). Size the store for peak revocation volume, or supply
	// a custom Store to control the policy.
	MaxSize int

	// EnableAutoCleanup enables automatic removal of expired tokens.
	// Only used when Store is nil. For the built-in store, auto-cleanup is
	// always enabled regardless of this value to prevent unbounded memory growth.
	// This field only takes effect when using a custom BlacklistStore.
	EnableAutoCleanup bool

	// Store is an optional custom blacklist storage backend.
	// If provided, CleanupInterval, MaxSize, and EnableAutoCleanup are ignored.
	// The store must implement the BlacklistStore interface.
	// Ownership note: Processor.Close closes this store; do not share one
	// store instance across processors that may outlive each other.
	Store BlacklistStore

	// OnActiveEviction, when non-nil and the built-in in-memory store is used,
	// is invoked once for every blacklisted token evicted while its revocation
	// was still active (expiry in the future) — the store's fail-open moment
	// when MaxSize is saturated (see MaxSize; still-active revocations may be
	// dropped to make room). Expired-entry cleanup does NOT invoke it. Calls
	// happen synchronously after the eviction batch, outside the store lock,
	// so the callback may re-enter the store; keep it fast and non-blocking
	// (log/metric/alert). Ignored when Store is set — custom stores own their
	// eviction policy.
	OnActiveEviction func(tokenID string, expiresAt time.Time)

	// clock is set internally from Config.Clock to maintain testability.
	// When nil, time.Now is used (default behavior).
	clock func() time.Time
}

// DefaultBlacklistConfig returns a BlacklistConfig with sensible defaults.
func DefaultBlacklistConfig() BlacklistConfig {
	return BlacklistConfig{
		CleanupInterval:   5 * time.Minute,
		MaxSize:           100000,
		EnableAutoCleanup: true,
	}
}

// validate validates the blacklist configuration: MaxSize and CleanupInterval
// must be positive when the built-in in-memory store is used.
func (c *BlacklistConfig) validate() error {
	// Skip validation if custom store is provided
	if c.Store != nil {
		return nil
	}
	if c.MaxSize <= 0 {
		return fmt.Errorf("blacklist max size must be positive")
	}
	if c.CleanupInterval <= 0 {
		return fmt.Errorf("blacklist cleanup interval must be positive")
	}
	return nil
}

// BlacklistStats is a point-in-time snapshot of the built-in blacklist
// store's saturation state, reported by Processor.BlacklistStats. It is the
// polling counterpart of BlacklistConfig.OnActiveEviction: the callback
// pushes each fail-open event as it happens, the snapshot lets callers check
// capacity and cumulative damage on their own schedule.
type BlacklistStats struct {
	// Size is the current number of entries in the store.
	Size int
	// MaxSize is the configured store capacity. Size approaching MaxSize
	// means the next saturation will evict still-active revocations.
	MaxSize int
	// ActiveEvictions is the cumulative count of revocations dropped while
	// still active (expiry in the future) — the same events OnActiveEviction
	// reports, counted even when no callback is configured.
	ActiveEvictions int64
}

// createManager creates a Manager with the appropriate store based on the configuration.
func (c *BlacklistConfig) createManager() *internal.Manager {
	if c.Store != nil {
		return internal.NewManagerWithClock(c.Store, c.clock)
	}
	store := internal.NewMemoryStore(
		c.MaxSize,
		c.CleanupInterval,
		c.EnableAutoCleanup,
		c.clock,
		c.OnActiveEviction,
	)
	return internal.NewManagerWithClock(store, c.clock)
}
