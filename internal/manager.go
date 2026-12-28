package internal

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// DefaultBlacklistTTL is the default time-to-live for blacklisted tokens
// when the token does not have an expiration time.
const DefaultBlacklistTTL = 7 * 24 * time.Hour

// MaxBlacklistTTL caps the maximum blacklist entry TTL to prevent
// untrusted exp values from crafted tokens causing DoS.
const MaxBlacklistTTL = 30 * 24 * time.Hour

// ErrBlacklistTTLCapped indicates that a token was blacklisted, but the
// entry's TTL is capped below the token's remaining validity (exp beyond
// MaxBlacklistTTL, or no exp at all): the entry expires while the token is
// still valid, and the token becomes acceptable again afterwards. The entry
// itself is always written; callers detect the partial coverage with
// errors.Is (exposed publicly as jwt.ErrBlacklistTTLCapped).
var ErrBlacklistTTLCapped = errors.New("blacklist entry ttl capped; token outlives its revocation")

// storeOps defines the storage operations Manager needs from a blacklist
// store; it is the internal mirror of the public jwt.BlacklistStore
// interface. Cleanup is deliberately absent: Manager never triggers it —
// the built-in memoryStore schedules its own, and custom stores own their
// lifecycle via Close.
type storeOps interface {
	Add(tokenID string, expiresAt time.Time) error
	Contains(tokenID string) (bool, error)
	Close() error
}

// Manager handles token blacklist operations.
type Manager struct {
	store   storeOps
	nowFunc func() time.Time
	// closeOnce/closeErr make Close idempotent: the Processor's GC fallback
	// may close after an explicit Close, and the BlacklistStore contract does
	// not promise that a custom implementation's Close is safe to call twice.
	closeOnce sync.Once
	closeErr  error
}

// NewManagerWithClock creates a new Manager with the given store and clock function.
// If nowFunc is nil, time.Now is used.
func NewManagerWithClock(s storeOps, nowFunc func() time.Time) *Manager {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Manager{store: s, nowFunc: nowFunc}
}

func (m *Manager) blacklistToken(tokenID string, expiresAt time.Time) error {
	if tokenID == "" {
		return fmt.Errorf("token ID cannot be empty")
	}
	return m.store.Add(tokenID, expiresAt)
}

// IsBlacklisted reports whether tokenID has an active blacklist entry;
// an empty ID is never blacklisted.
func (m *Manager) IsBlacklisted(tokenID string) (bool, error) {
	if tokenID == "" {
		return false, nil
	}
	return m.store.Contains(tokenID)
}

// BlacklistVerified adds a pre-verified token ID to the blacklist.
// Callers MUST verify the token's signature before calling this; accepting an
// unverified token ID would let forged tokens pollute the blacklist.
//
// The entry covers the token's full acceptance window: a future expiresAt
// plus leeway (the validation ClockSkew) becomes the entry expiry, bounded by
// MaxBlacklistTTL (crafted-exp DoS guard). A zero or already-past expiresAt
// cannot anchor the entry to the token's lifetime, so it defaults to
// DefaultBlacklistTTL. When the entry cannot cover the token's remaining
// validity (no exp, or exp+leeway beyond MaxBlacklistTTL), the token becomes
// acceptable again once the entry expires; that outcome is reported as
// ErrBlacklistTTLCapped (the entry is still written) instead of failing open
// silently.
func (m *Manager) BlacklistVerified(tokenID string, expiresAt time.Time, leeway time.Duration) error {
	// The empty-token-ID guard lives in blacklistToken, the single choke point
	// in front of the store.
	//
	// nowFunc may return a moving value (SystemClock); capture once so the
	// default and max bounds are computed from the same instant.
	if leeway < 0 {
		leeway = 0
	}
	now := m.nowFunc()
	blacklistExpiry := now.Add(DefaultBlacklistTTL)
	// A missing exp cannot bound the entry (the token never expires), so the
	// entry is partial coverage by definition.
	capped := expiresAt.IsZero()
	if expiresAt.After(now) {
		// Pad by leeway: validation accepts a token until exp+ClockSkew, so
		// the entry must outlive that window or a revoked token revives.
		blacklistExpiry = expiresAt.Add(leeway)
		if maxExp := now.Add(MaxBlacklistTTL); blacklistExpiry.After(maxExp) {
			blacklistExpiry = maxExp
			capped = true
		}
	}

	if err := m.blacklistToken(tokenID, blacklistExpiry); err != nil {
		return err
	}
	if capped {
		return ErrBlacklistTTLCapped
	}
	return nil
}

// Close closes the store exactly once: the first call's result is returned
// and replayed for later calls, so a racing or GC-time second close neither
// re-invokes the store nor reports a different outcome.
func (m *Manager) Close() error {
	m.closeOnce.Do(func() {
		if m.store != nil {
			m.closeErr = m.store.Close()
		}
	})
	return m.closeErr
}

// Stats returns the store's saturation snapshot when the store supports it
// (the built-in memoryStore does; custom stores may opt in by implementing
// the same-shaped Stats method). ok=false means the store does not report
// stats; callers surface a zero snapshot in that case.
func (m *Manager) Stats() (storeStats, bool) {
	s, ok := m.store.(statsReporter)
	if !ok {
		return storeStats{}, false
	}
	return s.Stats(), true
}
