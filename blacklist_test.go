package jwt

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestBlacklistOperationsBasic(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist = DefaultBlacklistConfig()
	processor, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	const numTokens = 10
	tokens := make([]string, numTokens)

	for i := 0; i < numTokens; i++ {
		claims := Claims{UserID: fmt.Sprintf("user%d", i), Username: fmt.Sprintf("testuser%d", i)}
		token, err := processor.Create(&claims)
		if err != nil {
			t.Fatalf("Failed to create token %d: %v", i, err)
		}
		if i == 0 {
			// Wire-format smoke: a compact JWS with exactly three segments.
			if n := len(strings.Split(token, ".")); n != 3 {
				t.Fatalf("token has %d segments, want 3", n)
			}
			got, err := processor.Parse(token)
			if err != nil {
				t.Fatalf("Parse() of fresh token error = %v", err)
			}
			if got.UserID != claims.UserID {
				t.Fatalf("round-trip UserID = %q, want %q", got.UserID, claims.UserID)
			}
		}
		tokens[i] = token
	}

	// Revoke half of the tokens
	for i := 0; i < numTokens/2; i++ {
		if err := processor.Revoke(tokens[i]); err != nil {
			t.Fatalf("Failed to revoke token %d: %v", i, err)
		}
	}

	// Check token validity
	for i, token := range tokens {
		_, err := processor.Parse(token)
		if i < numTokens/2 {
			if err == nil {
				t.Errorf("Token %d should be invalid after revocation", i)
			}
		} else {
			if err != nil {
				t.Errorf("Token %d should still be valid", i)
			}
		}
	}
}

// TestBlacklistCleanupCycleFollowsClock replaces the former sleep-driven
// cleanup test. Config.Clock flows into the memory store's nowFunc, so the
// store's expiry judgment is fully deterministic: phase 1 proves an active
// (unexpired) entry survives several cleanup cycles; phase 2 advances the
// clock past the entry's expiry and asserts the revocation lapses.
func TestBlacklistCleanupCycleFollowsClock(t *testing.T) {
	base := time.Now()
	clock := &testClock{t: base}
	p := newTestProcessorWithConfig(t, func(c *Config) {
		c.Clock = clock
		c.Blacklist = BlacklistConfig{
			CleanupInterval:   10 * time.Millisecond,
			EnableAutoCleanup: true,
			MaxSize:           1000,
		}
	})
	defer func() { _ = p.Close() }() // best-effort cleanup

	claims := &Claims{UserID: "cleanup-user", Username: "test"}
	claims.ExpiresAt = NewNumericDate(base.Add(time.Hour))
	token, err := p.Create(claims)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := p.Revoke(token); err != nil {
		t.Fatalf("Revoke() error = %v", err)
	}

	// Phase 1: the entry is still active — cleanup cycles must leave it in
	// place (several cycles run during the polling window).
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		revoked, err := p.IsRevoked(token)
		if err != nil || !revoked {
			t.Fatalf("active entry must survive cleanup: revoked=%v err=%v", revoked, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Phase 2: past the entry expiry the revocation no longer holds. The
	// entry expires with the token (exp = base+1h), so a 2h advance lapses it —
	// pinning the "expires with the token" contract from docs/BLACKLIST.md.
	clock.Advance(2 * time.Hour)
	if revoked, err := p.IsRevoked(token); revoked || err != nil {
		t.Errorf("IsRevoked after expiry = %v, %v; want false, nil", revoked, err)
	}
}

// TestRevokeEntryCoversClockSkewWindow pins the entry-TTL padding: validation
// accepts a token until exp+ClockSkew, so a revocation entry expiring at exp
// alone would let a revoked token revive inside the skew window. The entry
// must cover exp+skew and lapse right after it.
func TestRevokeEntryCoversClockSkewWindow(t *testing.T) {
	base := time.Now()
	clock := &testClock{t: base}
	p := newTestProcessorWithConfig(t, func(c *Config) {
		c.Clock = clock
		c.ClockSkew = time.Hour
	})
	defer func() { _ = p.Close() }() // best-effort cleanup

	claims := &Claims{UserID: "skew-user", Username: "test"}
	claims.ExpiresAt = NewNumericDate(base.Add(time.Hour))
	token, err := p.Create(claims)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := p.Revoke(token); err != nil {
		t.Fatalf("Revoke() error = %v", err)
	}

	// Mid-skew window (exp passed, exp+ClockSkew not): the validator accepts
	// the token on exp grounds, so only the blacklist can reject it.
	clock.Advance(90 * time.Minute)
	if revoked, err := p.IsRevoked(token); err != nil || !revoked {
		t.Errorf("IsRevoked inside skew window = %v, %v; want true, nil", revoked, err)
	}
	if _, err := p.Parse(token); !errors.Is(err, ErrTokenRevoked) {
		t.Errorf("Parse inside skew window err = %v; want ErrTokenRevoked", err)
	}

	// Past exp+ClockSkew the entry lapses with the acceptance window; Parse
	// fails on exp (checked before the blacklist).
	clock.Advance(45 * time.Minute)
	if revoked, err := p.IsRevoked(token); revoked || err != nil {
		t.Errorf("IsRevoked past skew window = %v, %v; want false, nil", revoked, err)
	}
	if _, err := p.Parse(token); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("Parse past skew window err = %v; want ErrTokenExpired", err)
	}
}

func TestIsRevokedFunction(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist = DefaultBlacklistConfig()
	processor, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	claims := Claims{UserID: "user123", Username: "testuser"}
	token, err := processor.Create(&claims)
	if err != nil {
		t.Fatalf("Failed to create token: %v", err)
	}

	// Token should not be revoked initially
	revoked, err := processor.IsRevoked(token)
	if err != nil {
		t.Fatalf("IsRevoked failed: %v", err)
	}
	if revoked {
		t.Error("Token should not be revoked initially")
	}

	// Revoke the token
	if err := processor.Revoke(token); err != nil {
		t.Fatalf("Failed to revoke token: %v", err)
	}

	// Token should now be revoked
	revoked, err = processor.IsRevoked(token)
	if err != nil {
		t.Fatalf("IsRevoked failed: %v", err)
	}
	if !revoked {
		t.Error("Token should be revoked after Revoke")
	}
}

// (TestIsRevokedNoBlacklist removed: its "no blacklist" claim was wrong —
// DefaultConfig always configures the built-in store; the non-revoked-token
// check it actually performed duplicates TestIsRevokedFunction.)
func TestBlacklistConfigDefaults(t *testing.T) {
	cfg := DefaultBlacklistConfig()

	if cfg.CleanupInterval != 5*time.Minute {
		t.Errorf("Expected CleanupInterval=5m, got %v", cfg.CleanupInterval)
	}
	if cfg.MaxSize != 100000 {
		t.Errorf("Expected MaxSize=100000, got %d", cfg.MaxSize)
	}
	if !cfg.EnableAutoCleanup {
		t.Error("Expected EnableAutoCleanup=true")
	}
}

func TestBlacklistConfigCreateManager(t *testing.T) {
	tests := []struct {
		name string
		cfg  BlacklistConfig
	}{
		{"custom store", BlacklistConfig{Store: newTestMockStore()}},
		{"default store", DefaultBlacklistConfig()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager := tt.cfg.createManager()
			if manager == nil {
				t.Error("createManager should return non-nil manager")
			}
			_ = manager.Close() // test cleanup
		})
	}
}

func TestBlacklistDuplicateRevoke(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist = DefaultBlacklistConfig()
	processor, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	claims := Claims{UserID: "dup-user", Username: "testuser"}
	token, err := processor.Create(&claims)
	if err != nil {
		t.Fatalf("Failed to create token: %v", err)
	}

	if err := processor.Revoke(token); err != nil {
		t.Fatalf("First revoke failed: %v", err)
	}

	// Second revoke of same token should succeed (idempotent)
	if err := processor.Revoke(token); err != nil {
		t.Errorf("Second revoke should succeed (idempotent), got: %v", err)
	}

	if _, err := processor.Parse(token); err == nil {
		t.Error("Token should remain revoked after duplicate revoke")
	}
}

// TestRevokeLongLivedTokenSignalsCappedTTL covers the boundary the capped
// entry TTL creates: a token whose remaining validity exceeds
// MaxBlacklistTTL (30d) is covered by the blacklist entry only for 30d, and
// Revoke reports that partial coverage via ErrBlacklistTTLCapped while the
// entry is still written (the token is revoked now).
func TestRevokeLongLivedTokenSignalsCappedTTL(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist = DefaultBlacklistConfig()
	processor, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	claims := &Claims{
		UserID:   "long-user",
		Username: "longlived",
		RegisteredClaims: RegisteredClaims{
			ExpiresAt: NewNumericDate(time.Now().Add(90 * 24 * time.Hour)),
		},
	}
	token, err := processor.Create(claims)
	if err != nil {
		t.Fatalf("Failed to create token: %v", err)
	}

	err = processor.Revoke(token)
	if !errors.Is(err, ErrBlacklistTTLCapped) {
		t.Fatalf("errors.Is(err, ErrBlacklistTTLCapped) = false, err = %v", err)
	}

	// The entry was written despite the cap: revoked now.
	revoked, err := processor.IsRevoked(token)
	if err != nil || !revoked {
		t.Errorf("IsRevoked() = %v, %v; want true, nil", revoked, err)
	}
}

// TestRevokeAndIsRevokedEdgeCases covers Revoke/IsRevoked argument handling:
// empty and malformed tokens are rejected, and IsRevoked additionally reports
// revoked=false for them.
func TestRevokeAndIsRevokedEdgeCases(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	t.Run("RevokeEmptyToken", func(t *testing.T) {
		if err := processor.Revoke(""); err != ErrEmptyToken {
			t.Errorf("Expected ErrEmptyToken, got %v", err)
		}
	})

	// A non-token string fails signature verification before the blacklist is
	// consulted — only tokens with a valid signature can be revoked.
	t.Run("RevokeMalformedToken", func(t *testing.T) {
		if err := processor.Revoke("valid.token.string"); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("Expected ErrInvalidToken, got %v", err)
		}
	})

	t.Run("IsRevokedEmptyToken", func(t *testing.T) {
		revoked, err := processor.IsRevoked("")
		if err == nil {
			t.Error("Expected error")
		}
		if revoked {
			t.Error("Empty token should not be considered revoked")
		}
	})

	t.Run("IsRevokedMalformedToken", func(t *testing.T) {
		revoked, err := processor.IsRevoked("malformed")
		if err == nil {
			t.Error("Expected error")
		}
		if revoked {
			t.Error("Malformed token should not be considered revoked")
		}
	})
}

// TestRevokeWithoutJTICoversVerifyAndExtractID covers the missing-jti branch
// of verifyAndExtractID shared by Revoke and IsRevoked: a token without a jti
// cannot be revoked, because the blacklist is keyed by that ID. The token is
// signed directly (signClaims does not auto-fill jti, unlike Create) with a
// matching issuer so the earlier issuer/audience checks pass.
func TestRevokeWithoutJTICoversVerifyAndExtractID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist = DefaultBlacklistConfig()
	processor, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	claims := &Claims{UserID: "nojti-user"}
	claims.Issuer = processor.issuer
	token, err := processor.signClaims(claims)
	if err != nil {
		t.Fatalf("signClaims failed: %v", err)
	}

	if err := processor.Revoke(token); !errors.Is(err, ErrTokenMissingID) {
		t.Errorf("Revoke: errors.Is(err, ErrTokenMissingID) = false, err = %v", err)
	}
	if _, err := processor.IsRevoked(token); !errors.Is(err, ErrTokenMissingID) {
		t.Errorf("IsRevoked: errors.Is(err, ErrTokenMissingID) = false, err = %v", err)
	}
}

// TestMemoryStoreEvictionNeverRejects pins bounded growth at the public API:
// when the blacklist store saturates, eviction must always make room, so
// revocations never fail with a capacity error.
func TestMemoryStoreEvictionNeverRejects(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.EnableRateLimit = false // 5000 creates must not trip a limiter
	cfg.Blacklist.MaxSize = 1000
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()

	for i := range 5000 {
		claims := &Claims{UserID: fmt.Sprintf("evict-%d", i)}
		tok, err := p.Create(claims)
		if err != nil {
			t.Fatalf("Create #%d: %v", i, err)
		}
		if err := p.Revoke(tok); err != nil {
			t.Fatalf("Revoke #%d rejected (eviction must make room): %v", i, err)
		}
	}
}

// --- Boundary additions: store error passthrough, issuer gate, guards ---

// failingStore returns err from every operation, driving the error
// passthrough branches (checkBlacklist, BlacklistVerified, Close) that a
// well-behaved store never reaches.
type failingStore struct{ err error }

func (s *failingStore) Add(string, time.Time) error   { return s.err }
func (s *failingStore) Contains(string) (bool, error) { return false, s.err }
func (s *failingStore) Close() error                  { return s.err }

// TestBlacklistStoreErrorPassthrough proves store failures surface from the
// public API with the sentinel chain intact: the root ErrStoreClosed alias
// stays errors.Is-reachable through Validate/IsRevoked/Revoke.
func TestBlacklistStoreErrorPassthrough(t *testing.T) {
	p := newTestProcessorWithConfig(t, func(c *Config) {
		c.Blacklist = BlacklistConfig{Store: &failingStore{err: ErrStoreClosed}}
	})
	defer func() { _ = p.Close() }() // best-effort cleanup

	token, err := p.Create(&Claims{UserID: "pt", Username: "test"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if _, err := p.Parse(token); !errors.Is(err, ErrStoreClosed) {
		t.Errorf("Parse: errors.Is(err, ErrStoreClosed) = false, err = %v", err)
	}
	if _, err := p.IsRevoked(token); !errors.Is(err, ErrStoreClosed) {
		t.Errorf("IsRevoked: errors.Is(err, ErrStoreClosed) = false, err = %v", err)
	}
	if err := p.Revoke(token); !errors.Is(err, ErrStoreClosed) {
		t.Errorf("Revoke: errors.Is(err, ErrStoreClosed) = false, err = %v", err)
	}
}

// TestBlacklistCloseErrorSurfaced covers Processor.Close's store-error branch:
// a failing store Close must surface, not vanish.
func TestBlacklistCloseErrorSurfaced(t *testing.T) {
	closeErr := errors.New("store close failed")
	p := newTestProcessorWithConfig(t, func(c *Config) {
		c.Blacklist = BlacklistConfig{Store: &failingStore{err: closeErr}}
	})

	if err := p.Close(); !errors.Is(err, closeErr) {
		t.Errorf("Close() = %v, want the store close error", err)
	}
}

// TestRevokeIssuerMismatch covers verifyAndExtractID's issuer gate on the
// revocation path: a token from another issuer cannot be revoked here.
func TestRevokeIssuerMismatch(t *testing.T) {
	issuerA := newTestProcessorWithConfig(t, func(c *Config) {
		c.Issuer = "issuer-A"
		c.Blacklist = DefaultBlacklistConfig()
	})
	defer func() { _ = issuerA.Close() }() // best-effort cleanup

	token, err := issuerA.Create(&Claims{UserID: "issuer-user", Username: "test"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	issuerB := newTestProcessorWithConfig(t, func(c *Config) {
		c.Issuer = "issuer-B"
		c.Blacklist = DefaultBlacklistConfig()
	})
	defer func() { _ = issuerB.Close() }() // best-effort cleanup

	if err := issuerB.Revoke(token); !errors.Is(err, ErrTokenInvalidIssuer) {
		t.Errorf("Revoke: errors.Is(err, ErrTokenInvalidIssuer) = false, err = %v", err)
	}
}

// TestUnconfiguredBlacklistGuards covers the nil-manager branches (white-box:
// New always creates a manager, so the guards are reachable only by field
// mutation): Revoke reports ErrBlacklistNotConfigured, IsRevoked reports
// false/nil, and rotation fails closed.
func TestUnconfiguredBlacklistGuards(t *testing.T) {
	p := newTestProcessorWithConfig(t, func(c *Config) { c.RotateRefreshTokens = true })
	defer func() { _ = p.Close() }() // best-effort cleanup

	refresh, err := p.CreateRefresh(&Claims{UserID: "nb", Username: "test"})
	if err != nil {
		t.Fatalf("CreateRefresh() error = %v", err)
	}

	p.blacklistManager = nil

	if revoked, err := p.IsRevoked(refresh); revoked || err != nil {
		t.Errorf("IsRevoked without manager = %v, %v; want false, nil", revoked, err)
	}
	if err := p.Revoke(refresh); !errors.Is(err, ErrBlacklistNotConfigured) {
		t.Errorf("Revoke without manager = %v, want ErrBlacklistNotConfigured", err)
	}
	if _, err := p.Refresh(refresh); !errors.Is(err, ErrBlacklistNotConfigured) {
		t.Errorf("Refresh without manager = %v, want ErrBlacklistNotConfigured", err)
	}
}
