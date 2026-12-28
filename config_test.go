package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"
)

func TestConfigDefaultValues(t *testing.T) {
	config := DefaultConfig()

	if config.SecretKey != "" {
		t.Error("Default config should not have a preset secret key")
	}
	if config.AccessTokenTTL != 15*time.Minute {
		t.Errorf("Expected AccessTokenTTL=15m, got %v", config.AccessTokenTTL)
	}
	if config.RefreshTokenTTL != 7*24*time.Hour {
		t.Errorf("Expected RefreshTokenTTL=7d, got %v", config.RefreshTokenTTL)
	}
	if config.SigningMethod != SigningMethodHS256 {
		t.Errorf("Expected SigningMethod=HS256, got %s", config.SigningMethod)
	}
	if config.Issuer != "jwt-service" {
		t.Errorf("Expected Issuer=jwt-service, got %s", config.Issuer)
	}
	if config.RateLimitRate != 100 {
		t.Errorf("Expected RateLimitRate=100, got %d", config.RateLimitRate)
	}
	if config.RateLimitWindow != time.Minute {
		t.Errorf("Expected RateLimitWindow=1m, got %v", config.RateLimitWindow)
	}
}

func TestConfigValidateBasic(t *testing.T) {
	tests := []struct {
		name      string
		config    Config
		wantError bool
	}{
		{
			name: "Valid config",
			config: Config{
				SecretKey:       testSecretKey,
				AccessTokenTTL:  15 * time.Minute,
				RefreshTokenTTL: 24 * time.Hour,
				Issuer:          "test-service",
				SigningMethod:   SigningMethodHS256,
				Blacklist:       DefaultBlacklistConfig(),
			},
			wantError: false,
		},
		{
			name: "Short secret key",
			config: Config{
				SecretKey:       "short",
				AccessTokenTTL:  15 * time.Minute,
				RefreshTokenTTL: 24 * time.Hour,
				SigningMethod:   SigningMethodHS256,
			},
			wantError: true,
		},
		{
			name: "Zero access token TTL",
			config: Config{
				SecretKey:       testSecretKey,
				AccessTokenTTL:  0,
				RefreshTokenTTL: 24 * time.Hour,
				SigningMethod:   SigningMethodHS256,
			},
			wantError: true,
		},
		{
			name: "Access TTL >= Refresh TTL",
			config: Config{
				SecretKey:       testSecretKey,
				AccessTokenTTL:  24 * time.Hour,
				RefreshTokenTTL: 12 * time.Hour,
				SigningMethod:   SigningMethodHS256,
			},
			wantError: true,
		},
		{
			name: "Invalid signing method",
			config: Config{
				SecretKey:       testSecretKey,
				AccessTokenTTL:  15 * time.Minute,
				RefreshTokenTTL: 24 * time.Hour,
				SigningMethod:   "INVALID",
			},
			wantError: true,
		},
		{
			name: "Negative access token TTL",
			config: Config{
				SecretKey:       testSecretKey,
				AccessTokenTTL:  -time.Minute,
				RefreshTokenTTL: 24 * time.Hour,
				SigningMethod:   SigningMethodHS256,
			},
			wantError: true,
		},
		{
			name: "Negative refresh token TTL",
			config: Config{
				SecretKey:       testSecretKey,
				AccessTokenTTL:  15 * time.Minute,
				RefreshTokenTTL: -time.Hour,
				SigningMethod:   SigningMethodHS256,
			},
			wantError: true,
		},
		{
			name: "Negative rate limit rate",
			config: Config{
				SecretKey:       testSecretKey,
				AccessTokenTTL:  15 * time.Minute,
				RefreshTokenTTL: 24 * time.Hour,
				SigningMethod:   SigningMethodHS256,
				EnableRateLimit: true,
				RateLimitRate:   -1,
				RateLimitWindow: time.Minute,
			},
			wantError: true,
		},
		{
			name: "Negative rate limit window",
			config: Config{
				SecretKey:       testSecretKey,
				AccessTokenTTL:  15 * time.Minute,
				RefreshTokenTTL: 24 * time.Hour,
				SigningMethod:   SigningMethodHS256,
				EnableRateLimit: true,
				RateLimitRate:   100,
				RateLimitWindow: -time.Minute,
			},
			wantError: true,
		},
		{
			name: "Rate limit rate above maximum",
			config: Config{
				SecretKey:       testSecretKey,
				AccessTokenTTL:  15 * time.Minute,
				RefreshTokenTTL: 24 * time.Hour,
				SigningMethod:   SigningMethodHS256,
				EnableRateLimit: true,
				RateLimitRate:   1_000_001,
				RateLimitWindow: time.Minute,
			},
			wantError: true,
		},
		{
			name: "Rate limit window above maximum",
			config: Config{
				SecretKey:       testSecretKey,
				AccessTokenTTL:  15 * time.Minute,
				RefreshTokenTTL: 24 * time.Hour,
				SigningMethod:   SigningMethodHS256,
				EnableRateLimit: true,
				RateLimitRate:   100,
				RateLimitWindow: 31 * 24 * time.Hour,
			},
			wantError: true,
		},
		// Global rate-limit bounds mirror the subject-limiter block above.
		{
			name: "Negative global rate limit rate",
			config: Config{
				SecretKey:             testSecretKey,
				AccessTokenTTL:        15 * time.Minute,
				RefreshTokenTTL:       24 * time.Hour,
				SigningMethod:         SigningMethodHS256,
				EnableGlobalRateLimit: true,
				GlobalRateLimitRate:   -1,
				GlobalRateLimitWindow: time.Minute,
			},
			wantError: true,
		},
		{
			name: "Negative global rate limit window",
			config: Config{
				SecretKey:             testSecretKey,
				AccessTokenTTL:        15 * time.Minute,
				RefreshTokenTTL:       24 * time.Hour,
				SigningMethod:         SigningMethodHS256,
				EnableGlobalRateLimit: true,
				GlobalRateLimitRate:   100,
				GlobalRateLimitWindow: -time.Minute,
			},
			wantError: true,
		},
		{
			name: "Global rate limit rate above maximum",
			config: Config{
				SecretKey:             testSecretKey,
				AccessTokenTTL:        15 * time.Minute,
				RefreshTokenTTL:       24 * time.Hour,
				SigningMethod:         SigningMethodHS256,
				EnableGlobalRateLimit: true,
				GlobalRateLimitRate:   1_000_001,
				GlobalRateLimitWindow: time.Minute,
			},
			wantError: true,
		},
		{
			name: "Global rate limit window above maximum",
			config: Config{
				SecretKey:             testSecretKey,
				AccessTokenTTL:        15 * time.Minute,
				RefreshTokenTTL:       24 * time.Hour,
				SigningMethod:         SigningMethodHS256,
				EnableGlobalRateLimit: true,
				GlobalRateLimitRate:   100,
				GlobalRateLimitWindow: 31 * 24 * time.Hour,
			},
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if tt.wantError && err == nil {
				t.Error("Expected validation error")
			} else if !tt.wantError && err != nil {
				t.Errorf("Unexpected validation error: %v", err)
			}
		})
	}
}

// TestConfigValidateSigningMethodPriority guards the check order in Validate:
// an unrecognized signing method must be reported even when other fields are
// also invalid. Previously the TTL error masked it, because validateSigningKey
// matches neither the HMAC nor the asymmetric family for an unknown method
// and silently passed.
func TestConfigValidateSigningMethodPriority(t *testing.T) {
	cfg := Config{
		SecretKey:       testSecretKey,
		AccessTokenTTL:  0, // also invalid
		RefreshTokenTTL: 24 * time.Hour,
		SigningMethod:   "INVALID",
		Blacklist:       DefaultBlacklistConfig(),
	}

	err := cfg.Validate()
	if !errors.Is(err, ErrInvalidSigningMethod) {
		t.Errorf("Expected ErrInvalidSigningMethod to take priority, got %v", err)
	}
}

func TestNormalizeConfigDefaults(t *testing.T) {
	cfg := Config{SecretKey: testSecretKey}
	normalized := normalizeConfig(cfg)

	if normalized.AccessTokenTTL != 15*time.Minute {
		t.Errorf("Expected default AccessTokenTTL=15m, got %v", normalized.AccessTokenTTL)
	}
	if normalized.RefreshTokenTTL != 7*24*time.Hour {
		t.Errorf("Expected default RefreshTokenTTL=7d, got %v", normalized.RefreshTokenTTL)
	}
	if normalized.Issuer != "jwt-service" {
		t.Errorf("Expected default Issuer=jwt-service, got %s", normalized.Issuer)
	}
	if normalized.SigningMethod != SigningMethodHS256 {
		t.Errorf("Expected default SigningMethod=HS256, got %s", normalized.SigningMethod)
	}
}

func TestNormalizeConfigPreservesCustom(t *testing.T) {
	cfg := Config{
		SecretKey:       testSecretKey,
		AccessTokenTTL:  30 * time.Minute,
		RefreshTokenTTL: 14 * 24 * time.Hour,
		Issuer:          "custom-issuer",
		SigningMethod:   SigningMethodHS512,
	}
	normalized := normalizeConfig(cfg)

	if normalized.AccessTokenTTL != 30*time.Minute {
		t.Errorf("Expected custom AccessTokenTTL=30m, got %v", normalized.AccessTokenTTL)
	}
	if normalized.RefreshTokenTTL != 14*24*time.Hour {
		t.Errorf("Expected custom RefreshTokenTTL=14d, got %v", normalized.RefreshTokenTTL)
	}
	if normalized.Issuer != "custom-issuer" {
		t.Errorf("Expected custom Issuer=custom-issuer, got %s", normalized.Issuer)
	}
	if normalized.SigningMethod != SigningMethodHS512 {
		t.Errorf("Expected custom SigningMethod=HS512, got %s", normalized.SigningMethod)
	}
}

func TestNormalizeConfigRateLimit(t *testing.T) {
	t.Run("defaults when enabled", func(t *testing.T) {
		cfg := Config{SecretKey: testSecretKey, EnableRateLimit: true, RateLimitRate: 0, RateLimitWindow: 0}
		normalized := normalizeConfig(cfg)

		if normalized.RateLimitRate != 100 {
			t.Errorf("Expected default RateLimitRate=100, got %d", normalized.RateLimitRate)
		}
		if normalized.RateLimitWindow != time.Minute {
			t.Errorf("Expected default RateLimitWindow=1m, got %v", normalized.RateLimitWindow)
		}
	})

	t.Run("preserves custom values", func(t *testing.T) {
		cfg := Config{SecretKey: testSecretKey, EnableRateLimit: true, RateLimitRate: 50, RateLimitWindow: 30 * time.Second}
		normalized := normalizeConfig(cfg)

		if normalized.RateLimitRate != 50 {
			t.Errorf("Expected RateLimitRate=50, got %d", normalized.RateLimitRate)
		}
		if normalized.RateLimitWindow != 30*time.Second {
			t.Errorf("Expected RateLimitWindow=30s, got %v", normalized.RateLimitWindow)
		}
	})

	// Global defaults: zero rate becomes 10x the effective subject rate (with
	// the default-rate fallback when the subject rate is unset), zero window
	// falls back to the subject window, then the default window.
	t.Run("global defaults from unset config", func(t *testing.T) {
		cfg := Config{SecretKey: testSecretKey, EnableGlobalRateLimit: true}
		normalized := normalizeConfig(cfg)

		if normalized.GlobalRateLimitRate != 1000 {
			t.Errorf("Expected GlobalRateLimitRate=1000 (10x default 100), got %d", normalized.GlobalRateLimitRate)
		}
		if normalized.GlobalRateLimitWindow != time.Minute {
			t.Errorf("Expected GlobalRateLimitWindow=1m, got %v", normalized.GlobalRateLimitWindow)
		}
	})

	t.Run("global rate is 10x the subject rate", func(t *testing.T) {
		cfg := Config{SecretKey: testSecretKey, EnableGlobalRateLimit: true, RateLimitRate: 7}
		if got := normalizeConfig(cfg).GlobalRateLimitRate; got != 70 {
			t.Errorf("Expected GlobalRateLimitRate=70, got %d", got)
		}
	})

	t.Run("global window falls back to subject window", func(t *testing.T) {
		cfg := Config{SecretKey: testSecretKey, EnableGlobalRateLimit: true, RateLimitWindow: 30 * time.Second}
		if got := normalizeConfig(cfg).GlobalRateLimitWindow; got != 30*time.Second {
			t.Errorf("Expected GlobalRateLimitWindow=30s, got %v", got)
		}
	})

	t.Run("global custom values preserved", func(t *testing.T) {
		cfg := Config{
			SecretKey:             testSecretKey,
			EnableGlobalRateLimit: true,
			GlobalRateLimitRate:   5000,
			GlobalRateLimitWindow: 5 * time.Minute,
		}
		normalized := normalizeConfig(cfg)

		if normalized.GlobalRateLimitRate != 5000 {
			t.Errorf("Expected GlobalRateLimitRate=5000, got %d", normalized.GlobalRateLimitRate)
		}
		if normalized.GlobalRateLimitWindow != 5*time.Minute {
			t.Errorf("Expected GlobalRateLimitWindow=5m, got %v", normalized.GlobalRateLimitWindow)
		}
	})
}

func TestBlacklistConfigValidate(t *testing.T) {
	tests := []struct {
		name            string
		blacklistConfig BlacklistConfig
		wantError       bool
	}{
		{"zero max size (normalized)", BlacklistConfig{MaxSize: 0, CleanupInterval: time.Minute}, false},
		{"negative max size", BlacklistConfig{MaxSize: -1, CleanupInterval: time.Minute}, true},
		{"zero cleanup interval (normalized)", BlacklistConfig{MaxSize: 1000, CleanupInterval: 0}, false},
		{"negative cleanup interval", BlacklistConfig{MaxSize: 1000, CleanupInterval: -1 * time.Minute}, true},
		{"valid config", BlacklistConfig{MaxSize: 1000, CleanupInterval: time.Minute}, false},
		{"custom store bypasses validation", BlacklistConfig{Store: newTestMockStore()}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.SecretKey = testSecretKey
			cfg.Blacklist = tt.blacklistConfig
			_, err := New(cfg)
			if tt.wantError && err == nil {
				t.Error("Expected error, got nil")
			}
			if !tt.wantError && err != nil {
				t.Errorf("Expected no error, got %v", err)
			}
		})
	}
}

func TestConfigValidateNil(t *testing.T) {
	var cfg *Config
	err := cfg.Validate()
	if err != ErrInvalidConfig {
		t.Errorf("Expected ErrInvalidConfig for nil config, got %v", err)
	}
}

func TestConfigRSAKeySize(t *testing.T) {
	smallKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("Failed to generate small RSA key: %v", err)
	}

	t.Run("signing key too small", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.SigningKey = smallKey
		cfg.SigningMethod = SigningMethodRS256

		_, err := New(cfg)
		if !errors.Is(err, ErrInvalidSecretKey) {
			t.Errorf("Expected ErrInvalidSecretKey, got %v", err)
		}
	})

	t.Run("verification key too small", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.SigningKey = smallKey
		cfg.VerificationKey = &smallKey.PublicKey
		cfg.SigningMethod = SigningMethodRS256

		_, err := New(cfg)
		if !errors.Is(err, ErrInvalidSecretKey) {
			t.Errorf("Expected ErrInvalidSecretKey, got %v", err)
		}
	})

	t.Run("PSS signing key too small", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.SigningKey = smallKey
		cfg.SigningMethod = SigningMethodPS256

		_, err := New(cfg)
		if !errors.Is(err, ErrInvalidSecretKey) {
			t.Errorf("Expected ErrInvalidSecretKey, got %v", err)
		}
	})
}

// TestConfigDegenerateKeysNoPanic guards the nil-modulus/nil-curve checks in
// the key validators: type-correct but empty key structs previously panicked
// in BitLen()/Params() during Validate instead of returning ErrInvalidSecretKey.
func TestConfigDegenerateKeysNoPanic(t *testing.T) {
	validRSAKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	validECDSAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate ECDSA key: %v", err)
	}

	tests := []struct {
		name   string
		modify func(*Config)
	}{
		{"empty RSA signing key", func(c *Config) {
			c.SigningKey = &rsa.PrivateKey{}
			c.SigningMethod = SigningMethodRS256
		}},
		{"empty RSA verification key", func(c *Config) {
			c.SigningKey = validRSAKey
			c.VerificationKey = &rsa.PublicKey{}
			c.SigningMethod = SigningMethodRS256
		}},
		{"empty ECDSA signing key", func(c *Config) {
			c.SigningKey = &ecdsa.PrivateKey{}
			c.SigningMethod = SigningMethodES256
		}},
		{"empty ECDSA verification key", func(c *Config) {
			c.SigningKey = validECDSAKey
			c.VerificationKey = &ecdsa.PublicKey{}
			c.SigningMethod = SigningMethodES256
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.modify(&cfg)

			_, err := New(cfg)
			if !errors.Is(err, ErrInvalidSecretKey) {
				t.Errorf("Expected ErrInvalidSecretKey, got %v", err)
			}
		})
	}
}

// TestWeakSecretKeys covers the IsWeakKey gate applied to SecretKey at
// construction: weak patterns are rejected, high-entropy keys are accepted.
func TestWeakSecretKeys(t *testing.T) {
	tests := []struct {
		name string
		key  string
		weak bool
	}{
		// Weak keys
		{"common password", "password", true},
		{"too short", "short", true},
		{"empty", "", true},
		{"all same char", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true},
		{"sequential numbers", "12345678901234567890123456789012", true},
		{"all zeros", "00000000000000000000000000000000", true},
		{"all ones", "11111111111111111111111111111111", true},
		{"repeating pattern", "passwordpasswordpasswordpassword", true},
		{"keyboard pattern qwerty", "qwertyuiopasdfghjklzxcvbnm123456", true},
		{"keyboard pattern asdf", "asdfghjklqwertyuiopzxcvbnm123456", true},
		{"keyboard pattern numeric", "1234567890qwertyuiopasdfghjklzxc", true},
		{"repeating ab", "abababababababababababababababab", true},
		{"repeating 123", "123123123123123123123123123123123", true},
		{"common word padded", "secretsecretsecretsecretsecretsecret", true},
		{"alphabetical", "abcdefghijklmnopqrstuvwxyz123456", true},

		// Strong keys
		{"mixed special chars", "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~jK2#bN5$cM8@xZ7&vB4!", false},
		{"strong with year", "Str0ng!S3cr3t#K3y$W1th%Suff1c13nt&Entr0py*2024", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := newTestProcessor(tt.key)
			if tt.weak && err == nil {
				t.Errorf("Should reject weak key: %s", tt.name)
			}
			if !tt.weak {
				if err != nil {
					t.Errorf("Should accept strong key %s: %v", tt.name, err)
				} else {
					_ = p.Close() // best-effort cleanup
				}
			}
		})
	}
}

// TestDocExampleKeysAccepted pins that every key shown in the package godoc
// and README quickstarts passes the library's own strength validation. These
// literals previously read "your-32-byte-secret-key-here-minimum" — rejected
// by IsWeakKey ("secret" substring), so New failed on the documented example.
// Update this table whenever a doc example key changes.
func TestDocExampleKeysAccepted(t *testing.T) {
	keys := []string{
		// processor.go package doc + New() example.
		"Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~",
		// README / docs quickstart key.
		"Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~jK2#bN5$cM8@xZ7&vB4!",
	}
	for _, key := range keys {
		cfg := DefaultConfig()
		cfg.SecretKey = key
		if err := cfg.Validate(); err != nil {
			t.Errorf("doc example key %q rejected by Validate: %v", key, err)
		}
	}
}

// TestGlobalRateLimitDerivedDefaultCapped pins the derived-default cap: 10x a
// subject rate near maxRateLimitRate would otherwise produce a default the
// Validate bound rejects, failing New on inputs that are themselves valid.
func TestGlobalRateLimitDerivedDefaultCapped(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.RateLimitRate = 200000 // valid: <= maxRateLimitRate (1e6)
	cfg.RateLimitWindow = time.Minute
	cfg.EnableRateLimit = true
	cfg.EnableGlobalRateLimit = true // GlobalRateLimitRate left unset -> derived

	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New(derived global rate) error = %v, want accepted", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	if p.globalRateLimiter == nil {
		t.Fatal("globalRateLimiter is nil, want built from the derived default")
	}
	if got := p.globalRateLimiter.maxRate; got != maxRateLimitRate {
		t.Errorf("derived GlobalRateLimitRate = %d, want capped at %d", got, maxRateLimitRate)
	}

	// Small subject rates keep the plain 10x derivation (no clamping).
	cfg.RateLimitRate = 100
	if got := normalizeConfig(cfg).GlobalRateLimitRate; got != 1000 {
		t.Errorf("derived GlobalRateLimitRate = %d, want 1000 (uncapped 10x)", got)
	}
}
