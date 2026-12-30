package jwt

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cybergodev/jwt/internal"
)

// nowTestClock returns a mutable clock starting at the current time.
func nowTestClock() *testClock {
	return &testClock{t: time.Now()}
}

// Tests for the verification-option surface added in the production-readiness pass:
// kid-keyed multi-key verification (Config.VerificationKeys), the ExpectedSubject and
// RejectFutureIat validation gates, the zero-time FixedClock construction guard, and the
// Refresh ordering contract (rate limit before rotation revocation).

// testRSAPair generates a distinct RSA key pair (testRSAKey's cache is per-bit-size,
// so a second key must be generated directly).
func testRSAPair(t testing.TB) (*rsa.PrivateKey, *rsa.PublicKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	return k, &k.PublicKey
}

// smallRSAModulus returns a 1024-bit modulus (below the enforced 2048-bit minimum),
// deterministic via a fixed top bit so the shape check rejects it on size alone.
func smallRSAModulus() *big.Int {
	n := new(big.Int).Lsh(big.NewInt(1), 1023) // 2^1023 — 1024 bits, top bit set
	return n.Or(n, big.NewInt(65537))
}

// signForeignToken builds header.payload.signature for an asymmetric method with a header
// the library itself would never issue (e.g. one carrying kid), signing the exact signing
// string with the internal method. The payload encodes via Claims.AppendJSON so it passes
// the same strict codec the parse path applies.
func signForeignToken(t *testing.T, headerJSON string, claims *Claims, method SigningMethod, signKey any) string {
	t.Helper()
	imp, err := internal.GetInternalSigningMethod(string(method))
	if err != nil {
		t.Fatalf("GetInternalSigningMethod(%s): %v", method, err)
	}
	payload, err := claims.AppendJSON(nil)
	if err != nil {
		t.Fatalf("AppendJSON: %v", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	signing := b64([]byte(headerJSON)) + "." + b64(payload)
	sig, err := imp.Sign(signing, signKey)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return signing + "." + sig
}

// foreignClaims returns claims that satisfy the default hardened validation posture
// (exp + jti + matching issuer) for the fixed-clock-free tables.
func foreignClaims(id string) *Claims {
	c := &Claims{UserID: "kid-user", Username: "alice"}
	c.Issuer = "jwt-service"
	c.ExpiresAt = NewNumericDate(time.Now().Add(time.Hour))
	c.IssuedAt = NewNumericDate(time.Now())
	c.ID = id
	return c
}

func kidHeader(kid string) string {
	return `{"alg":"RS256","typ":"JWT","kid":"` + kid + `"}`
}

// TestVerificationKeysKIDRouting covers Config.VerificationKeys end to end:
// kid-match verifies against the mapped key, unknown kid is ErrUnknownKeyID,
// the kid-less fallback stays on VerificationKey, and Revoke routes through the same keyFunc.
func TestVerificationKeysKIDRouting(t *testing.T) {
	key0, pub0 := testRSAPair(t) // default key
	key1, pub1 := testRSAPair(t) // kid-mapped key

	cfg := DefaultConfig()
	cfg.SigningMethod = SigningMethodRS256
	cfg.SigningKey = key0
	cfg.VerificationKey = pub0
	cfg.VerificationKeys = map[string]any{"k1": pub1}
	proc, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = proc.Close() }() // best-effort cleanup

	t.Run("kid match verifies with mapped key", func(t *testing.T) {
		token := signForeignToken(t, kidHeader("k1"), foreignClaims("kid-jti-1"), SigningMethodRS256, key1)
		got, err := proc.Parse(token)
		if err != nil {
			t.Fatalf("Parse(kid=k1) error = %v", err)
		}
		if got.UserID != "kid-user" {
			t.Errorf("UserID = %q, want kid-user", got.UserID)
		}
	})

	t.Run("unknown kid is ErrUnknownKeyID under ErrInvalidToken", func(t *testing.T) {
		token := signForeignToken(t, kidHeader("nope"), foreignClaims("kid-jti-2"), SigningMethodRS256, key1)
		_, err := proc.Parse(token)
		if err == nil {
			t.Fatal("Parse(kid=nope) must fail")
		}
		if !errors.Is(err, ErrUnknownKeyID) {
			t.Errorf("err = %v, want errors.Is ErrUnknownKeyID", err)
		}
		if !errors.Is(err, ErrInvalidToken) {
			t.Errorf("err = %v, want errors.Is ErrInvalidToken", err)
		}
	})

	t.Run("kid naming a different key than the signer fails signature verification", func(t *testing.T) {
		token := signForeignToken(t, kidHeader("k1"), foreignClaims("kid-jti-3"), SigningMethodRS256, key0)
		if _, err := proc.Parse(token); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("err = %v, want ErrInvalidToken (signature verified against key1)", err)
		}
	})

	t.Run("token without kid uses the default verification key", func(t *testing.T) {
		token := signForeignToken(t, `{"alg":"RS256","typ":"JWT"}`, foreignClaims("kid-jti-4"), SigningMethodRS256, key0)
		if _, err := proc.Parse(token); err != nil {
			t.Fatalf("Parse(no kid) error = %v", err)
		}
		// A foreign kid-less token signed with the mapped key must fail against the default.
		token2 := signForeignToken(t, `{"alg":"RS256","typ":"JWT"}`, foreignClaims("kid-jti-5"), SigningMethodRS256, key1)
		if _, err := proc.Parse(token2); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("err = %v, want ErrInvalidToken", err)
		}
	})

	t.Run("own tokens carry no kid and keep working", func(t *testing.T) {
		token, err := proc.Create(&Claims{UserID: "own-user", Username: "bob"})
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		if _, err := proc.Parse(token); err != nil {
			t.Fatalf("Parse(own token) error = %v", err)
		}
	})

	t.Run("Revoke and IsRevoked route through the kid key", func(t *testing.T) {
		token := signForeignToken(t, kidHeader("k1"), foreignClaims("kid-jti-6"), SigningMethodRS256, key1)
		if err := proc.Revoke(token); err != nil {
			t.Fatalf("Revoke(kid token) error = %v", err)
		}
		revoked, err := proc.IsRevoked(token)
		if err != nil {
			t.Fatalf("IsRevoked error = %v", err)
		}
		if !revoked {
			t.Error("token must be revoked after Revoke")
		}
	})

	t.Run("kid route also applies to EdDSA", func(t *testing.T) {
		edPriv, edPub := testEd25519Key(t)
		edPub2, edPriv2, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		_ = edPriv
		edCfg := DefaultConfig()
		edCfg.SigningMethod = SigningMethodEdDSA
		edCfg.SigningKey = edPriv
		edCfg.VerificationKey = &edPub
		edCfg.VerificationKeys = map[string]any{"e1": &edPub2}
		edProc, err := New(edCfg)
		if err != nil {
			t.Fatalf("New(EdDSA) error = %v", err)
		}
		defer func() { _ = edProc.Close() }() // best-effort cleanup

		token := signForeignToken(t, `{"alg":"EdDSA","typ":"JWT","kid":"e1"}`, foreignClaims("kid-jti-7"), SigningMethodEdDSA, &edPriv2)
		if _, err := edProc.Parse(token); err != nil {
			t.Fatalf("Parse(EdDSA kid=e1) error = %v", err)
		}
	})
}

// TestVerificationKeysConfigRejections covers the New-time guards around VerificationKeys.
func TestVerificationKeysConfigRejections(t *testing.T) {
	key0, pub0 := testRSAPair(t)

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr error
	}{
		{
			name: "HMAC method rejects VerificationKeys",
			mutate: func(c *Config) {
				c.SigningMethod = SigningMethodHS256
				c.SecretKey = testSecretKey
				c.SigningKey = nil
				c.VerificationKeys = map[string]any{"k1": "not-used"}
			},
			wantErr: ErrInvalidConfig,
		},
		{
			name: "empty-string kid rejected",
			mutate: func(c *Config) {
				c.VerificationKeys = map[string]any{"": pub0}
			},
			wantErr: ErrInvalidConfig,
		},
		{
			name: "wrong key type rejected with ErrInvalidSecretKey",
			mutate: func(c *Config) {
				c.VerificationKeys = map[string]any{"k1": "not-a-key"}
			},
			wantErr: ErrInvalidSecretKey,
		},
		{
			name: "undersized RSA key rejected",
			mutate: func(c *Config) {
				c.VerificationKeys = map[string]any{"k1": &rsa.PublicKey{N: smallRSAModulus(), E: 65537}}
			},
			wantErr: ErrInvalidSecretKey,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.SigningMethod = SigningMethodRS256
			cfg.SigningKey = key0
			cfg.VerificationKey = pub0
			tt.mutate(&cfg)
			proc, err := New(cfg)
			if proc != nil {
				defer func() { _ = proc.Close() }() // best-effort cleanup
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("New() err = %v, want errors.Is %v", err, tt.wantErr)
			}
		})
	}
}

// TestExpectedSubject covers the Config.ExpectedSubject gate: exact-match enforcement,
// sub-less rejection, and application on the revoke paths (mirroring the issuer rule).
func TestExpectedSubject(t *testing.T) {
	proc := newTestProcessorWithConfig(t, func(c *Config) {
		c.ExpectedSubject = "svc-a"
	})
	defer func() { _ = proc.Close() }() // best-effort cleanup

	t.Run("matching sub passes", func(t *testing.T) {
		claims := &Claims{UserID: "u1", Username: "alice"}
		claims.Subject = "svc-a"
		token, err := proc.Create(claims)
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		got, err := proc.Parse(token)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if got.Subject != "svc-a" {
			t.Errorf("Subject = %q, want svc-a", got.Subject)
		}
	})

	t.Run("missing or mismatched sub rejected", func(t *testing.T) {
		noSub := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, hardeningPayload, testSecretKey)
		if _, err := proc.Parse(noSub); !errors.Is(err, ErrTokenInvalidSubject) {
			t.Errorf("Parse(no sub) err = %v, want ErrTokenInvalidSubject", err)
		}
		otherSub := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
			`{"user_id":"u1","iss":"jwt-service","exp":9999999999,"jti":"sub-jti","sub":"svc-b"}`, testSecretKey)
		if _, err := proc.Parse(otherSub); !errors.Is(err, ErrTokenInvalidSubject) {
			t.Errorf("Parse(wrong sub) err = %v, want ErrTokenInvalidSubject", err)
		}
	})

	t.Run("revoke paths enforce the subject too", func(t *testing.T) {
		otherSub := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
			`{"user_id":"u1","iss":"jwt-service","exp":9999999999,"jti":"sub-jti-2","sub":"svc-b"}`, testSecretKey)
		if err := proc.Revoke(otherSub); !errors.Is(err, ErrTokenInvalidSubject) {
			t.Errorf("Revoke(wrong sub) err = %v, want ErrTokenInvalidSubject", err)
		}
	})
}

// TestRejectFutureIat covers Config.RejectFutureIat: future-dated iat beyond ClockSkew is
// rejected with ErrTokenInvalidIssuedAt, leeway is honored, the flag is opt-in, and the
// revoke paths stay unaffected (timestamp claims are not checked there).
func TestRejectFutureIat(t *testing.T) {
	clock := nowTestClock()

	t.Run("future iat beyond skew rejected", func(t *testing.T) {
		proc := newTestProcessorWithConfig(t, func(c *Config) {
			c.RejectFutureIat = true
			c.Clock = clock
		})
		defer func() { _ = proc.Close() }() // best-effort cleanup

		future := clock.Now().Add(time.Hour).Unix()
		payload := `{"user_id":"u1","iss":"jwt-service","exp":9999999999,"jti":"iat-jti","iat":` + strconv.FormatInt(future, 10) + `}`
		token := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, payload, testSecretKey)
		if _, err := proc.Parse(token); !errors.Is(err, ErrTokenInvalidIssuedAt) {
			t.Errorf("Parse(future iat) err = %v, want ErrTokenInvalidIssuedAt", err)
		}
	})

	t.Run("future iat within skew accepted", func(t *testing.T) {
		proc := newTestProcessorWithConfig(t, func(c *Config) {
			c.RejectFutureIat = true
			c.ClockSkew = time.Hour
			c.Clock = clock
		})
		defer func() { _ = proc.Close() }() // best-effort cleanup

		future := clock.Now().Add(30 * time.Minute).Unix()
		payload := `{"user_id":"u1","iss":"jwt-service","exp":9999999999,"jti":"iat-jti-2","iat":` + strconv.FormatInt(future, 10) + `}`
		token := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, payload, testSecretKey)
		if _, err := proc.Parse(token); err != nil {
			t.Fatalf("Parse(iat within skew) error = %v", err)
		}
	})

	t.Run("flag is opt-in and revoke paths unaffected", func(t *testing.T) {
		lenient := newTestProcessorWithConfig(t, func(c *Config) {
			c.Clock = clock // RejectFutureIat stays false
		})
		defer func() { _ = lenient.Close() }() // best-effort cleanup

		// exp within the 30-day revocation TTL cap so Revoke succeeds outright.
		exp := clock.Now().Add(48 * time.Hour).Unix()
		future := clock.Now().Add(time.Hour).Unix()
		payload := `{"user_id":"u1","iss":"jwt-service","exp":` + strconv.FormatInt(exp, 10) + `,"jti":"iat-jti-3","iat":` + strconv.FormatInt(future, 10) + `}`
		token := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, payload, testSecretKey)
		if _, err := lenient.Parse(token); err != nil {
			t.Fatalf("Parse with RejectFutureIat=false must accept: %v", err)
		}
		if err := lenient.Revoke(token); err != nil {
			t.Fatalf("Revoke(future-iat token) error = %v", err)
		}
		revoked, err := lenient.IsRevoked(token)
		if err != nil {
			t.Fatalf("IsRevoked error = %v", err)
		}
		if !revoked {
			t.Error("token must be revoked")
		}
	})

	t.Run("iat-less tokens unaffected", func(t *testing.T) {
		proc := newTestProcessorWithConfig(t, func(c *Config) {
			c.RejectFutureIat = true
			c.Clock = clock
		})
		defer func() { _ = proc.Close() }() // best-effort cleanup

		token := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, hardeningPayload, testSecretKey)
		if _, err := proc.Parse(token); err != nil {
			t.Fatalf("Parse(no iat) error = %v", err)
		}
	})
}

// TestFixedClockZeroTimeRejected pins the construction guard: any clock whose Now() returns
// the zero time is rejected at New — the value form (FixedClock{}), the pointer form
// (&FixedClock{}), and a custom wrapper embedding FixedClock — instead of failing every
// Create and silently disabling the exp checks against year 1.
func TestFixedClockZeroTimeRejected(t *testing.T) {
	type zeroClockWrapper struct{ FixedClock } // embedded wrapper inherits the zero Now()

	tests := []struct {
		name  string
		clock ClockProvider
	}{
		{"value form", FixedClock{}},
		{"pointer form", &FixedClock{}},
		{"embedded wrapper", zeroClockWrapper{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.SecretKey = testSecretKey
			cfg.Clock = tt.clock
			proc, err := New(cfg)
			if proc != nil {
				defer func() { _ = proc.Close() }() // best-effort cleanup
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New(zero-time clock) err = %v, want ErrInvalidConfig", err)
			}
		})
	}

	// A properly set FixedClock constructs and works.
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Clock = FixedClock{T: time.Now()}
	proc2, err := New(cfg)
	if err != nil {
		t.Fatalf("New(set FixedClock) error = %v", err)
	}
	defer func() { _ = proc2.Close() }() // best-effort cleanup
	token, err := proc2.Create(&Claims{UserID: "fc-user", Username: "alice"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := proc2.Parse(token); err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
}

// TestRefreshIntoRateLimitBeforeRotation pins the RefreshInto half of the ordering contract
// (the Refresh half is pinned by TestRefreshRotationRateLimitBurn): the rate-limit gate runs
// BEFORE the rotation revocation and is consumed exactly once (the skip-limited create path),
// so a rate-limited RefreshInto does not burn the supplied token.
func TestRefreshIntoRateLimitBeforeRotation(t *testing.T) {
	clock := nowTestClock()

	t.Run("RefreshInto", func(t *testing.T) {
		proc := newTestProcessorWithConfig(t, func(c *Config) {
			c.RotateRefreshTokens = true
			c.EnableRateLimit = true
			c.RateLimitRate = 1
			c.RateLimitWindow = time.Minute
			c.Clock = clock
		})
		defer func() { _ = proc.Close() }() // best-effort cleanup

		// Subject set so the custom claims are keyed into the subject limiter
		// (unkeyed custom claims legitimately bypass rate limiting — see rateLimitKeyFor).
		refreshClaims := &TestCustomClaims{UserID: "rl-user", Email: "a@b.c"}
		refreshClaims.Subject = "rl-user"
		refreshToken, err := proc.CreateRefresh(refreshClaims)
		if err != nil {
			t.Fatalf("CreateRefresh() error = %v", err)
		}

		if _, err := proc.RefreshInto(refreshToken, &TestCustomClaims{}); !errors.Is(err, ErrRateLimitExceeded) {
			t.Fatalf("RefreshInto() err = %v, want ErrRateLimitExceeded", err)
		}
		revoked, err := proc.IsRevoked(refreshToken)
		if err != nil {
			t.Fatalf("IsRevoked error = %v", err)
		}
		if revoked {
			t.Fatal("rate-limited RefreshInto must not revoke the supplied refresh token")
		}

		clock.Advance(time.Minute + time.Second)
		if _, err := proc.RefreshInto(refreshToken, &TestCustomClaims{}); err != nil {
			t.Fatalf("RefreshInto() after refill error = %v", err)
		}
	})
}

// TestStrictTokenTypes covers Config.StrictTokenTypes: exact "access"/"refresh" routing
// with rejection of missing and unknown values (RFC 8725 §3.5 confusion resistance), the
// default posture's legacy leniency for comparison, and log-injection hygiene in the
// strict-mode error message (the echoed value is sanitized).
func TestStrictTokenTypes(t *testing.T) {
	mkToken := func(tokenType string) string {
		tt := ""
		if tokenType != "" {
			tt = `,"token_type":"` + tokenType + `"`
		}
		// exp within the 30-day revocation TTL cap so Revoke succeeds outright.
		exp := time.Now().Add(48 * time.Hour).Unix()
		payload := `{"user_id":"u1","iss":"jwt-service","exp":` + strconv.FormatInt(exp, 10) + `,"jti":"tt-jti"` + tt + `}`
		return signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, payload, testSecretKey)
	}

	t.Run("strict mode enforces exact values", func(t *testing.T) {
		proc := newTestProcessorWithConfig(t, func(c *Config) {
			c.StrictTokenTypes = true
		})
		defer func() { _ = proc.Close() }() // best-effort cleanup

		// Parse: only the exact "access" value is accepted.
		if _, err := proc.Parse(mkToken(TokenTypeAccess)); err != nil {
			t.Fatalf("Parse(access) error = %v", err)
		}
		for _, tt := range []string{TokenTypeRefresh, "", "REFRESH", "ACCESS", "login"} {
			if _, err := proc.Parse(mkToken(tt)); !errors.Is(err, ErrTokenTypeMismatch) {
				t.Errorf("Parse(token_type=%q) err = %v, want ErrTokenTypeMismatch", tt, err)
			}
		}

		// Refresh: only the exact "refresh" value is accepted.
		if _, err := proc.Refresh(mkToken(TokenTypeRefresh)); err != nil {
			t.Fatalf("Refresh(refresh) error = %v", err)
		}
		for _, tt := range []string{TokenTypeAccess, "", "ACCESS"} {
			if _, err := proc.Refresh(mkToken(tt)); !errors.Is(err, ErrTokenTypeMismatch) {
				t.Errorf("Refresh(token_type=%q) err = %v, want ErrTokenTypeMismatch", tt, err)
			}
		}

		// Revoke paths are unaffected by token_type routing.
		if err := proc.Revoke(mkToken("REFRESH")); err != nil {
			t.Errorf("Revoke(unknown token_type) error = %v, want nil", err)
		}
	})

	t.Run("default posture keeps legacy leniency", func(t *testing.T) {
		proc := newTestProcessorWithConfig(t, nil)
		defer func() { _ = proc.Close() }() // best-effort cleanup

		if _, err := proc.Parse(mkToken(TokenTypeRefresh)); !errors.Is(err, ErrTokenTypeMismatch) {
			t.Errorf("Parse(refresh) err = %v, want ErrTokenTypeMismatch (RejectRefreshAsAccess)", err)
		}
		if _, err := proc.Parse(mkToken("")); err != nil {
			t.Errorf("Parse(no token_type) error = %v, want nil", err)
		}
		if _, err := proc.Refresh(mkToken(TokenTypeAccess)); !errors.Is(err, ErrTokenTypeMismatch) {
			t.Errorf("Refresh(access) err = %v, want ErrTokenTypeMismatch", err)
		}
		if _, err := proc.Refresh(mkToken("")); err != nil {
			t.Errorf("Refresh(no token_type) error = %v, want nil", err)
		}
		if _, err := proc.Refresh(mkToken("ACCESS")); err != nil {
			t.Errorf("Refresh(unknown token_type) error = %v, want nil", err)
		}
	})

	t.Run("strict error sanitizes the echoed value", func(t *testing.T) {
		proc := newTestProcessorWithConfig(t, func(c *Config) {
			c.StrictTokenTypes = true
		})
		defer func() { _ = proc.Close() }() // best-effort cleanup

		// token_type carrying a raw newline must not reach the error text unescaped,
		// on both echo sites (Parse routing and Refresh routing).
		if _, err := proc.Parse(mkToken("x\ny")); err == nil {
			t.Fatal("Parse(newline token_type) must fail")
		} else if strings.Contains(err.Error(), "\n") {
			t.Errorf("Parse error text contains a raw newline: %q", err.Error())
		}
		if _, err := proc.Refresh(mkToken("x\ny")); err == nil {
			t.Fatal("Refresh(newline token_type) must fail")
		} else if strings.Contains(err.Error(), "\n") {
			t.Errorf("Refresh error text contains a raw newline: %q", err.Error())
		}
	})
}
