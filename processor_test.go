package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"
)

// Processor API behavior tests: lifecycle smoke, the Parse/ParseInto error
// contract, token-type enforcement, the algorithm-mismatch sentinel chain,
// and the generic custom-claims paths. Asymmetric signing lives in
// asymmetric_test.go; refresh rotation in refresh_rotation_test.go; clock
// skew and clock providers in validation_test.go.

func TestProcessorWithConfig(t *testing.T) {
	p := newTestProcessorWithConfig(t, func(c *Config) {
		c.AccessTokenTTL = 30 * time.Minute
		c.RefreshTokenTTL = 48 * time.Hour
		c.Issuer = "test-service"
		c.SigningMethod = SigningMethodHS384
	})
	defer func() { _ = p.Close() }() // best-effort cleanup

	token, err := p.Create(&Claims{UserID: "test-user", Username: "testuser"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	got, err := p.Parse(token)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if got.Issuer != "test-service" {
		t.Errorf("Issuer = %q, want %q", got.Issuer, "test-service")
	}
}

// --- Generic custom-claims paths (generic.go) ---

func TestGenericCreateAndParseToken(t *testing.T) {
	p, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	claims := &TestCustomClaims{
		UserID:  "user123",
		Email:   "test@example.com",
		IsAdmin: true,
		TeamID:  "team1",
	}

	token, err := p.Create(claims)
	if err != nil || token == "" {
		t.Fatalf("Create() = %q, err=%v", token, err)
	}

	result, err := p.ParseInto(token, &TestCustomClaims{})
	if err != nil {
		t.Fatalf("ParseInto() error = %v", err)
	}

	got := result.(*TestCustomClaims)
	if got.UserID != claims.UserID || got.Email != claims.Email || got.IsAdmin != claims.IsAdmin || got.TeamID != claims.TeamID {
		t.Errorf("claims mismatch: got %+v", got)
	}
}

func TestGenericCreateRefreshToken(t *testing.T) {
	p, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	token, err := p.CreateRefresh(&TestCustomClaims{UserID: "user123", Email: "test@example.com"})
	if err != nil {
		t.Fatalf("CreateRefresh() error = %v", err)
	}

	_, err = p.ParseInto(token, &TestCustomClaims{})
	if err != nil {
		t.Fatalf("ParseInto(refresh) error = %v", err)
	}

	// The refresh flow on custom claims: RefreshInto mints a usable access
	// token with the claims preserved.
	into := &TestCustomClaims{UserID: "user123", Email: "test@example.com"}
	newToken, err := p.RefreshInto(token, into)
	if err != nil || newToken == "" {
		t.Fatalf("RefreshInto() = %q, err=%v", newToken, err)
	}
	if _, err := p.ParseInto(newToken, &TestCustomClaims{}); err != nil {
		t.Fatalf("ParseInto(new) error = %v", err)
	}
}

func TestGenericInvalidClaims(t *testing.T) {
	p, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	tests := []struct {
		name   string
		claims *TestCustomClaims
	}{
		{"missing UserID and Email", &TestCustomClaims{}},
		{"missing Email only", &TestCustomClaims{UserID: "user1"}},
		{"missing UserID only", &TestCustomClaims{Email: "test@example.com"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := p.Create(tt.claims); err == nil {
				t.Error("Expected error for invalid claims")
			}
		})
	}
}

func TestGenericParseUnverified(t *testing.T) {
	p, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	claims := &TestCustomClaims{UserID: "user000", Email: "parse@example.com"}
	token, err := p.Create(claims)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	parsedClaims := &TestCustomClaims{}
	if err := p.ParseUnverified(token, parsedClaims); err != nil {
		t.Fatalf("ParseUnverified() error = %v", err)
	}
	if parsedClaims.UserID != claims.UserID {
		t.Errorf("UserID = %q, want %q", parsedClaims.UserID, claims.UserID)
	}

	for _, tc := range []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"malformed", "malformed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := p.ParseUnverified(tc.token, &Claims{}); err == nil {
				t.Error("Expected error")
			}
		})
	}
}

// TestGenericExpiredToken covers expiry rejection on the custom-claims path.
// The past ExpiresAt is set before Create; applySigningDefaults only fills
// zero-valued registered fields, so the stale timestamp survives issuance.
func TestGenericExpiredToken(t *testing.T) {
	p, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	claims := &TestCustomClaims{
		UserID: "expired-user",
		Email:  "expired@example.com",
		RegisteredClaims: RegisteredClaims{
			ExpiresAt: NewNumericDate(time.Now().Add(-1 * time.Hour)),
		},
	}

	token, err := p.Create(claims)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	_, err = p.ParseInto(token, &TestCustomClaims{})
	if err == nil {
		t.Fatal("Expired token should not be valid")
	}
	if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("Expected ErrTokenExpired, got %v", err)
	}
}

func TestGenericCustomStore(t *testing.T) {
	p := newTestProcessorWithConfig(t, func(c *Config) {
		c.Blacklist = BlacklistConfig{Store: newTestMockStore()}
	})
	defer func() { _ = p.Close() }() // best-effort cleanup

	token, err := p.Create(&TestCustomClaims{UserID: "store-user", Email: "store@example.com"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	_, err = p.ParseInto(token, &TestCustomClaims{})
	if err != nil {
		t.Fatalf("ParseInto() error = %v", err)
	}
}

// --- Parse / ParseInto ---

// TestParse covers the Parse error contract: round trip plus the documented
// error conditions, each reachable via errors.Is on the returned sentinel.
func TestParse(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	token, err := p.Create(&Claims{UserID: "parse-user", Username: "test"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	claims, err := p.Parse(token)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if claims.UserID != "parse-user" {
		t.Errorf("claims.UserID = %q, want %q", claims.UserID, "parse-user")
	}

	// Foreign processor (different key) and past-clock issuer (exp = then+15m,
	// verified against the system clock) supply the rejection fixtures.
	foreign, err := newTestProcessor(foreignSecretKey)
	if err != nil {
		t.Fatalf("New(foreign) error = %v", err)
	}
	defer func() { _ = foreign.Close() }() // best-effort cleanup
	foreignToken, err := foreign.Create(&Claims{UserID: "foreign", Username: "test"})
	if err != nil {
		t.Fatalf("foreign.Create() error = %v", err)
	}

	pastIssuer := newTestProcessorWithConfig(t, func(c *Config) {
		c.Clock = FixedClock{T: time.Now().Add(-2 * time.Hour)}
	})
	defer func() { _ = pastIssuer.Close() }() // best-effort cleanup
	expiredToken, err := pastIssuer.Create(&Claims{UserID: "expired", Username: "test"})
	if err != nil {
		t.Fatalf("pastIssuer.Create() error = %v", err)
	}

	revokedToken, err := p.Create(&Claims{UserID: "revoked", Username: "test"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := p.Revoke(revokedToken); err != nil {
		t.Fatalf("Revoke() error = %v", err)
	}

	cases := []struct {
		name    string
		token   string
		wantErr error
	}{
		{"empty", "", ErrEmptyToken},
		{"malformed", "invalid.token.format", ErrInvalidToken},
		{"wrong key", foreignToken, ErrInvalidToken},
		{"expired", expiredToken, ErrTokenExpired},
		{"revoked", revokedToken, ErrTokenRevoked},
	}
	for _, tc := range cases {
		if _, err := p.Parse(tc.token); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: errors.Is(err, %v) = false, err = %v", tc.name, tc.wantErr, err)
		}
	}
}

// TestParseInto covers the custom-claims variant of Parse.
func TestParseInto(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	token, err := p.Create(&TestCustomClaims{UserID: "into-user", Email: "into@example.com", IsAdmin: true})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	result, err := p.ParseInto(token, &TestCustomClaims{})
	if err != nil {
		t.Fatalf("ParseInto() error = %v", err)
	}
	got := result.(*TestCustomClaims)
	if got.UserID != "into-user" || got.Email != "into@example.com" || !got.IsAdmin {
		t.Errorf("ParseInto() = %+v, want UserID/Email/IsAdmin preserved", got)
	}

	// Tamper with the signature segment (the classic forgery: replace the
	// third part of a otherwise-valid token) and reject.
	dot1 := strings.Index(token, ".")
	dot2 := strings.Index(token[dot1+1:], ".") + dot1 + 1
	tampered := token[:dot2+1] + "aW52YWxpZHNpZw"

	cases := []struct {
		name    string
		token   string
		wantErr error
	}{
		{"empty", "", ErrEmptyToken},
		{"malformed", "invalid.token.format", ErrInvalidToken},
		{"tampered signature", tampered, ErrInvalidToken},
	}
	for _, tc := range cases {
		if _, err := p.ParseInto(tc.token, &TestCustomClaims{}); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: errors.Is(err, %v) = false, err = %v", tc.name, tc.wantErr, err)
		}
	}
}

// TestRejectRefreshAsAccess covers the opt-in token-type enforcement across
// every parse entry point: by default a refresh token still passes
// (historical behavior); with RejectRefreshAsAccess it is rejected with
// ErrTokenTypeMismatch, while access tokens and the Refresh flow keep working.
func TestRejectRefreshAsAccess(t *testing.T) {
	proc := newTestProcessorWithConfig(t, nil)
	defer func() { _ = proc.Close() }() // best-effort cleanup

	refresh, err := proc.CreateRefresh(&Claims{UserID: "rta-user", Username: "test"})
	if err != nil {
		t.Fatalf("CreateRefresh() error = %v", err)
	}
	if _, err := proc.Parse(refresh); err != nil {
		t.Errorf("default: refresh token should pass Parse, err=%v", err)
	}

	rejecting := newTestProcessorWithConfig(t, func(c *Config) { c.RejectRefreshAsAccess = true })
	defer func() { _ = rejecting.Close() }() // best-effort cleanup

	paths := []struct {
		name  string
		check func(p *Processor, tok string) error
	}{
		{"Parse", func(p *Processor, tok string) error {
			_, err := p.Parse(tok)
			return err
		}},
		{"ParseInto", func(p *Processor, tok string) error {
			_, err := p.ParseInto(tok, &Claims{})
			return err
		}},
	}
	for _, tc := range paths {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.check(rejecting, refresh); !errors.Is(err, ErrTokenTypeMismatch) {
				t.Errorf("%s: errors.Is(err, ErrTokenTypeMismatch) = false, err = %v", tc.name, err)
			}
		})
	}

	// Access tokens must still pass on the rejecting processor.
	access, err := rejecting.Create(&Claims{UserID: "rta-user", Username: "test"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := rejecting.Parse(access); err != nil {
		t.Errorf("access token should pass, err=%v", err)
	}

	// The refresh flow itself is unaffected by the flag.
	if _, err := rejecting.Refresh(refresh); err != nil {
		t.Errorf("Refresh() should still accept its refresh token: %v", err)
	}
}

// TestParseAlgorithmMismatchSentinel locks the documented error contract:
// the verify paths must return an error matching both ErrInvalidToken and
// ErrAlgorithmMismatch via errors.Is.
//
// Regression guard: the parse layer returns the internal sentinel, and the
// processor used to wrap it with %v, which dropped it from the error chain —
// errors.Is(err, ErrAlgorithmMismatch) was always false despite the godoc
// promising that sentinel on Parse/ParseInto/Refresh.
func TestParseAlgorithmMismatchSentinel(t *testing.T) {
	proc256 := newTestProcessorWithConfig(t, nil)
	defer func() { _ = proc256.Close() }() // best-effort cleanup

	token, err := proc256.Create(&Claims{UserID: "alg-mismatch", Username: "test"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	proc384 := newTestProcessorWithConfig(t, func(c *Config) { c.SigningMethod = SigningMethodHS384 })
	defer func() { _ = proc384.Close() }() // best-effort cleanup

	_, err = proc384.Parse(token)
	if err == nil {
		t.Fatal("Parse should fail on algorithm mismatch")
	}
	if !errors.Is(err, ErrAlgorithmMismatch) {
		t.Errorf("Parse: errors.Is(err, ErrAlgorithmMismatch) = false, err = %v", err)
	}
	if !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Parse: errors.Is(err, ErrInvalidToken) = false, err = %v", err)
	}

	_, err = proc384.ParseInto(token, &Claims{})
	if err == nil {
		t.Fatal("ParseInto should fail on algorithm mismatch")
	}
	if !errors.Is(err, ErrAlgorithmMismatch) {
		t.Errorf("ParseInto: errors.Is(err, ErrAlgorithmMismatch) = false, err = %v", err)
	}

	_, err = proc384.Refresh(token)
	if err == nil {
		t.Fatal("Refresh should fail on algorithm mismatch")
	}
	if !errors.Is(err, ErrAlgorithmMismatch) {
		t.Errorf("Refresh: errors.Is(err, ErrAlgorithmMismatch) = false, err = %v", err)
	}
}

// TestHostileTokenRejection merges the hostile-token matrices: header
// algorithm confusion (none/empty/weak), hostile token strings (null/control
// bytes, oversized, script injection) and an extremely long token. Parse
// must reject all of them without panicking.
func TestHostileTokenRejection(t *testing.T) {
	p, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	tokens := []struct {
		name  string
		token string
	}{
		// Pre-baked headers claiming algorithms the processor does not expect.
		{"none algorithm", "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyX2lkIjoidGVzdCJ9."},
		{"empty algorithm", "eyJhbGciOiIiLCJ0eXAiOiJKV1QifQ.eyJ1c2VyX2lkIjoidGVzdCJ9.invalid"},
		{"weak algorithm", "eyJhbGciOiJIUzEiLCJ0eXAiOiJKV1QifQ.eyJ1c2VyX2lkIjoidGVzdCJ9.invalid"},
		// Hostile token strings.
		{"null bytes", "token\x00with\x00nulls"},
		{"control chars", "token\x01with\x02control\x03chars"},
		{"very long", strings.Repeat("a", 20000)},
		{"XSS in token", "<script>alert('xss')</script>.payload.sig"},
		{"extremely long", strings.Repeat("a", 200000) + ".b.c"},
	}

	for _, tt := range tokens {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := p.Parse(tt.token); err == nil {
				t.Errorf("Parse should reject %s token", tt.name)
			}
		})
	}

	// Exact size-cap boundary: internal maxTokenLength is 131072, enforced as
	// a strict greater-than, so 131073 is the smallest rejected length. The
	// internal error surfaces wrapped under ErrInvalidToken (double-%w).
	const sizeCap = 131072
	if _, err := p.Parse(strings.Repeat("a", sizeCap+1)); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("size cap + 1: errors.Is(err, ErrInvalidToken) = false, err = %v", err)
	}
}

// --- Error and config-gate contracts ---

func TestErrorTypes(t *testing.T) {
	baseErr := errors.New("base error")
	valErr := &ValidationError{Field: "username", Message: "invalid format", Err: baseErr}

	want := "validation failed for field 'username': invalid format: base error"
	if valErr.Error() != want {
		t.Errorf("Error() = %q, want %q", valErr.Error(), want)
	}
	if valErr.Unwrap() != baseErr {
		t.Errorf("Unwrap() = %v, want %v", valErr.Unwrap(), baseErr)
	}

	valErr2 := &ValidationError{Field: "email", Message: "required"}
	if valErr2.Unwrap() != nil {
		t.Error("Unwrap() should return nil when Err is nil")
	}
}

// TestRefreshErrors covers the Refresh error matrix. Cases with a nil wantErr
// assert only that an error is returned (the parse layer's sentinel varies).
func TestRefreshErrors(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	cases := []struct {
		name    string
		token   string
		wantErr error
	}{
		{"empty", "", ErrEmptyToken},
		{"malformed", "malformed", nil},
		{"invalid", "invalid.token.string", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.Refresh(tc.token)
			if tc.wantErr != nil {
				if err != tc.wantErr {
					t.Errorf("Expected %v, got %v", tc.wantErr, err)
				}
				return
			}
			if err == nil {
				t.Error("Expected error")
			}
		})
	}
}

// TestRegisteredClaimsGates covers the issuer check on Parse. The NotBefore
// gate lives in TestClockSkew (nbf-future cases); the audience gate in
// TestAudienceGate.
func TestRegisteredClaimsGates(t *testing.T) {
	t.Run("IssuerMismatch", func(t *testing.T) {
		issuerA := newTestProcessorWithConfig(t, func(c *Config) { c.Issuer = "issuer-A" })
		defer func() { _ = issuerA.Close() }() // best-effort cleanup
		token, err := issuerA.Create(&Claims{UserID: "issuer-user", Username: "test"})
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}

		issuerB := newTestProcessorWithConfig(t, func(c *Config) { c.Issuer = "issuer-B" })
		defer func() { _ = issuerB.Close() }() // best-effort cleanup

		if _, err := issuerB.Parse(token); !errors.Is(err, ErrTokenInvalidIssuer) {
			t.Errorf("mismatched issuer: errors.Is(err, ErrTokenInvalidIssuer) = false, err = %v", err)
		}
	})
}

// TestAudienceGate covers the ErrTokenInvalidAudience contract end to end:
// with ExpectedAudience configured, a token whose aud does not contain that
// value is rejected on every entry point that runs registered-claims
// validation — Parse, ParseInto, Refresh, and the shared revoke-path gate
// (Revoke/IsRevoked) — while a matching audience in any array position
// passes. This sentinel previously had zero test references.
func TestAudienceGate(t *testing.T) {
	p := newTestProcessorWithConfig(t, func(c *Config) { c.ExpectedAudience = "api-v1" })
	defer func() { _ = p.Close() }() // best-effort cleanup

	mint := func(t *testing.T, aud []string) string {
		t.Helper()
		claims := &Claims{
			UserID:           "aud-user",
			Username:         "test",
			RegisteredClaims: RegisteredClaims{Audience: aud},
		}
		if aud == nil {
			// Create omits an empty aud; sign without registered defaults so
			// the issuer still matches but jti/exp are absent — Parse reaches
			// the audience gate before any of that matters.
			claims.Issuer = p.issuer
			tok, err := p.signClaims(claims)
			if err != nil {
				t.Fatalf("signClaims: %v", err)
			}
			return tok
		}
		tok, err := p.Create(claims)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		return tok
	}

	t.Run("missing aud rejected", func(t *testing.T) {
		if _, err := p.Parse(mint(t, nil)); !errors.Is(err, ErrTokenInvalidAudience) {
			t.Errorf("errors.Is(err, ErrTokenInvalidAudience) = false, err = %v", err)
		}
	})

	t.Run("wrong aud rejected", func(t *testing.T) {
		if _, err := p.Parse(mint(t, []string{"other-api"})); !errors.Is(err, ErrTokenInvalidAudience) {
			t.Errorf("errors.Is(err, ErrTokenInvalidAudience) = false, err = %v", err)
		}
	})

	t.Run("empty-string aud element rejected", func(t *testing.T) {
		if _, err := p.Parse(mint(t, []string{""})); !errors.Is(err, ErrTokenInvalidAudience) {
			t.Errorf("errors.Is(err, ErrTokenInvalidAudience) = false, err = %v", err)
		}
	})

	t.Run("match in non-first position accepted", func(t *testing.T) {
		if _, err := p.Parse(mint(t, []string{"mobile-app", "api-v1"})); err != nil {
			t.Errorf("aud containing the expected value in a later slot must pass, err = %v", err)
		}
	})

	t.Run("revoke path shares the gate", func(t *testing.T) {
		wrong := mint(t, []string{"other-api"})
		if err := p.Revoke(wrong); !errors.Is(err, ErrTokenInvalidAudience) {
			t.Errorf("Revoke: errors.Is(err, ErrTokenInvalidAudience) = false, err = %v", err)
		}
		if _, err := p.IsRevoked(wrong); !errors.Is(err, ErrTokenInvalidAudience) {
			t.Errorf("IsRevoked: errors.Is(err, ErrTokenInvalidAudience) = false, err = %v", err)
		}
	})

	t.Run("refresh path", func(t *testing.T) {
		refresh, err := p.CreateRefresh(&Claims{
			UserID:           "aud-refresh",
			Username:         "test",
			RegisteredClaims: RegisteredClaims{Audience: []string{"other-api"}},
		})
		if err != nil {
			t.Fatalf("CreateRefresh: %v", err)
		}
		if _, err := p.Refresh(refresh); !errors.Is(err, ErrTokenInvalidAudience) {
			t.Errorf("Refresh: errors.Is(err, ErrTokenInvalidAudience) = false, err = %v", err)
		}
	})
}

// TestRefreshUnknownTokenType pins the exact-match semantics of the refresh
// token-type gate: only TokenTypeAccess is rejected as "got access token";
// any other value (here an arbitrary string) is treated as non-access and
// proceeds through the refresh flow.
func TestRefreshUnknownTokenType(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	claims := &Claims{
		UserID:   "weird-type",
		Username: "test",
		RegisteredClaims: RegisteredClaims{
			Issuer:    p.issuer,
			ExpiresAt: NewNumericDate(time.Now().Add(time.Hour)),
			TokenType: "weird",
		},
	}
	token, err := p.signClaims(claims)
	if err != nil {
		t.Fatalf("signClaims: %v", err)
	}

	access, err := p.Refresh(token)
	if err != nil {
		t.Fatalf("unknown token_type must not be rejected as an access token, err = %v", err)
	}
	if _, err := p.Parse(access); err != nil {
		t.Errorf("minted token should parse, err = %v", err)
	}
}

// TestSignClaimsDefensiveBranches covers signClaims' constructor-guaranteed
// invariants (non-nil method impl, non-nil key) as returned errors rather
// than panics, reachable only by direct field mutation.
func TestSignClaimsDefensiveBranches(t *testing.T) {
	t.Run("nil signing method", func(t *testing.T) {
		processor, err := newTestProcessor(testSecretKey)
		if err != nil {
			t.Fatalf("Failed to create processor: %v", err)
		}
		defer func() { _ = processor.Close() }() // best-effort cleanup

		method := processor.signingMethodImpl
		processor.signingMethodImpl = nil
		defer func() { processor.signingMethodImpl = method }()

		if _, err := processor.signClaims(&Claims{UserID: "u"}); err == nil {
			t.Error("signClaims with nil method impl should fail")
		}
	})

	t.Run("nil HMAC secret", func(t *testing.T) {
		processor, err := newTestProcessor(testSecretKey)
		if err != nil {
			t.Fatalf("Failed to create processor: %v", err)
		}
		defer func() { _ = processor.Close() }() // best-effort cleanup

		key := processor.secretKey
		processor.secretKey = nil
		defer func() { processor.secretKey = key }()

		if _, err := processor.signClaims(&Claims{UserID: "u"}); err == nil {
			t.Error("signClaims with nil HMAC secret should fail")
		}
	})

	t.Run("nil asymmetric key", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("Failed to generate RSA key: %v", err)
		}
		cfg := DefaultConfig()
		cfg.SigningKey = rsaKey
		cfg.SigningMethod = SigningMethodRS256
		processor, err := New(cfg)
		if err != nil {
			t.Fatalf("Failed to create processor: %v", err)
		}
		defer func() { _ = processor.Close() }() // best-effort cleanup

		key := processor.asymmetricKey
		processor.asymmetricKey = nil
		defer func() { processor.asymmetricKey = key }()

		if _, err := processor.signClaims(&Claims{UserID: "u"}); err == nil {
			t.Error("signClaims with nil asymmetric key should fail")
		}
	})
}

// descriptiveClaims is a custom claims type whose Validate() returns a
// descriptive error (NOT the ErrInvalidClaims sentinel), matching the pattern
// documented on Claims.Validate. It is used to verify the generic paths
// (ParseInto/RefreshInto) wrap claims failures in ErrInvalidClaims so
// errors.Is(err, ErrInvalidClaims) holds symmetrically with Parse/Refresh.
// Returning a non-sentinel error is essential: a type that returns the sentinel
// itself would satisfy errors.Is regardless of whether the wrap is present.
type descriptiveClaims struct {
	UserID string `json:"user_id,omitempty"`
	RegisteredClaims
}

func (c *descriptiveClaims) GetRegisteredClaims() *RegisteredClaims {
	return &c.RegisteredClaims
}

// Validate returns a descriptive error when UserID is empty.
func (c *descriptiveClaims) Validate() error {
	if c.UserID == "" {
		return errors.New("user_id is required")
	}
	return nil
}

// TestParseClaimsFailureWrapsSentinel guards the contract documented in the
// README: errors.Is(err, jwt.ErrInvalidClaims) must hold for claims-validation
// failures on the Parse path, not just Create. Create blocks empty claims, so
// we sign an otherwise-impossible empty-claims token via the unexported signer to
// drive validateTokenFully's claims.Validate() branch.
func TestParseClaimsFailureWrapsSentinel(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	// Empty user fields but a matching issuer, so validateRegistered does not
	// short-circuit and we reach claims.Validate(). Bypasses Create validation
	// but carries a valid signature so only claims.Validate() fails.
	claims := &Claims{}
	claims.Issuer = processor.issuer
	token, err := processor.signClaims(claims)
	if err != nil {
		t.Fatalf("signClaims failed: %v", err)
	}

	_, err = processor.Parse(token)
	if err == nil {
		t.Fatal("Expected error for token with empty claims")
	}
	if !errors.Is(err, ErrInvalidClaims) {
		t.Errorf("Parse claims failure must wrap ErrInvalidClaims; got %v", err)
	}
}

// TestParseIntoClaimsFailureWrapsSentinel is the ParseInto counterpart to
// TestParseClaimsFailureWrapsSentinel. It verifies that a claims-validation
// failure on the generic ParseInto path wraps ErrInvalidClaims, restoring
// errors.Is(err, ErrInvalidClaims) symmetry with the built-in Parse path.
func TestParseIntoClaimsFailureWrapsSentinel(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	// Empty UserID so descriptiveClaims.Validate() returns a descriptive error;
	// matching issuer so validateRegistered does not short-circuit. Signed
	// directly (bypassing Create's validation) with a valid signature so only
	// claims.Validate() fails inside validateCustomTokenFully.
	claims := &descriptiveClaims{}
	claims.Issuer = processor.issuer
	token, err := processor.signClaims(claims)
	if err != nil {
		t.Fatalf("signClaims failed: %v", err)
	}

	_, err = processor.ParseInto(token, &descriptiveClaims{})
	if err == nil {
		t.Fatal("Expected error for token with empty claims")
	}
	if !errors.Is(err, ErrInvalidClaims) {
		t.Errorf("ParseInto claims failure must wrap ErrInvalidClaims; got %v", err)
	}
}

// TestRefreshIntoClaimsFailureWrapsSentinel mirrors the above for the
// RefreshInto path: a refresh-token claims-validation failure must wrap
// ErrInvalidClaims, symmetric with the built-in Refresh path.
func TestRefreshIntoClaimsFailureWrapsSentinel(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	// Marked as refresh so the TokenTypeAccess guard does not fire; the empty
	// UserID still makes claims.Validate() fail first inside
	// validateCustomTokenFully.
	claims := &descriptiveClaims{}
	claims.Issuer = processor.issuer
	claims.TokenType = TokenTypeRefresh
	token, err := processor.signClaims(claims)
	if err != nil {
		t.Fatalf("signClaims failed: %v", err)
	}

	_, err = processor.RefreshInto(token, &descriptiveClaims{})
	if err == nil {
		t.Fatal("Expected error for refresh token with empty claims")
	}
	if !errors.Is(err, ErrInvalidClaims) {
		t.Errorf("RefreshInto claims failure must wrap ErrInvalidClaims; got %v", err)
	}
}

// TestRequireExpiration covers the Config.RequireExpiration toggle: a token
// lacking exp is rejected when the flag is on, accepted when off, and exp-bearing
// tokens validate normally either way. Tokens are crafted via signClaims (which
// does not auto-fill exp, unlike Create) so the no-exp case is reachable.
func TestRequireExpiration(t *testing.T) {
	// A signed token whose payload carries no exp (NumericDate{} marshals to null).
	// Issuer is set to match the processor so the issuer check does not short-circuit
	// the test before validateRegistered's exp gate is evaluated.
	noExpToken := func(t *testing.T, p *Processor) string {
		t.Helper()
		tok, err := p.signClaims(&Claims{UserID: "no-exp-user", RegisteredClaims: RegisteredClaims{Issuer: p.issuer}})
		if err != nil {
			t.Fatalf("signClaims failed: %v", err)
		}
		return tok
	}

	t.Run("rejects no-exp token when enabled", func(t *testing.T) {
		p := newTestProcessorWithConfig(t, func(c *Config) { c.RequireExpiration = true })
		defer func() { _ = p.Close() }()
		_, err := p.Parse(noExpToken(t, p))
		if err == nil {
			t.Error("token without exp must be rejected when RequireExpiration is on")
		}
		if !errors.Is(err, ErrExpirationRequired) {
			t.Errorf("expected ErrExpirationRequired, got %v", err)
		}
	})

	t.Run("accepts no-exp token when disabled", func(t *testing.T) {
		p := newTestProcessorWithConfig(t, nil)
		defer func() { _ = p.Close() }()
		if _, err := p.Parse(noExpToken(t, p)); err != nil {
			t.Errorf("token without exp should parse when RequireExpiration is off; err=%v", err)
		}
	})

	t.Run("exp-bearing token validates when enabled", func(t *testing.T) {
		p := newTestProcessorWithConfig(t, func(c *Config) { c.RequireExpiration = true })
		defer func() { _ = p.Close() }()
		token, err := p.Create(&Claims{UserID: "with-exp-user"})
		if err != nil {
			t.Fatalf("Create failed: %v", err)
		}
		if _, err := p.Parse(token); err != nil {
			t.Errorf("exp-bearing token should parse; err=%v", err)
		}
	})
}

// --- Boundary additions: token-type guard, TokenManager facade contract ---

// TestRefreshRejectsAccessToken covers the token-type guard on both refresh
// entry points: access tokens cannot mint new tokens.
func TestRefreshRejectsAccessToken(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	access, err := p.Create(&Claims{UserID: "type-guard", Username: "test"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := p.Refresh(access); !errors.Is(err, ErrTokenTypeMismatch) {
		t.Errorf("Refresh(access): errors.Is(err, ErrTokenTypeMismatch) = false, err = %v", err)
	}

	custom := &TestCustomClaims{UserID: "type-guard", Email: "tg@example.com"}
	accessCustom, err := p.Create(custom)
	if err != nil {
		t.Fatalf("Create(custom) error = %v", err)
	}
	if _, err := p.RefreshInto(accessCustom, &TestCustomClaims{UserID: "type-guard", Email: "tg@example.com"}); !errors.Is(err, ErrTokenTypeMismatch) {
		t.Errorf("RefreshInto(access): errors.Is(err, ErrTokenTypeMismatch) = false, err = %v", err)
	}
}

// TestTokenManagerInterfaceContract exercises the aggregate TokenManager
// facade: all eleven methods through the interface variable, so the compile
// assertion in interfaces.go is backed by a behavioral one.
func TestTokenManagerInterfaceContract(t *testing.T) {
	p := newTestProcessorWithConfig(t, func(c *Config) { c.Blacklist = DefaultBlacklistConfig() })

	var tm TokenManager = p
	claims := Claims{UserID: "iface", Username: "test"}

	token, err := tm.Create(&claims)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	got, err := tm.Parse(token)
	if err != nil || got.UserID != claims.UserID {
		t.Fatalf("Parse() = %v, err=%v", got.UserID, err)
	}

	refresh, err := tm.CreateRefresh(&claims)
	if err != nil {
		t.Fatalf("CreateRefresh() error = %v", err)
	}

	if _, err := tm.ParseInto(token, &Claims{}); err != nil {
		t.Errorf("ParseInto() error = %v", err)
	}

	newToken, err := tm.Refresh(refresh)
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if _, err := tm.Parse(newToken); err != nil {
		t.Errorf("Parse(refreshed) error = %v", err)
	}

	if _, err := tm.RefreshInto(refresh, &claims); err != nil {
		t.Errorf("RefreshInto() error = %v", err)
	}

	if err := tm.ParseUnverified(token, &Claims{}); err != nil {
		t.Errorf("ParseUnverified() error = %v", err)
	}

	if err := tm.Revoke(token); err != nil {
		t.Fatalf("Revoke() error = %v", err)
	}
	revoked, err := tm.IsRevoked(token)
	if err != nil || !revoked {
		t.Errorf("IsRevoked() = %v, %v; want true, nil", revoked, err)
	}

	if tm.IsClosed() {
		t.Error("IsClosed() before Close = true, want false")
	}
	if err := tm.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if !tm.IsClosed() {
		t.Error("IsClosed() after Close = false, want true")
	}
}
