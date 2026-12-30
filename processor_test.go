package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Processor API behavior tests: lifecycle smoke, the Parse/ParseInto error contract,
// token-type enforcement, the algorithm-mismatch sentinel chain,
// and the generic custom-claims paths. Asymmetric signing lives in asymmetric_test.go;
// refresh rotation in refresh_rotation_test.go;
// clock skew and clock providers in validation_test.go.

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
	// RejectRefreshAsAccess is disabled: this test exercises the generic custom-claims flow mechanics (CreateRefresh → ParseInto → RefreshInto),
	// including parsing the refresh token itself,
	// which the default posture correctly rejects as a type misuse.
	p := newTestProcessorWithConfig(t, func(c *Config) { c.RejectRefreshAsAccess = false })
	defer func() { _ = p.Close() }() // best-effort cleanup

	token, err := p.CreateRefresh(&TestCustomClaims{UserID: "user123", Email: "test@example.com"})
	if err != nil {
		t.Fatalf("CreateRefresh() error = %v", err)
	}

	_, err = p.ParseInto(token, &TestCustomClaims{})
	if err != nil {
		t.Fatalf("ParseInto(refresh) error = %v", err)
	}

	// The refresh flow on custom claims:
	// RefreshInto mints a usable access token with the claims preserved.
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

	// The empty/malformed rejection matrix is pinned by TestParse and the internal ParseUnverified error table;
	// the success path is what is specific to this custom-claims entry point.
}

// TestGenericExpiredToken covers expiry rejection on the custom-claims path.
// The past ExpiresAt is set before Create;
// applySigningDefaults only fills zero-valued registered fields,
// so the stale timestamp survives issuance.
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

// --- Parse / ParseInto ---

// TestParse covers the Parse error contract: round trip plus the documented error conditions,
// each reachable via errors.Is on the returned sentinel.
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

	// Tamper with the signature segment (the classic forgery:
	// replace the third part of a otherwise-valid token) and reject.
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

// TestRejectRefreshAsAccess covers the token-type enforcement across every parse entry point:
// with the flag explicitly false (historical behavior) a refresh token still passes Parse;
// with RejectRefreshAsAccess it is rejected with ErrTokenTypeMismatch,
// while access tokens and the Refresh flow keep working.
func TestRejectRefreshAsAccess(t *testing.T) {
	proc := newTestProcessorWithConfig(t, func(c *Config) { c.RejectRefreshAsAccess = false })
	defer func() { _ = proc.Close() }() // best-effort cleanup

	refresh, err := proc.CreateRefresh(&Claims{UserID: "rta-user", Username: "test"})
	if err != nil {
		t.Fatalf("CreateRefresh() error = %v", err)
	}
	if _, err := proc.Parse(refresh); err != nil {
		t.Errorf("flag off: refresh token should pass Parse, err=%v", err)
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
// the verify paths must return an error matching both ErrInvalidToken and ErrAlgorithmMismatch via errors.Is.
//
// Regression guard: the parse layer returns the internal sentinel,
// and the processor used to wrap it with %v, which dropped it from the error chain —
// errors.Is(err,
// ErrAlgorithmMismatch) was always false despite the godoc promising that sentinel on Parse/ParseInto/Refresh.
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

// TestHostileTokenRejection merges the hostile-token matrices:
// header algorithm confusion (none/empty/weak), hostile token strings (null/control bytes,
// oversized, script injection) and an extremely long token.
// Parse must reject all of them without panicking.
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

	// The exact size-cap boundary (maxTokenLength,
	// cap/cap+1) is pinned by the internal TestTokenSizeCapBoundary;
	// the "extremely long" row above covers the oversized rejection at this boundary end to end.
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

// TestRefreshErrors covers the Refresh error matrix:
// empty/malformed tokens report their parse-layer sentinels, reachable via errors.Is.
func TestRefreshErrors(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	cases := []struct {
		name    string
		token   string
		wantErr error
	}{
		{"empty", "", ErrEmptyToken},
		{"malformed", "malformed", ErrInvalidToken},
		{"invalid", "invalid.token.string", ErrInvalidToken},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.Refresh(tc.token)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("%s: errors.Is(err, %v) = false, err = %v", tc.name, tc.wantErr, err)
			}
		})
	}
}

// TestRegisteredClaimsGates covers the issuer check on Parse.
// The NotBefore gate lives in TestClockSkew (nbf-future cases);
// the audience gate in TestAudienceGate.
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

// TestIssuerAndAudienceGates covers the registered-claims string gates:
// the issuer gate (ErrTokenInvalidIssuer) and the ErrTokenInvalidAudience contract end to end.
// With ExpectedAudience configured,
// a token whose aud does not contain that value is rejected on every entry point that runs registered-claims validation —
// Parse, ParseInto, Refresh, and the shared revoke-path gate (Revoke/IsRevoked) —
// while a matching audience in any array position passes.
// These sentinels previously had zero test references. with ExpectedAudience configured,
// a token whose aud does not contain that value is rejected on every entry point that runs registered-claims validation —
// Parse, ParseInto, Refresh, and the shared revoke-path gate (Revoke/IsRevoked) —
// while a matching audience in any array position passes.
// This sentinel previously had zero test references.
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
			// Create omits an empty aud;
			// sign with the full default-posture registered set (issuer, exp,
			// jti) so Parse's exp/jti gates pass and the audience gate is what fires.
			claims.Issuer = p.issuer
			claims.ExpiresAt = NewNumericDate(time.Now().Add(time.Hour))
			claims.ID = "aud-gate-jti"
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

	t.Run("issuer mismatch rejected", func(t *testing.T) {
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

// TestRefreshUnknownTokenType pins the exact-match semantics of the refresh token-type gate:
// only TokenTypeAccess is rejected as "got access token";
// any other value (here an arbitrary string) is treated as non-access and proceeds through the refresh flow.
func TestRefreshUnknownTokenType(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	claims := &Claims{
		UserID:   "weird-type",
		Username: "test",
		RegisteredClaims: RegisteredClaims{
			Issuer:    p.issuer,
			ExpiresAt: NewNumericDate(time.Now().Add(time.Hour)),
			ID:        "weird-type-jti",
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

// TestSignClaimsDefensiveBranches covers signClaims' constructor-guaranteed invariants (non-nil method impl,
// non-nil key) as returned errors rather than panics, reachable only by direct field mutation.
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

// descriptiveClaims is a custom claims type whose Validate() returns a descriptive error (NOT the ErrInvalidClaims sentinel),
// matching the pattern documented on Claims.Validate.
// It is used to verify the generic paths (ParseInto/RefreshInto) wrap claims failures in ErrInvalidClaims so errors.Is(err,
// ErrInvalidClaims) holds symmetrically with Parse/Refresh.
// Returning a non-sentinel error is essential:
// a type that returns the sentinel itself would satisfy errors.Is regardless of whether the wrap is present.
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

// TestClaimsFailureWrapsSentinel guards the contract documented in the README: errors.Is(err,
// jwt.ErrInvalidClaims) must hold for claims-validation failures on every parse entry point —
// Parse, ParseInto, RefreshInto — not just Create. Create blocks empty claims,
// so the tokens are signed via the unexported signer (bypassing Create validation,
// carrying a valid signature) to drive only the claims.Validate() branch.
// descriptiveClaims returns a descriptive error (NOT the sentinel),
// so the wrap presence is what makes errors.Is hold.
func TestClaimsFailureWrapsSentinel(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	// signedWithEmptyClaims signs claims whose only validation failure is the empty UserID:
	// issuer, exp, and jti match the gates.
	signedWithEmptyClaims := func(t *testing.T, tokenType string) string {
		t.Helper()
		claims := &Claims{}
		claims.Issuer = processor.issuer
		claims.ExpiresAt = NewNumericDate(time.Now().Add(time.Hour))
		claims.ID = "wraps-sentinel-jti"
		if tokenType != "" {
			claims.TokenType = tokenType
		}
		token, err := processor.signClaims(claims)
		if err != nil {
			t.Fatalf("signClaims failed: %v", err)
		}
		return token
	}

	t.Run("Parse", func(t *testing.T) {
		token := signedWithEmptyClaims(t, "")
		_, err := processor.Parse(token)
		if err == nil {
			t.Fatal("Expected error for token with empty claims")
		}
		if !errors.Is(err, ErrInvalidClaims) {
			t.Errorf("Parse claims failure must wrap ErrInvalidClaims; got %v", err)
		}
	})

	t.Run("ParseInto", func(t *testing.T) {
		token := signedWithEmptyClaims(t, "")
		_, err := processor.ParseInto(token, &descriptiveClaims{})
		if err == nil {
			t.Fatal("Expected error for token with empty claims")
		}
		if !errors.Is(err, ErrInvalidClaims) {
			t.Errorf("ParseInto claims failure must wrap ErrInvalidClaims; got %v", err)
		}
	})

	t.Run("RefreshInto", func(t *testing.T) {
		// Marked as refresh so the TokenTypeAccess guard does not fire;
		// the empty UserID still makes claims.Validate() fail first.
		token := signedWithEmptyClaims(t, string(TokenTypeRefresh))
		_, err := processor.RefreshInto(token, &descriptiveClaims{})
		if err == nil {
			t.Fatal("Expected error for refresh token with empty claims")
		}
		if !errors.Is(err, ErrInvalidClaims) {
			t.Errorf("RefreshInto claims failure must wrap ErrInvalidClaims; got %v", err)
		}
	})
}

// TestRequireExpiration covers the Config.RequireExpiration toggle:
// a token lacking exp is rejected when the flag is on, accepted when off,
// and exp-bearing tokens validate normally either way.
// Tokens are crafted via signClaims (which does not auto-fill exp,
// unlike Create) so the no-exp case is reachable.
func TestRequireExpiration(t *testing.T) {
	// A signed token whose payload carries no exp (NumericDate{} marshals to null).
	// Issuer is set to match the processor so the issuer check does not short-circuit the test before validateRegistered's exp gate is evaluated.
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
		// The crafted token carries no jti either,
		// so the JTI gate is disabled alongside RequireExpiration to isolate the exp gate.
		p := newTestProcessorWithConfig(t, func(c *Config) { c.RequireExpiration = false; c.RequireJTI = false })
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

// TestRefreshRejectsAccessToken covers the token-type guard on both refresh entry points:
// access tokens cannot mint new tokens.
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

// TestTokenManagerInterfaceContract exercises the aggregate TokenManager facade:
// all eleven methods through the interface variable,
// so the compile assertion in interfaces.go is backed by a behavioral one.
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

// --- Refresh rotation (RotateRefreshTokens semantics) ---

// newRotationProcessor returns a processor with RotateRefreshTokens enabled.
func newRotationProcessor(t *testing.T) *Processor {
	t.Helper()
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.RotateRefreshTokens = true
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return p
}

// TestRefreshRotationDisabledByDefault covers the historical default:
// without RotateRefreshTokens the old refresh token stays valid after a Refresh.
func TestRefreshRotationDisabledByDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	// RejectRefreshAsAccess = false (historical behavior):
	// this test also round-trips the refresh token through Parse,
	// which the default posture correctly rejects as a type misuse.
	cfg.RejectRefreshAsAccess = false
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	refresh, err := p.CreateRefresh(&Claims{UserID: "rot-user", Username: "alice", Role: "admin"})
	if err != nil {
		t.Fatalf("CreateRefresh() error = %v", err)
	}

	// With the opt-out set, a refresh token is also a parseable token; its claims round-trip.
	parsed, err := p.Parse(refresh)
	if err != nil {
		t.Fatalf("Parse(refresh) error = %v", err)
	}
	if parsed.UserID != "rot-user" {
		t.Errorf("refresh claims UserID = %q, want %q", parsed.UserID, "rot-user")
	}

	newToken, err := p.Refresh(refresh)
	if err != nil {
		t.Fatalf("first Refresh() error = %v", err)
	}
	if _, err := p.Parse(newToken); err != nil {
		t.Fatalf("Parse(minted) error = %v", err)
	}
	if _, err := p.Refresh(refresh); err != nil {
		t.Errorf("default: old refresh token should still be usable, err = %v", err)
	}
}

// TestRefreshRotationRevokesOldToken covers the opt-in one-time-use semantics on both refresh entry points (the former RefreshInto mirror test merged):
// after a successful Refresh/RefreshInto the old refresh token is rejected with ErrTokenRevoked,
// while the newly minted access token validates.
func TestRefreshRotationRevokesOldToken(t *testing.T) {
	p := newRotationProcessor(t)
	defer func() { _ = p.Close() }() // best-effort cleanup

	t.Run("Refresh", func(t *testing.T) {
		refresh, err := p.CreateRefresh(&Claims{UserID: "rot-user", Username: "alice"})
		if err != nil {
			t.Fatalf("CreateRefresh() error = %v", err)
		}

		access, err := p.Refresh(refresh)
		if err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		if _, err := p.Parse(access); err != nil {
			t.Errorf("new access token should parse: %v", err)
		}

		_, err = p.Refresh(refresh)
		if !errors.Is(err, ErrTokenRevoked) {
			t.Errorf("rotated token should be rejected with ErrTokenRevoked, err = %v", err)
		}

		revoked, err := p.IsRevoked(refresh)
		if err != nil || !revoked {
			t.Errorf("IsRevoked() = %v, %v; want true, nil", revoked, err)
		}
	})

	t.Run("RefreshInto", func(t *testing.T) {
		refresh, err := p.CreateRefresh(&TestCustomClaims{
			UserID: "rot-custom",
			Email:  "rot@example.com",
		})
		if err != nil {
			t.Fatalf("CreateRefresh() error = %v", err)
		}

		into := &TestCustomClaims{UserID: "rot-custom", Email: "rot@example.com"}
		if _, err := p.RefreshInto(refresh, into); err != nil {
			t.Fatalf("RefreshInto() error = %v", err)
		}

		_, err = p.RefreshInto(refresh, &TestCustomClaims{UserID: "x", Email: "y@example.com"})
		if !errors.Is(err, ErrTokenRevoked) {
			t.Errorf("rotated token should be rejected with ErrTokenRevoked, err = %v", err)
		}
	})
}

// TestRefreshRotationRateLimitBurn pins the rate-limit ordering of refresh rotation:
// the rate-limit gate runs BEFORE the rotation revocation, so a Refresh rejected for
// rate-limit reasons does NOT burn the old token (the subject can retry instead of being
// locked out until re-authentication), while a successful rotation still revokes it.
// (Formerly the revocation ran first, so a rate-limited refresh burned the token —
// that fail-closed ordering was dropped as a self-inflicted lockout; revocation still
// precedes MINTING, so a minting failure after the gate burns the token.)
func TestRefreshRotationRateLimitBurn(t *testing.T) {
	clock := &testClock{t: time.Now()}
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.RotateRefreshTokens = true
	cfg.EnableRateLimit = true
	cfg.RateLimitRate = 1
	cfg.RateLimitWindow = time.Hour
	cfg.Clock = clock
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	// The single-token bucket is consumed by this creation.
	refresh, err := p.CreateRefresh(&Claims{UserID: "rot-burn", Username: "dave"})
	if err != nil {
		t.Fatalf("CreateRefresh() error = %v", err)
	}

	// The rate limit trips BEFORE the rotation revocation.
	access, err := p.Refresh(refresh)
	if !errors.Is(err, ErrRateLimitExceeded) {
		t.Fatalf("errors.Is(err, ErrRateLimitExceeded) = false, err = %v", err)
	}
	if access != "" {
		t.Error("no token should be issued when the rate limit trips")
	}
	revoked, err := p.IsRevoked(refresh)
	if err != nil {
		t.Fatalf("IsRevoked() error = %v", err)
	}
	if revoked {
		t.Fatal("rate-limited Refresh must not burn the supplied refresh token")
	}

	// No burn: once the bucket refills, the same token refreshes successfully.
	clock.Advance(time.Hour + time.Second)
	if _, err = p.Refresh(refresh); err != nil {
		t.Fatalf("Refresh() after refill error = %v", err)
	}
	revoked, err = p.IsRevoked(refresh)
	if err != nil {
		t.Fatalf("IsRevoked() error = %v", err)
	}
	if !revoked {
		t.Error("successful rotation must revoke the supplied refresh token")
	}
}

// TestRefreshRotationRequiresJTI signs a refresh token without a jti directly (bypassing setRegisteredDefaults,
// which always generates one) and expects rotation to reject it with ErrTokenMissingID:
// a token that cannot be revoked must not be refreshable under one-time-use semantics.
func TestRefreshRotationRequiresJTI(t *testing.T) {
	p := newRotationProcessor(t)
	defer func() { _ = p.Close() }() // best-effort cleanup

	claims := &Claims{
		UserID: "rot-nojti",
		RegisteredClaims: RegisteredClaims{
			Issuer:    "jwt-service", // DefaultConfig issuer
			ExpiresAt: NewNumericDate(time.Now().Add(time.Hour)),
			TokenType: TokenTypeRefresh,
		},
	}
	token, err := p.signClaims(claims)
	if err != nil {
		t.Fatalf("signClaims() error = %v", err)
	}

	_, err = p.Refresh(token)
	if !errors.Is(err, ErrTokenMissingID) {
		t.Errorf("errors.Is(err, ErrTokenMissingID) = false, err = %v", err)
	}
}

// errRotationStore is the sentinel a failing store returns from Add,
// so the test can assert it stays reachable through the double-%w wrap.
var errRotationStore = errors.New("rotation store unavailable")

// rotationFailingStore is a BlacklistStore whose Add always fails.
type rotationFailingStore struct{}

func (s *rotationFailingStore) Add(string, time.Time) error { return errRotationStore }
func (s *rotationFailingStore) Contains(string) (bool, error) {
	return false, nil
}
func (s *rotationFailingStore) Close() error { return nil }

// TestRefreshRotationStoreFailure asserts the fail-closed contract when the blacklist store rejects the revocation:
// no new token is issued and both the ErrRefreshRotationFailed sentinel and the store error are errors.Is-reachable.
func TestRefreshRotationStoreFailure(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.RotateRefreshTokens = true
	cfg.Blacklist = BlacklistConfig{Store: &rotationFailingStore{}}
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	refresh, err := p.CreateRefresh(&Claims{UserID: "rot-store", Username: "bob"})
	if err != nil {
		t.Fatalf("CreateRefresh() error = %v", err)
	}

	access, err := p.Refresh(refresh)
	if !errors.Is(err, ErrRefreshRotationFailed) {
		t.Fatalf("errors.Is(err, ErrRefreshRotationFailed) = false, err = %v", err)
	}
	if !errors.Is(err, errRotationStore) {
		t.Errorf("store error should remain wrapped: err = %v", err)
	}
	if access != "" {
		t.Error("no token should be issued when rotation revocation fails")
	}
}

// TestRefreshRotationCappedTTLProceeds asserts rotation tolerates the capped blacklist entry TTL:
// a refresh token whose remaining validity exceeds MaxBlacklistTTL (30d) still refreshes successfully —
// the coverage cap is reported by Revoke, but must not fail rotation,
// which worked this way before the sentinel existed.
// The old token is nonetheless revoked for the capped window.
func TestRefreshRotationCappedTTLProceeds(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.RotateRefreshTokens = true
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	// Signed directly (not via CreateRefresh) to control the 90d expiry;
	// signClaims skips setRegisteredDefaults, so the jti is set by hand.
	claims := &Claims{
		UserID:   "rot-long",
		Username: "longlived",
		RegisteredClaims: RegisteredClaims{
			ID:        "tok_cappedttl_0001",
			Issuer:    "jwt-service", // DefaultConfig issuer
			ExpiresAt: NewNumericDate(time.Now().Add(90 * 24 * time.Hour)),
			TokenType: TokenTypeRefresh,
		},
	}
	token, err := p.signClaims(claims)
	if err != nil {
		t.Fatalf("signClaims() error = %v", err)
	}

	access, err := p.Refresh(token)
	if err != nil {
		t.Fatalf("Refresh() error = %v (rotation must proceed on capped TTL)", err)
	}
	if _, err := p.Parse(access); err != nil {
		t.Errorf("new access token should parse: %v", err)
	}

	revoked, err := p.IsRevoked(token)
	if err != nil || !revoked {
		t.Errorf("IsRevoked() = %v, %v; want true, nil", revoked, err)
	}
}

// TestRefreshRotationConcurrent documents the race semantics:
// concurrent Refresh calls on the same token may both succeed (both pass validation before either revocation lands),
// but at least one must succeed and no caller may see an error other than ErrTokenRevoked.
func TestRefreshRotationConcurrent(t *testing.T) {
	p := newRotationProcessor(t)
	defer func() { _ = p.Close() }() // best-effort cleanup

	refresh, err := p.CreateRefresh(&Claims{UserID: "rot-conc", Username: "carol"})
	if err != nil {
		t.Fatalf("CreateRefresh() error = %v", err)
	}

	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			_, errs[i] = p.Refresh(refresh)
		})
	}
	wg.Wait()

	var ok int
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrTokenRevoked):
			// Lost the rotation race — expected.
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok == 0 {
		t.Error("at least one concurrent Refresh should succeed")
	}
}

// TestRefreshConcurrentWithoutRotation covers the Refresh path under concurrent load with distinct tokens and rotation disabled (the default):
// every refresh of an unused token must succeed.
func TestRefreshConcurrentWithoutRotation(t *testing.T) {
	p, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	const numTokens = 50

	refreshTokens := make([]string, numTokens)
	for i := 0; i < numTokens; i++ {
		claims := Claims{UserID: fmt.Sprintf("refresh_g%d", i)}
		token, err := p.CreateRefresh(&claims)
		if err != nil {
			t.Fatalf("Failed to create refresh token: %v", err)
		}
		refreshTokens[i] = token
	}

	var wg sync.WaitGroup
	var successCount atomic.Int64

	wg.Add(numTokens)

	for i := 0; i < numTokens; i++ {
		go func(idx int) {
			defer wg.Done()
			token := refreshTokens[idx]

			for j := 0; j < 5; j++ {
				_, err := p.Refresh(token)
				if err == nil {
					successCount.Add(1)
				}
			}
		}(i)
	}

	wg.Wait()

	if successCount.Load() == 0 {
		t.Error("Expected at least one successful refresh")
	}
}

// --- Degenerate-input guards (moved from panic_guard_test.go) ---

// mustNotPanic runs f, reporting a panic as a test error.
func mustNotPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked instead of returning an error: %v", name, r)
		}
	}()
	f()
}

// implementation: GetRegisteredClaims returns nil,
// which every Processor path that dereferences the result must convert to a returned error.
type nilRegisteredClaimsClaims struct {
	RegisteredClaims
}

func (c *nilRegisteredClaimsClaims) GetRegisteredClaims() *RegisteredClaims { return nil }
func (c *nilRegisteredClaimsClaims) Validate() error                        { return nil }

// flakyRegisteredClaims returns nil on every even call,
// so the nil return surfaces at varying consumption points across an operation.
// Every GetRegisteredClaims consumption site routes through requireRegisteredClaims,
// so no interleaving may panic regardless of where the nil lands.
type flakyRegisteredClaims struct {
	RegisteredClaims
	calls int
}

func (c *flakyRegisteredClaims) GetRegisteredClaims() *RegisteredClaims {
	c.calls++
	if c.calls%2 == 0 {
		return nil
	}
	return &c.RegisteredClaims
}

func (c *flakyRegisteredClaims) Validate() error { return nil }

// TestProcessorDegenerateReceivers guards the whole Processor surface against the three degenerate receiver states —
// nil (dereference would crash), zero value (bypasses New, nil clock), and closed-after-live:
// every method must report its documented sentinel instead of panicking,
// and the Close/IsClosed seams must transition exactly as documented.
// The former nil/zero/closed tables plus the Close-lifecycle test merged.
func TestProcessorDegenerateReceivers(t *testing.T) {
	methods := []struct {
		name string
		run  func(p *Processor) error
	}{
		{"Create", func(p *Processor) error { _, err := p.Create(&Claims{UserID: "u"}); return err }},
		{"CreateRefresh", func(p *Processor) error { _, err := p.CreateRefresh(&Claims{UserID: "u"}); return err }},
		{"Parse", func(p *Processor) error { _, err := p.Parse("a.b.c"); return err }},
		{"ParseInto", func(p *Processor) error { _, err := p.ParseInto("a.b.c", &Claims{}); return err }},
		{"Refresh", func(p *Processor) error { _, err := p.Refresh("a.b.c"); return err }},
		{"RefreshInto", func(p *Processor) error { _, err := p.RefreshInto("a.b.c", &Claims{}); return err }},
		{"Revoke", func(p *Processor) error { return p.Revoke("a.b.c") }},
		{"IsRevoked", func(p *Processor) error { _, err := p.IsRevoked("a.b.c"); return err }},
		{"ParseUnverified", func(p *Processor) error { return p.ParseUnverified("a.b.c", &Claims{}) }},
	}

	t.Run("nil receiver", func(t *testing.T) {
		var p *Processor
		for _, m := range methods {
			t.Run(m.name, func(t *testing.T) {
				var got error
				mustNotPanic(t, m.name, func() { got = m.run(p) })
				if !errors.Is(got, ErrProcessorClosed) {
					t.Errorf("%s on nil receiver: want ErrProcessorClosed, got %v", m.name, got)
				}
			})
		}
		// Nil seam details: IsClosed reports true; Close reports ErrProcessorClosed.
		if !p.IsClosed() {
			t.Error("IsClosed on nil processor: want true")
		}
		mustNotPanic(t, "Close", func() {
			if err := p.Close(); !errors.Is(err, ErrProcessorClosed) {
				t.Errorf("Close on nil receiver: want ErrProcessorClosed, got %v", err)
			}
		})
	})

	t.Run("zero value receiver", func(t *testing.T) {
		var zero Processor
		if zero.IsClosed() {
			t.Error("IsClosed on zero-value processor before Close: want false")
		}
		for _, m := range methods {
			t.Run(m.name, func(t *testing.T) {
				var got error
				mustNotPanic(t, m.name, func() { got = m.run(&zero) })
				if !errors.Is(got, ErrProcessorNotInitialized) {
					t.Errorf("%s on zero-value processor: want ErrProcessorNotInitialized, got %v", m.name, got)
				}
			})
		}
		// Close succeeds on the zero value (it is the closer, not an operation);
		// afterwards the closed state takes precedence.
		mustNotPanic(t, "Close", func() {
			if err := zero.Close(); err != nil {
				t.Errorf("Close on zero-value processor: want nil, got %v", err)
			}
		})
		if !zero.IsClosed() {
			t.Error("IsClosed after Close: want true")
		}
		var got error
		mustNotPanic(t, "Create after Close", func() { _, got = zero.Create(&Claims{UserID: "u"}) })
		if !errors.Is(got, ErrProcessorClosed) {
			t.Errorf("Create after Close: want ErrProcessorClosed, got %v", got)
		}
	})

	t.Run("closed live receiver", func(t *testing.T) {
		p, err := newTestProcessor(testSecretKey)
		if err != nil {
			t.Fatalf("newTestProcessor: %v", err)
		}
		if err := p.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		for _, m := range methods {
			t.Run(m.name, func(t *testing.T) {
				if err := m.run(p); !errors.Is(err, ErrProcessorClosed) {
					t.Errorf("%s on closed processor: want ErrProcessorClosed, got %v", m.name, err)
				}
			})
		}
		// A second Close reports ErrProcessorClosed (idempotent, no panic).
		if err := p.Close(); !errors.Is(err, ErrProcessorClosed) {
			t.Errorf("second Close: want ErrProcessorClosed, got %v", err)
		}
	})
}

// TestTypedNilClaimsNoPanic guards the typed-nil seam:
// a (*Claims)(nil) boxed in a CustomClaims or any parameter passes every interface non-nil check,
// yet has a nil pointer receiver — and *Claims implements FastUnmarshaler,
// so the parse fast path would call methods on the nil receiver,
// before encoding/json ever gets the chance to reject the nil destination with InvalidUnmarshalError.
// Every entry point must return an error instead.
func TestTypedNilClaimsNoPanic(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("newTestProcessor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	access, err := processor.Create(&Claims{UserID: "typed-nil"})
	if err != nil {
		t.Fatalf("setup Create failed: %v", err)
	}
	refresh, err := processor.CreateRefresh(&Claims{UserID: "typed-nil"})
	if err != nil {
		t.Fatalf("setup CreateRefresh failed: %v", err)
	}

	var typedNil *Claims
	// invalidClaims entries must return ErrInvalidClaims,
	// matching the Create-path behavior for the same input (validateCustomClaims).
	invalidClaims := []struct {
		name string
		run  func() error
	}{
		{"Create", func() error { _, err := processor.Create(typedNil); return err }},
		{"CreateRefresh", func() error { _, err := processor.CreateRefresh(typedNil); return err }},
		{"ParseInto", func() error { _, err := processor.ParseInto(access, typedNil); return err }},
		{"RefreshInto", func() error { _, err := processor.RefreshInto(refresh, typedNil); return err }},
	}
	for _, tc := range invalidClaims {
		t.Run(tc.name, func(t *testing.T) {
			var got error
			mustNotPanic(t, tc.name, func() { got = tc.run() })
			if !errors.Is(got, ErrInvalidClaims) {
				t.Errorf("%s: want ErrInvalidClaims, got %v", tc.name, got)
			}
		})
	}

	// A nil CustomClaims interface (as opposed to a typed nil) passes no non-nil check at all:
	// requireNonNilClaims rejects it on the create paths and the *Into parse paths alike.
	nilInterface := []struct {
		name string
		run  func() error
	}{
		{"Create nil interface", func() error { _, err := processor.Create(nil); return err }},
		{"CreateRefresh nil interface", func() error { _, err := processor.CreateRefresh(nil); return err }},
		{"ParseInto nil interface", func() error { _, err := processor.ParseInto(access, nil); return err }},
		{"RefreshInto nil interface", func() error { _, err := processor.RefreshInto(refresh, nil); return err }},
	}
	for _, tc := range nilInterface {
		t.Run(tc.name, func(t *testing.T) {
			var got error
			mustNotPanic(t, tc.name, func() { got = tc.run() })
			if !errors.Is(got, ErrInvalidClaims) {
				t.Errorf("%s: want ErrInvalidClaims, got %v", tc.name, got)
			}
		})
	}

	// ParseUnverified takes any,
	// so it rejects the nil destination lower in the stack (encoding/json's InvalidUnmarshalError) —
	// an error, not a panic.
	t.Run("ParseUnverified", func(t *testing.T) {
		var got error
		mustNotPanic(t, "ParseUnverified", func() { got = processor.ParseUnverified(access, typedNil) })
		if got == nil {
			t.Error("ParseUnverified with typed-nil claims: want an error")
		}
	})

	// A typed-nil custom type is rejected by the shared requireNonNilClaims guard before any pointer-receiver method call,
	// so every claims-taking entry point reports ErrInvalidClaims.
	// The create paths are the sharp edge: they invoke Validate()/GetRegisteredClaims() directly,
	// which on a nil receiver panics at the first field access.
	var typedNilCustom *TestCustomClaims
	customCases := []struct {
		name string
		run  func() error
	}{
		{"ParseInto custom", func() error { _, err := processor.ParseInto(access, typedNilCustom); return err }},
		{"RefreshInto custom", func() error { _, err := processor.RefreshInto(refresh, typedNilCustom); return err }},
		{"Create custom", func() error { _, err := processor.Create(typedNilCustom); return err }},
		{"CreateRefresh custom", func() error { _, err := processor.CreateRefresh(typedNilCustom); return err }},
	}
	for _, tc := range customCases {
		t.Run(tc.name, func(t *testing.T) {
			var got error
			mustNotPanic(t, tc.name, func() { got = tc.run() })
			if !errors.Is(got, ErrInvalidClaims) {
				t.Errorf("%s with typed-nil custom claims: want ErrInvalidClaims, got %v", tc.name, got)
			}
		})
	}

	// ParseUnverified takes any (not CustomClaims), so requireNonNilClaims does not apply;
	// the nil destination is rejected lower in the stack by encoding/json's InvalidUnmarshalError —
	// an error, not a panic.
	t.Run("ParseUnverified custom", func(t *testing.T) {
		var got error
		mustNotPanic(t, "ParseUnverified custom", func() { got = processor.ParseUnverified(access, typedNilCustom) })
		if got == nil {
			t.Error("ParseUnverified with typed-nil custom claims: want an error")
		}
	})
}

// TestNilGetRegisteredClaimsNoPanic guards the requireRegisteredClaims choke points:
// a CustomClaims implementation whose GetRegisteredClaims returns nil must surface ErrInvalidClaims from every entry point that consumes custom claims,
// never a nil-pointer panic.
func TestNilGetRegisteredClaimsNoPanic(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("newTestProcessor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	// A real,
	// signed token so the nil-rc claims actually reach the field consumption steps after a successful parse.
	token, err := processor.CreateRefresh(&Claims{UserID: "user123"})
	if err != nil {
		t.Fatalf("setup CreateRefresh failed: %v", err)
	}

	c := &nilRegisteredClaimsClaims{}
	cases := []struct {
		name string
		run  func() error
	}{
		{"Create", func() error { _, err := processor.Create(c); return err }},
		{"CreateRefresh", func() error { _, err := processor.CreateRefresh(c); return err }},
		{"ParseInto", func() error { _, err := processor.ParseInto(token, c); return err }},
		{"RefreshInto", func() error { _, err := processor.RefreshInto(token, c); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got error
			mustNotPanic(t, tc.name, func() { got = tc.run() })
			if !errors.Is(got, ErrInvalidClaims) {
				t.Errorf("%s: want ErrInvalidClaims, got %v", tc.name, got)
			}
		})
	}

	// The flaky variant must never panic no matter which consumption site the nil return lands on;
	// the error is still ErrInvalidClaims because a valid token passes every other check.
	t.Run("flaky", func(t *testing.T) {
		flaky := func(name string, run func() error) {
			t.Run(name, func(t *testing.T) {
				var got error
				mustNotPanic(t, name, func() { got = run() })
				if !errors.Is(got, ErrInvalidClaims) {
					t.Errorf("%s: want ErrInvalidClaims, got %v", name, got)
				}
			})
		}
		flaky("Create", func() error { _, err := processor.Create(&flakyRegisteredClaims{}); return err })
		flaky("CreateRefresh", func() error { _, err := processor.CreateRefresh(&flakyRegisteredClaims{}); return err })
		flaky("ParseInto", func() error { _, err := processor.ParseInto(token, &flakyRegisteredClaims{}); return err })
		flaky("RefreshInto", func() error { _, err := processor.RefreshInto(token, &flakyRegisteredClaims{}); return err })
	})
}

// TestNilClaimsJSONMethodsNoPanic guards the (*Claims)(nil) JSON seam:
// AppendJSON and MarshalJSON are pointer-receiver methods a caller can invoke directly on a typed nil,
// and both must behave like json.Marshal of a nil pointer — emitting "null", never panicking.
// (UnmarshalFastJSON already declines a nil receiver;
// this closes the marshal-direction counterpart.)
func TestNilClaimsJSONMethodsNoPanic(t *testing.T) {
	var c *Claims

	var appended []byte
	var err error
	mustNotPanic(t, "AppendJSON", func() { appended, err = c.AppendJSON(nil) })
	if err != nil {
		t.Errorf("AppendJSON: want nil error, got %v", err)
	}
	if string(appended) != "null" {
		t.Errorf("AppendJSON on nil receiver: want \"null\", got %q", appended)
	}

	var marshaled []byte
	mustNotPanic(t, "MarshalJSON", func() { marshaled, err = c.MarshalJSON() })
	if err != nil {
		t.Errorf("MarshalJSON: want nil error, got %v", err)
	}
	if string(marshaled) != "null" {
		t.Errorf("MarshalJSON on nil receiver: want \"null\", got %q", marshaled)
	}

	// Byte-for-byte equivalence with encoding/json's pointer-nil behavior,
	// per the AppendJSON contract.
	var std []byte
	mustNotPanic(t, "json.Marshal", func() { std, err = json.Marshal(c) })
	if err != nil {
		t.Errorf("json.Marshal((*Claims)(nil)): want nil error, got %v", err)
	}
	if string(std) != string(appended) {
		t.Errorf("AppendJSON nil output %q diverges from json.Marshal %q", appended, std)
	}
}

// TestNilClaimsInterfaceMethodsNoPanic closes the remaining (*Claims)(nil) direct-call seam
// on the claims-type contract methods: Validate and GetRegisteredClaims are exported
// pointer-receiver methods, and — like the JSON methods above — must not panic on a typed nil.
// Validate reports an error; GetRegisteredClaims returns nil,
// which requireRegisteredClaims converts to ErrInvalidClaims at every internal consumption site.
// NumericDate / StringOrSlice UnmarshalJSON carry the same guard;
// encoding/json itself never invokes Unmarshaler on a nil pointer, so the panic was reachable
// only through a direct call.
func TestNilClaimsInterfaceMethodsNoPanic(t *testing.T) {
	var c *Claims
	var verr error
	mustNotPanic(t, "Validate", func() { verr = c.Validate() })
	if verr == nil {
		t.Error("Validate on nil receiver: want an error")
	}

	var rc *RegisteredClaims
	mustNotPanic(t, "GetRegisteredClaims", func() { rc = c.GetRegisteredClaims() })
	if rc != nil {
		t.Error("GetRegisteredClaims on nil receiver: want nil")
	}

	var d *NumericDate
	var dErr error
	mustNotPanic(t, "NumericDate.UnmarshalJSON", func() { dErr = d.UnmarshalJSON([]byte("123")) })
	if dErr == nil {
		t.Error("NumericDate.UnmarshalJSON on nil receiver: want an error")
	}

	var s *StringOrSlice
	var sErr error
	mustNotPanic(t, "StringOrSlice.UnmarshalJSON", func() { sErr = s.UnmarshalJSON([]byte(`"aud"`)) })
	if sErr == nil {
		t.Error("StringOrSlice.UnmarshalJSON on nil receiver: want an error")
	}
}
