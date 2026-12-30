package jwt

import (
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/cybergodev/jwt/internal"
)

// CustomClaims defines the interface for custom claims types.
// Types implementing this interface can be used with Processor methods that accept CustomClaims.
//
// Validation contract (creation paths — Create/CreateRefresh,
// and RefreshInto before it mints the replacement access token): For types other than *Claims,
// creation calls Validate() followed by registered claims string sanitization (length limits and injection pattern checks on Issuer,
// Subject, ID, Audience). Custom struct fields are NOT deeply validated —
// implementers are responsible for validating their own fields in the Validate() method.
// The parse paths (Parse/ParseInto) run only the standard registered-claim checks plus the claims' Validate method;
// string sanitization is not re-applied there. Validate is caller code:
// a panic inside its body propagates to the caller of the Processor method —
// the library's panic-protection contract covers nil receivers, not user function bodies.
//
// Example:
//
//	type MyClaims struct {
//		UserID string `json:"user_id"`
//		Role   string `json:"role"`
//		jwt.RegisteredClaims
//	}
//
//	func (c *MyClaims) GetRegisteredClaims() *jwt.RegisteredClaims {
//		return &c.RegisteredClaims
//	}
//
//	func (c *MyClaims) Validate() error {
//		if c.UserID == "" {
//			return errors.New("user_id is required")
//		}
//		return nil
//	}
type CustomClaims interface {
	// GetRegisteredClaims returns a pointer to the embedded RegisteredClaims.
	// This allows the Processor to access standard JWT fields.
	GetRegisteredClaims() *RegisteredClaims

	// Validate performs custom validation on the claims.
	// Called after standard JWT validation (exp, nbf, iss) passes.
	Validate() error
}

// RateLimitKeyer is an optional interface that custom claims types implement;
// it supplies a rate-limit key when the Subject field is empty.
// The built-in *Claims does not need it: its key resolves Subject → UserID → Username.
// Without it, rate limiting is skipped for requests whose claims carry an empty Subject.
// The returned string is used verbatim as the subject limiter's key —
// it does not go through claims-field validation,
// so keep it a stable identifier (the built-in fields reject control characters;
// RateLimitKey output is trusted to do the same).
//
// Example:
//
//	func (c *MyClaims) RateLimitKey() string {
//	    return c.UserID
//	}
type RateLimitKeyer interface {
	RateLimitKey() string
}

// requireNonNilClaims rejects a nil claims value — a nil interface, a typed-nil *Claims,
// or a typed-nil pointer of any other CustomClaims implementation.
// All three box as a non-nil interface value yet would nil-panic on the first pointer-receiver method call (Validate / GetRegisteredClaims);
// every claims-taking entry point reports ErrInvalidClaims instead.
// Shared by the create paths (via validateCustomClaims) and the *Into parse paths so the error is identical for the same misuse.
// Non-*Claims typed nils are detected via reflection —
// the only way to see through the interface box; value-type implementations cannot be nil.
func requireNonNilClaims(claims CustomClaims) error {
	if claims == nil {
		return fmt.Errorf("%w: claims must not be nil", ErrInvalidClaims)
	}
	if c, ok := claims.(*Claims); ok {
		if c == nil {
			return fmt.Errorf("%w: claims must not be nil", ErrInvalidClaims)
		}
		return nil
	}
	if v := reflect.ValueOf(claims); v.Kind() == reflect.Pointer && v.IsNil() {
		return fmt.Errorf("%w: claims must not be nil", ErrInvalidClaims)
	}
	return nil
}

// validateCustomClaims validates custom claims before token operations.
// Uses deep validation for built-in Claims,
// standard Validate() plus registered claims string sanitization for other types.
func validateCustomClaims(claims CustomClaims) error {
	if err := requireNonNilClaims(claims); err != nil {
		return err
	}
	if c, ok := claims.(*Claims); ok {
		// validateBuiltinClaims covers all fields including registered claims strings
		if err := validateBuiltinClaims(c); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidClaims, err)
		}
		return nil
	}
	if err := claims.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidClaims, err)
	}
	rc, err := requireRegisteredClaims(claims)
	if err != nil {
		return err
	}
	if err := validateRegisteredClaimsStrings(rc); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidClaims, err)
	}
	return nil
}

// requireRegisteredClaims returns the RegisteredClaims pointer from a custom claims implementation.
// A nil return — which would otherwise nil-panic at the next field access inside the Processor —
// is converted to a returned error,
// so a broken CustomClaims implementation surfaces as ErrInvalidClaims instead of a panic.
func requireRegisteredClaims(claims CustomClaims) (*RegisteredClaims, error) {
	rc := claims.GetRegisteredClaims()
	if rc == nil {
		return nil, fmt.Errorf("%w: GetRegisteredClaims returned nil", ErrInvalidClaims)
	}
	return rc, nil
}

// resetClaimsOnFailure zeroes the struct behind a CustomClaims pointer after a failed parse or validation:
// the payload is decoded before the signature is verified (cheap malformed-payload rejection ahead of expensive RSA work),
// so a rejected token's claims may already have landed in the caller's struct —
// zeroing guarantees no unverified data survives.
// Pointer implementations are guaranteed non-nil by requireNonNilClaims;
// value-type implementations are never decoded into and hold no unverified state.
func resetClaimsOnFailure(claims CustomClaims) {
	if v := reflect.ValueOf(claims); v.Kind() == reflect.Pointer && !v.IsNil() {
		v.Elem().SetZero()
	}
}

// rateLimitKeyFor resolves the rate-limit key for claims: the subject,
// falling back to *Claims.UserID, then to *Claims.Username,
// then to a RateLimitKeyer implementation.
// The Username fallback closes the per-subject limiter bypass for username-only claims:
// Claims.Validate accepts them,
// so without the fallback their key resolved empty and Create was unlimited.
// The result is still empty for custom claims types that neither carry a Subject nor implement RateLimitKeyer —
// rate limiting is skipped for those; implement RateLimitKeyer to key them.
func rateLimitKeyFor(claims CustomClaims, rc *RegisteredClaims) string {
	if rc.Subject != "" {
		return rc.Subject
	}
	if c, ok := claims.(*Claims); ok {
		if c.UserID != "" {
			return c.UserID
		}
		return c.Username
	}
	if k, ok := claims.(RateLimitKeyer); ok {
		return k.RateLimitKey()
	}
	return ""
}

// applySigningDefaults fills the registered-claims defaults (iat/exp/iss/jti) and sets the token type in place.
// The caller must own the target (a pool or local copy);
// the mutation stays invisible to the original claims holder.
func (p *Processor) applySigningDefaults(rc *RegisteredClaims, ttl time.Duration, tokenType string) error {
	if err := p.setRegisteredDefaults(rc, ttl); err != nil {
		return err
	}
	rc.TokenType = tokenType
	return nil
}

// createTokenWithCustomClaims creates a signed token from custom claims.
// Caller must validate claims before calling this function.
// rateLimitChecked skips the rate-limit gate: the RefreshInto path checks the limit BEFORE
// the rotation revocation and passes true so the limiter is consumed exactly once
// (Allow is consuming — a second call would double-charge the subject's bucket);
// the Create paths pass false and are gated here.
func createTokenWithCustomClaims(p *Processor, claims CustomClaims, ttl time.Duration, tokenType string, rateLimitChecked bool) (string, error) {
	rc, err := requireRegisteredClaims(claims)
	if err != nil {
		return "", err
	}

	if !rateLimitChecked {
		if err := p.checkRateLimit(rateLimitKeyFor(claims, rc)); err != nil {
			return "", err
		}
	}

	// For *Claims, use pool copy to avoid mutating caller's struct. Shallow struct copy is safe:
	// we only modify scalar RegisteredClaims fields (IssuedAt, ExpiresAt, Issuer, ID, TokenType).
	// Slice/map headers are shared with the caller's struct,
	// but json.Encoder only reads them and the pool Claims is reset before reuse.
	if c, ok := claims.(*Claims); ok {
		claimsCopy := getClaims()
		defer putClaims(claimsCopy)
		*claimsCopy = *c
		if err := p.applySigningDefaults(&claimsCopy.RegisteredClaims, ttl, tokenType); err != nil {
			return "", err
		}
		return p.signClaims(claimsCopy)
	}

	// For other custom types,
	// save and restore RegisteredClaims to avoid mutating the caller's struct (consistent with built-in Claims behavior).
	orig := *rc
	defer func() { *rc = orig }()

	if err := p.applySigningDefaults(rc, ttl, tokenType); err != nil {
		return "", err
	}
	return p.signClaims(claims)
}

// validateTokenIntoCustomClaims parses and validates a token into custom claims.
func validateTokenIntoCustomClaims(p *Processor, tokenString string, claims CustomClaims) error {
	token, err := p.parseToken(tokenString, claims)
	if err != nil {
		// %w twice: keep the underlying sentinel (e.g.
		// ErrAlgorithmMismatch) reachable via errors.Is, as on the Validate paths.
		return fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	defer internal.ReleaseCore(token)

	if !token.Valid {
		return ErrInvalidToken
	}

	if err := p.checkTypHeader(token.Typ, token.TypPresent); err != nil {
		return err
	}

	rc, err := requireRegisteredClaims(claims)
	if err != nil {
		return err
	}
	return p.validateRegistered(rc)
}

// Ensure Claims implements CustomClaims interface.
var _ CustomClaims = (*Claims)(nil)

// GetRegisteredClaims returns the embedded RegisteredClaims.
// This implements the CustomClaims interface.
// A nil receiver returns nil — which requireRegisteredClaims converts to ErrInvalidClaims
// at every internal consumption site — instead of panicking.
func (c *Claims) GetRegisteredClaims() *RegisteredClaims {
	if c == nil {
		return nil
	}
	return &c.RegisteredClaims
}

// Validate performs validation on the Claims.
// This implements the CustomClaims interface.
//
// It returns a descriptive error rather than the ErrInvalidClaims sentinel so that validateCustomClaims can wrap it once —
// otherwise the Create path produces a redundant "invalid claims: invalid claims" message.
// Callers that need the sentinel should use errors.Is on the error returned by Create,
// which wraps this with ErrInvalidClaims.
// A nil receiver reports an error instead of panicking.
func (c *Claims) Validate() error {
	if c == nil {
		return errors.New("claims must not be nil")
	}
	if c.UserID == "" && c.Username == "" {
		return errors.New("user_id or username is required")
	}
	return nil
}
