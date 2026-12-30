package jwt

import (
	"errors"
	"fmt"

	"github.com/cybergodev/jwt/internal"
)

// Sentinel errors for common failure cases. Use errors.Is to check for them.
// Five sentinels below are aliases of internal sentinels with the same message (ErrAlgorithmMismatch,
// ErrCritHeaderUnsupported, ErrBlacklistTTLCapped, ErrClaimsArrayTooLarge, ErrStoreClosed),
// so errors.Is matches across the parse layer and this public API.
var (
	// ErrInvalidConfig indicates that the provided configuration is invalid.
	ErrInvalidConfig = errors.New("invalid configuration")
	// ErrInvalidSecretKey indicates that the signing key is missing, too short, or too weak.
	ErrInvalidSecretKey = errors.New("invalid secret key")
	// ErrInvalidSigningMethod indicates that the configured signing method is not recognized (Config.Validate / New).
	// A token carrying an unknown alg header is rejected at parse time as ErrInvalidToken instead,
	// so errors.Is does not reach this sentinel from the Parse paths.
	ErrInvalidSigningMethod = errors.New("invalid signing method")

	// ErrInvalidToken indicates that the token could not be parsed or has an invalid signature.
	ErrInvalidToken = errors.New("invalid token")
	// ErrEmptyToken indicates that an empty token string was provided.
	ErrEmptyToken = errors.New("empty token")
	// ErrAlgorithmMismatch indicates that the token's algorithm header does not match the configured signing method.
	ErrAlgorithmMismatch = internal.ErrAlgorithmMismatch
	// ErrCritHeaderUnsupported indicates that the token's header carries a top-level "crit" (critical) header parameter.
	// RFC 7515 §4.1.11 requires rejecting such tokens when the implementation does not understand every declared extension;
	// this library implements no extensions,
	// so every crit-bearing header is rejected on every path (Parse, ParseInto, Refresh,
	// RefreshInto, Revoke, IsRevoked, ParseUnverified).
	// Tokens issued by this library never carry crit;
	// the verification paths report it via errors.Is under ErrInvalidToken.
	ErrCritHeaderUnsupported = internal.ErrCritHeaderUnsupported
	// ErrTokenRevoked indicates that the token has been revoked via the blacklist.
	ErrTokenRevoked = errors.New("token revoked")
	// ErrTokenMissingID indicates that the token does not contain a jti (JWT ID) claim required for blacklist operations.
	ErrTokenMissingID = errors.New("token missing ID")
	// ErrTokenTypeMismatch indicates that a refresh operation received a token of the wrong type,
	// or — with Config.StrictTokenTypes enabled — that a token_type value is absent or not
	// the exact one the operation requires ("access" for Parse/ParseInto,
	// "refresh" for Refresh/RefreshInto).
	ErrTokenTypeMismatch = errors.New("token type mismatch")
	// ErrRefreshRotationFailed indicates that Config.RotateRefreshTokens is enabled,
	// and revoking the supplied refresh token failed before a new token could be minted;
	// no new token was issued. Wraps the underlying blacklist store error.
	ErrRefreshRotationFailed = errors.New("refresh rotation failed")
	// ErrBlacklistTTLCapped indicates that a token was blacklisted,
	// but the entry's TTL is capped below the token's remaining validity (exp beyond 30 days,
	// or no exp at all): the entry expires while the token is still valid,
	// and the token becomes acceptable again afterwards. The entry itself was written;
	// rotate the signing key or use a custom store without the cap when full coverage is required.
	// Refresh rotation ignores this condition and proceeds.
	ErrBlacklistTTLCapped = internal.ErrBlacklistTTLCapped
	// ErrTokenExpired indicates that the token's exp (expiration) claim has passed.
	ErrTokenExpired = errors.New("token expired")
	// ErrTokenNotValidYet indicates that the token's nbf (not-before) claim is in the future.
	ErrTokenNotValidYet = errors.New("token not valid yet")
	// ErrTokenInvalidIssuer indicates that the token's iss (issuer) claim does not match the configured issuer.
	ErrTokenInvalidIssuer = errors.New("token invalid issuer")
	// ErrTokenInvalidSubject indicates that the token's sub (subject) claim does not match the configured subject
	// (Config.ExpectedSubject). Reported by every verification path (Parse, ParseInto, Refresh, RefreshInto,
	// Revoke, IsRevoked), mirroring the issuer/audience rule.
	ErrTokenInvalidSubject = errors.New("token invalid subject")
	// ErrTokenInvalidIssuedAt indicates that the token's iat (issued-at) claim is in the future
	// beyond Config.ClockSkew while Config.RejectFutureIat is enabled (RFC 8725 §3.6 —
	// an absurd timestamp suggests a misconfigured or hostile issuer).
	// Reported by the validation paths (Parse, ParseInto, Refresh, RefreshInto);
	// Revoke/IsRevoked do not check timestamp claims.
	ErrTokenInvalidIssuedAt = errors.New("token issued-at claim is in the future")
	// ErrTokenInvalidAudience indicates that the token's aud (audience) claim does not match the configured audience.
	ErrTokenInvalidAudience = errors.New("token invalid audience")
	// ErrExpirationRequired indicates that the token lacks an exp claim while RequireExpiration is enabled.
	// Such tokens would otherwise never expire.
	ErrExpirationRequired = errors.New("token missing expiration claim")
	// ErrTypHeaderMismatch indicates that the token's typ header parameter is present but not "JWT" while Config.RejectTypMismatch is enabled.
	// A present-but-non-string or present-but-empty typ counts as present.
	// Tokens without a typ header are accepted; see the field's documentation.
	ErrTypHeaderMismatch = errors.New("token typ header does not match JWT")
	// ErrUnknownKeyID indicates that the token's kid header parameter names no key in
	// Config.VerificationKeys (Config.VerificationKey applies only to tokens WITHOUT a kid).
	// Reachable via errors.Is from Parse, ParseInto, Refresh, RefreshInto, Revoke, and IsRevoked —
	// wrapped under ErrInvalidToken by the verification paths like ErrAlgorithmMismatch.
	ErrUnknownKeyID = errors.New("token kid header does not match any configured verification key")

	// ErrInvalidClaims indicates that the claims failed validation (missing required fields,
	// injection patterns, etc.).
	ErrInvalidClaims = errors.New("invalid claims")
	// ErrClaimsArrayTooLarge indicates that a decoded claims array field (aud, permissions,
	// scopes, extra values —
	// nested containers inside an extra value included) or the extra map itself exceeded the 1000-element decode cap —
	// a pre-verification DoS guard against quote-dense payloads.
	// The rejection is authoritative on both decode paths: the token is rejected outright,
	// no fallback decode runs. Reachable via errors.Is from Parse, ParseInto, Refresh,
	// RefreshInto, and ParseUnverified.
	ErrClaimsArrayTooLarge = internal.ErrClaimsArrayTooLarge
	// ErrClaimsTooLarge indicates that the claims payload's JSON encoding exceeds the
	// signing-side size cap (~128 KiB decoded — the parse-side segment bound), so the token
	// is not minted: signing such claims would produce a token Parse rejects as oversized.
	// Reachable via errors.Is from Create, CreateRefresh, Refresh, and RefreshInto.
	// Escape-heavy strings — runs of \t, or invalid UTF-8 — can expand up to 3x in JSON,
	// crossing the cap at the documented per-field limits.
	ErrClaimsTooLarge = internal.ErrClaimsTooLarge

	// ErrRateLimitExceeded indicates that the rate limit for token operations has been exceeded.
	ErrRateLimitExceeded = errors.New("rate limit exceeded")

	// ErrBlacklistNotConfigured indicates that a blacklist operation was attempted without configuring the blacklist.
	ErrBlacklistNotConfigured = errors.New("blacklist not configured")

	// ErrProcessorClosed indicates that an operation was attempted on a closed or nil Processor.
	// All Processor methods are nil-receiver safe and report this sentinel instead of panicking.
	ErrProcessorClosed = errors.New("processor closed")
	// ErrProcessorNotInitialized indicates that an operation was attempted on a Processor constructed as a zero value instead of via New.
	// All operations report this sentinel instead of panicking;
	// IsClosed still reports false because such a Processor was never closed.
	ErrProcessorNotInitialized = errors.New("processor not initialized; create it with New")
	// ErrStoreClosed indicates that an operation was attempted on a closed store.
	ErrStoreClosed = internal.ErrStoreClosed
)

// ValidationError represents a field-level validation failure.
type ValidationError struct {
	// Field is the name of the field or claim that failed validation (e.g. "UserID",
	// "extra.color", "audience").
	Field string

	// Message describes why the field is invalid (e.g. "exceeds maximum length of 256",
	// "suspicious pattern detected").
	Message string

	// Err is an optional underlying error wrapped by this validation failure.
	// Unwrap returns it, so errors.Is and errors.As traverse it.
	// May be nil when the failure has no wrapped cause.
	Err error
}

// Error returns a human-readable description of the validation failure,
// including the field name, message, and wrapped error (if any).
// This implements the error interface.
//
// The rendered field name is sanitized (control characters escaped) because Field can embed attacker-influenced claim keys;
// the Field struct member itself stays raw for programmatic use.
func (e *ValidationError) Error() string {
	field := internal.SanitizeEcho(e.Field, 512)
	if e.Err != nil {
		return fmt.Sprintf("validation failed for field '%s': %s: %v", field, e.Message, e.Err)
	}
	return fmt.Sprintf("validation failed for field '%s': %s", field, e.Message)
}

// Unwrap returns the wrapped error stored in Err,
// enabling errors.Is and errors.As to reach an underlying cause. It returns nil when Err is unset.
func (e *ValidationError) Unwrap() error {
	return e.Err
}
