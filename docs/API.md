# JWT Library - API Reference

Complete API documentation for the `github.com/cybergodev/jwt` library.

## Table of Contents

- [Core Types](#core-types)
- [Configuration](#configuration)
- [Processor Methods](#processor-methods)
- [Claims Types](#claims-types)
- [Error Types](#error-types)
- [Interfaces](#interfaces)
- [Constants](#constants)

---

## Core Types

### Processor

The main type for JWT operations. Thread-safe and reusable.

```go
type Processor struct {
    // Contains filtered or unexported fields
}
```

#### Creation

```go
// Create with configuration
func New(cfg Config) (*Processor, error)

// Configuration with defaults
cfg := jwt.DefaultConfig()
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
processor, err := jwt.New(cfg)
if err != nil {
    log.Fatal(err)
}
defer processor.Close()
```

---

## Configuration

### Config

Main configuration struct for the Processor.

```go
type Config struct {
    // Signing configuration (choose one)
    SecretKey       string        // For HMAC algorithms (minimum 32/48/64 bytes for HS256/HS384/HS512)
    SecretKeyBytes  []byte        // For HMAC: bytes form of SecretKey — same length/entropy rules. Mutually exclusive with SecretKey (ErrInvalidConfig when both are set); when set it is the sole key source, copied at New and zeroed on Close, so the caller can zero the original slice afterwards
    SigningKey      any           // For asymmetric algorithms (*rsa.PrivateKey, *ecdsa.PrivateKey, or *ed25519.PrivateKey)
    VerificationKey any           // Optional: public key for verification only (*rsa.PublicKey, *ecdsa.PublicKey, or *ed25519.PublicKey); ECDSA curve must match the method (ErrInvalidSecretKey). Applies to tokens WITHOUT a kid header
    VerificationKeys map[string]any // Optional: kid → public key for verification-side key rotation (asymmetric methods only); a token whose kid header names an entry is verified with that key, kid-less tokens fall back to VerificationKey; an unknown kid is rejected with ErrUnknownKeyID; empty-string kid and HMAC methods are rejected at New (not serialized)
    SigningMethod   SigningMethod // HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA

    // Token configuration
    AccessTokenTTL    time.Duration // Default: 15 minutes (supports YAML/JSON: access_token_ttl)
    RefreshTokenTTL   time.Duration // Default: 7 days (supports YAML/JSON: refresh_token_ttl)
    Issuer            string        // Default: "jwt-service" (supports YAML/JSON: issuer)
    ExpectedAudience  string        // Optional: validation requires the aud claim to contain this value (ErrTokenInvalidAudience); Create never stamps aud — set RegisteredClaims.Audience explicitly (supports YAML/JSON: expected_audience)
    ExpectedSubject   string        // Optional: validation requires the sub claim to equal this value exactly (ErrTokenInvalidSubject); applied on every verification path including Revoke/IsRevoked; Create never stamps sub (supports YAML/JSON: expected_subject)
    RejectFutureIat   bool          // Optional: reject tokens whose iat is in the future beyond ClockSkew with ErrTokenInvalidIssuedAt (RFC 8725 §3.6); iat-less tokens and Revoke/IsRevoked are unaffected (Default: false; supports YAML/JSON: reject_future_iat)
    RequireExpiration bool          // Reject tokens missing exp with ErrExpirationRequired (Default: true; set false to accept exp-less tokens; supports YAML/JSON: require_expiration)
    RequireJTI bool                 // Parse/ParseInto/Refresh/RefreshInto reject tokens missing jti with ErrTokenMissingID — without jti a token bypasses every revocation check and cannot be revoked; Revoke always requires jti regardless (Default: true; supports YAML/JSON: require_jti)
    RejectRefreshAsAccess bool      // Parse/ParseInto reject tokens whose token_type is exactly "refresh" with ErrTokenTypeMismatch (missing/unknown token_type accepted); Refresh/RefreshInto are unaffected (Default: true; supports YAML/JSON: reject_refresh_as_access)
    RejectTypMismatch bool           // Parse/ParseInto/Refresh/RefreshInto reject tokens whose typ header is present but not exactly "JWT" with ErrTypHeaderMismatch — a present-but-non-string or present-but-empty typ counts as present; typ-less tokens stay accepted; Revoke/IsRevoked/ParseUnverified are unaffected (Default: true; supports YAML/JSON: reject_typ_mismatch)
    StrictTokenTypes bool            // Optional: Parse/ParseInto accept only token_type exactly "access" and Refresh/RefreshInto only exactly "refresh" (ErrTokenTypeMismatch; RFC 8725 §3.5 confusion resistance); default posture accepts missing/unknown token_type values for legacy tokens (Default: false; supports YAML/JSON: strict_token_types)
    RotateRefreshTokens bool        // Optional: one-time-use refresh — Refresh/RefreshInto revoke the old jti before minting, fail-closed; the rate-limit gate runs BEFORE the revocation, so a rate-limited refresh does not burn the old token (Default: false; supports YAML/JSON: rotate_refresh_tokens)
    ClockSkew        time.Duration  // Optional: leeway for exp/nbf/iat to tolerate issuer/validator clock drift; rejected if negative or above 1 hour (Default: 0; supports YAML/JSON: clock_skew)

    // Blacklist configuration (embedded)
    Blacklist BlacklistConfig // Supports YAML/JSON: blacklist

    // Rate limiting
    EnableRateLimit bool              // Default: false (supports YAML/JSON: enable_rate_limit)
    RateLimitRate   int               // Default: 100 (supports YAML/JSON: rate_limit_rate)
    RateLimitWindow time.Duration     // Default: 1 minute (supports YAML/JSON: rate_limit_window)
    RateLimiter     RateLimitProvider // Optional: custom rate limiter (not serialized); always active when set, closed by Processor.Close
    EnableGlobalRateLimit bool          // Default: false (supports YAML/JSON: enable_global_rate_limit)
    GlobalRateLimitRate   int           // Default: 10x RateLimitRate, capped at 1000000 (supports YAML/JSON: global_rate_limit_rate)
    GlobalRateLimitWindow time.Duration // Default: RateLimitWindow (supports YAML/JSON: global_rate_limit_window)

    // Clock provider for time operations (optional, defaults to SystemClock)
    Clock ClockProvider // Optional: inject custom clock for testing (not serialized)
}
```

> **Key source rule:** for HMAC methods, set exactly one of `SecretKey` /
> `SecretKeyBytes` — a configuration that sets both is rejected with
> `ErrInvalidConfig` by `Validate` / `New`.
>
> **Typed-nil rule:** the optional interface fields (`Clock`, `RateLimiter`,
> `Blacklist.Store`) must not be set to typed-nil pointers — `Validate` / `New`
> reject them with `ErrInvalidConfig` instead of letting the first method call
> panic inside the nil implementation. Leave them unset (typed nil) or supply
> a live value. A `FixedClock` with a zero `T` is rejected the same way:
> it would otherwise construct fine and then fail every Create while disabling
> the expiration checks.

### DefaultConfig

Returns a Config with sensible defaults.

```go
func DefaultConfig() Config
```

**Default Values:**

| Field | Default Value |
|-------|---------------|
| `AccessTokenTTL` | 15 minutes |
| `RefreshTokenTTL` | 7 days |
| `Issuer` | "jwt-service" |
| `SigningMethod` | HS256 |
| `RequireExpiration` | `true` |
| `RequireJTI` | `true` |
| `RejectRefreshAsAccess` | `true` |
| `RejectTypMismatch` | `true` |
| `RateLimitRate` | 100 |
| `RateLimitWindow` | 1 minute |
| `Blacklist` | DefaultBlacklistConfig() |

### BlacklistConfig

Configuration for the token blacklist.

```go
type BlacklistConfig struct {
    CleanupInterval   time.Duration  // Cleanup interval (default: 5 minutes; built-in store only)
    MaxSize           int            // Maximum entries (default: 100000; built-in store only)
    Store             BlacklistStore // Optional: custom store; when set, CleanupInterval and MaxSize are ignored
    OnActiveEviction  func(tokenID string, expiresAt time.Time) // Optional, built-in store only: invoked once per still-active revocation dropped at saturation (the fail-open moment); expired-entry cleanup does NOT invoke it; ignored when Store is set
}
```

### DefaultBlacklistConfig

Returns a BlacklistConfig with sensible defaults.

```go
func DefaultBlacklistConfig() BlacklistConfig
```

---

## Processor Methods

### Token Creation

#### Create

Creates a new access token with the given claims.
Accepts any type implementing `CustomClaims`, including `*Claims` for built-in claims.

```go
func (p *Processor) Create(claims CustomClaims) (string, error)
```

**Parameters:**
- `claims` - Any type implementing `CustomClaims` (use `&Claims{}` for built-in claims)

**Returns:**
- `string` - JWT token string
- `error` - Error if creation fails

**Example (built-in Claims):**
```go
claims := &jwt.Claims{
    UserID:   "user123",
    Username: "john_doe",
    Role:     "admin",
}
token, err := processor.Create(claims)
```

**Example (custom claims):**
```go
type MyClaims struct {
    UserID string `json:"user_id"`
    TeamID string `json:"team_id"`
    jwt.RegisteredClaims
}

func (c *MyClaims) GetRegisteredClaims() *jwt.RegisteredClaims {
    return &c.RegisteredClaims
}

func (c *MyClaims) Validate() error {
    if c.UserID == "" {
        return errors.New("user_id is required")
    }
    return nil
}

claims := &MyClaims{UserID: "123", TeamID: "team-abc"}
token, err := processor.Create(claims)
```

#### CreateRefresh

Creates a new refresh token with the given claims.
Accepts any type implementing `CustomClaims`, including `*Claims` for built-in claims.

```go
func (p *Processor) CreateRefresh(claims CustomClaims) (string, error)
```

Uses `RefreshTokenTTL` for expiration instead of `AccessTokenTTL`.

### Token Validation

#### Parse

Verifies a token and returns the claims; a nil error means the token is valid.

```go
func (p *Processor) Parse(tokenString string) (Claims, error)
```

**Returns:**
- `Claims` - Parsed claims (value copy; zero value on error)
- `error` - Error if validation fails (nil means valid)

Note: Parse re-checks the standard registered claims (signature, exp/nbf,
issuer, audience, blacklist) plus the claims' `Validate` method, but does NOT
re-run the deep creation constraints (length limits, injection patterns) —
see [CustomClaims Interface](#customclaims-interface).

Parse decodes into the built-in `Claims`, whose field set is fixed: top-level
payload keys outside that schema (e.g. a custom claims type's `team_id`) are
silently ignored, and that type's `Validate` method never runs. Tokens minted
from a custom claims type must be read back with [ParseInto](#parseinto) or
[RefreshInto](#refreshinto) — pairing `Create` with `Parse` loses those fields.

**Example:**
```go
claims, err := processor.Parse(token)
if err != nil {
    switch {
    case errors.Is(err, jwt.ErrTokenExpired):
        // Handle expired token
    case errors.Is(err, jwt.ErrTokenRevoked):
        // Handle revoked token
    default:
        // Handle other errors
    }
    return
}
// Token is valid, use claims
fmt.Println(claims.Username)
```

#### ParseInto

Verifies a token and populates the provided custom claims; a nil error means
the token is valid.

```go
func (p *Processor) ParseInto(tokenString string, claims CustomClaims) (CustomClaims, error)
```

**Parameters:**
- `tokenString` - JWT token string
- `claims` - Must be a pointer to a type implementing `CustomClaims`. Populated in place. On ANY error — including a closed processor or an empty token — the struct is reset to its zero value, so no unverified token data and no pre-existing field values survive.

**Reuse note** (applies to `ParseInto` and `RefreshInto` alike): pass a
freshly allocated claims value per parse when caller state must not be
combined with token data. A pre-existing `Extra` map on the struct merges
with the token's extra entries (token keys overwrite same-named caller keys,
matching `encoding/json` map semantics), and if a caller kept its own
reference to that map, the reset does not clear the data visible through that
reference.

**Returns:**
- `CustomClaims` - The same claims pointer on success
- `error` - Error if validation fails (nil means valid)

Like `Parse`, ParseInto does not re-run the deep creation constraints; only
the standard registered-claim checks plus the claims' `Validate` method run.

**Example:**
```go
parsedClaims := &MyClaims{}
result, err := processor.ParseInto(token, parsedClaims)
if err != nil {
    log.Fatal(err)
}
fmt.Println(result.(*MyClaims).TeamID)
```

#### ParseUnverified

Parses a token without verifying the signature. This is a method on `*Processor`.

```go
func (p *Processor) ParseUnverified(tokenString string, claims any) error
```

**Warning:** Use only for debugging or when you need to inspect claims without verification.
The returned claims are NOT validated and should NOT be trusted.

The token must still be structurally valid — three non-empty segments (an
empty signature segment is rejected, matching the verified paths) — and the
header is still policy-checked (non-empty, no `crit` parameter
(`ErrCritHeaderUnsupported`), no duplicate `alg`, no insecure algorithm), so
inspection cannot succeed where verification is forbidden.

**Example:**
```go
var parsedClaims jwt.Claims
err := processor.ParseUnverified(token, &parsedClaims)
if err != nil {
    log.Fatal(err)
}
fmt.Printf("UserID: %s\n", parsedClaims.UserID)
```

### Token Refresh

#### Refresh

Creates a new access token using a valid refresh token.

```go
func (p *Processor) Refresh(refreshTokenString string) (string, error)
```

**Parameters:**
- `refreshTokenString` - Valid refresh token

**Returns:**
- `string` - New access token
- `error` - Error if refresh fails

Behavior notes:

- Only tokens whose `token_type` is exactly `"access"` are rejected with
  `ErrTokenTypeMismatch`; tokens with no `token_type` or any other value are
  accepted as refresh tokens. The type check runs before claims-field
  validation, so an access token reports `ErrTokenTypeMismatch` regardless
  of its fields.
- The deep creation constraints (length limits, injection patterns) are
  re-checked for the built-in `*Claims`, so refresh cannot launder field
  values `Create` would reject (relevant when sibling services share the
  signing key); `RefreshInto` additionally re-applies the registered-claims
  string sanitization to custom claims types before minting.
- The new token inherits `NotBefore` from the refresh token; `IssuedAt`,
  `ExpiresAt`, and `ID` are regenerated.
- By default the supplied refresh token is NOT revoked — it remains usable
  until it expires. For one-time-use semantics set
  `Config.RotateRefreshTokens` (the old jti is revoked before the new token
  is minted, fail-closed) or call `Revoke(refreshTokenString)` after a
  successful refresh.

#### RefreshInto

Refreshes a custom-claims refresh token into a new access token.

```go
func (p *Processor) RefreshInto(refreshTokenString string, claims CustomClaims) (string, error)
```

**Parameters:**
- `refreshTokenString` - Valid refresh token
- `claims` - Must be a pointer to a type implementing `CustomClaims`. On ANY error the struct is reset to its zero value.

**Returns:**
- `string` - New access token
- `error` - Error if refresh fails. The deep creation constraints (length
  limits, injection patterns) are re-checked for the built-in `*Claims`, and
  the registered-claims string sanitization from the `Create` paths is
  re-applied for every claims type — refresh cannot launder field values
  `Create` would reject.

### Token Revocation

#### Revoke

Adds a token to the blacklist. The signature and the issuer/audience claims
are verified before the token ID (`jti`) is extracted, so only a token with
a valid signature can be revoked. The exp/nbf checks are deliberately
skipped — expired tokens can still be revoked.

The blacklist entry covers the token's `exp` plus the `ClockSkew` acceptance
window, capped at 30 days; tokens without `exp` (or already expired) get a
7-day entry. When the entry cannot cover the token's remaining validity (no
`exp`, or `exp` + skew beyond the cap), it is still written and
`ErrBlacklistTTLCapped` is returned — the token becomes acceptable again
once the entry expires (see [BLACKLIST.md](BLACKLIST.md)).

```go
func (p *Processor) Revoke(tokenString string) error
```

**Example:**
```go
err := processor.Revoke(token)
if err != nil {
    log.Printf("Revocation failed: %v", err)
}
```

#### IsRevoked

Checks if a token has been revoked. Like `Revoke`, it verifies the signature
and issuer/audience but does not check exp/nbf; returns `(false, nil)` when
the blacklist is not configured.

```go
func (p *Processor) IsRevoked(tokenString string) (bool, error)
```

#### BlacklistStats

Returns a point-in-time snapshot of the built-in blacklist store's saturation
state. `Size` approaching `MaxSize` means the next saturation will evict
still-active revocations; a growing `ActiveEvictions` means it already
happened. The zero value is returned when the processor is closed, the
blacklist is not configured, or a custom `BlacklistStore` without stats
reporting is in use.

```go
type BlacklistStats struct {
    Size            int   // current entries in the store
    MaxSize         int   // configured capacity
    ActiveEvictions int64 // cumulative still-active revocations dropped
}

func (p *Processor) BlacklistStats() BlacklistStats
```

### Lifecycle

All `*Processor` methods are nil-receiver safe: on a nil processor they report
`ErrProcessorClosed` (`IsClosed` reports `true`) instead of panicking. The
`RateLimiter` methods keep their own nil-receiver fail-closed guards as
defense-in-depth, but a typed-nil `*RateLimiter` injected via
`Config.RateLimiter` (as for `Clock` and `Blacklist.Store`) is now rejected at
construction with `ErrInvalidConfig` instead of reaching those per-request
guards. The one exception is `BlacklistStats`, which returns no error and
reports the zero value on a nil or closed processor.

A Processor constructed as a zero value (bypassing `New`) reports
`ErrProcessorNotInitialized` from every operation instead of panicking —
note that `IsClosed` still returns `false` for it, because it was never
closed.

#### Close

Releases resources and securely clears sensitive data. Safe to call multiple
times: the first call closes the blacklist store and rate limiters (including
an injected `RateLimiter`), zeroes the secret key, and drains the shared HMAC
hasher pools; every subsequent call returns `ErrProcessorClosed`.

```go
func (p *Processor) Close() error
```

**Example:**
```go
processor, err := jwt.New(cfg)
if err != nil {
    log.Fatal(err)
}
defer processor.Close()
```

#### IsClosed

Checks if the processor has been closed. Returns `true` for a nil processor.

```go
func (p *Processor) IsClosed() bool
```

---

## Claims Types

### Claims

Standard claims struct with common fields.

```go
type Claims struct {
    // Custom fields
    UserID      string         `json:"user_id,omitempty"`
    Username    string         `json:"username,omitempty"`
    Role        string         `json:"role,omitempty"`
    Permissions []string       `json:"permissions,omitempty"`
    Scopes      []string       `json:"scopes,omitempty"`
    Extra       map[string]any `json:"extra,omitempty"`
    SessionID   string         `json:"session_id,omitempty"`
    ClientID    string         `json:"client_id,omitempty"`

    // Standard JWT claims (embedded)
    RegisteredClaims
}
```

#### Claims JSON methods

`Claims` implements `json.Marshaler` and `json.Unmarshaler` with fast paths
that are byte-for-byte identical to `encoding/json`'s reflection encoding
(anything the fast paths cannot reproduce exactly — escaped strings, nested
objects in `extra`, malformed input — is delegated to `encoding/json`, which
also owns the authoritative error values).

```go
// Identical output to encoding/json's reflection path.
func (c *Claims) MarshalJSON() ([]byte, error)

// Standard library unmarshal semantics, with a fast path for common payloads.
// One exception on both paths: a decoded array field exceeding the
// 1000-element cap — an extra map beyond 1000 merged entries (cumulative
// across duplicate "extra" occurrences) — or a key-declined segment beyond
// 1000 string tokens (Unicode fold aliases like "ſcopes" included) is
// hard-rejected with ErrClaimsArrayTooLarge — no fallback decode runs.
func (c *Claims) UnmarshalJSON(data []byte) error

// Append-style encoding for allocation-sensitive callers: appends the JSON
// encoding to dst and returns the extended slice (advanced API — most
// callers should rely on MarshalJSON). Used internally by the signing
// pipeline to encode claims directly into a reusable buffer.
func (c *Claims) AppendJSON(dst []byte) ([]byte, error)
```

### RegisteredClaims

Standard JWT claims as defined in RFC 7519.

```go
type RegisteredClaims struct {
    Issuer    string        `json:"iss,omitempty"` // Token issuer
    Subject   string        `json:"sub,omitempty"` // Token subject
    Audience  StringOrSlice `json:"aud,omitempty"` // Intended audience (string or []string per RFC 7519 §4.1.3)
    ExpiresAt NumericDate   `json:"exp"`           // Expiration time
    NotBefore NumericDate   `json:"nbf"`           // Not valid before
    IssuedAt  NumericDate   `json:"iat"`           // Issued at time
    ID        string        `json:"jti,omitempty"` // Unique token ID
    TokenType string        `json:"token_type,omitempty"` // Token type: "access" or "refresh" (see TokenTypeAccess / TokenTypeRefresh)
}
```

### NumericDate

Represents a JSON numeric date (Unix timestamp).

```go
type NumericDate struct {
    time.Time
}

func NewNumericDate(t time.Time) NumericDate
```

Wire-format contract (fail-closed):

- Marshaling emits the Unix timestamp; the zero time emits `null` (an absent
  exp/nbf/iat).
- A non-zero date outside `[0, 253402300799]` (pre-1970 or beyond year 9999)
  is a **marshal error**, never a silent `null` — `null` would decode to an
  absent claim, and for `exp` that means a credential that never expires.
- Decoding accepts only integer Unix timestamps: fractional (`1.5`),
  exponent (`1e3`), and negative values are rejected outright (fail-closed),
  although RFC 7519 §2 technically permits them — tokens from an issuer that
  emits such timestamps are refused.
  Token creation therefore refuses such dates.
- Unmarshaling accepts integer timestamps only — as a JSON number or as a
  JSON string containing one (`"1700000000"`, quotes stripped); fractional
  seconds (`1700000000.5`), exponent forms (`1.7e9`), negative values, and
  out-of-range values are rejected. JSON `null` and `"null"` unmarshal to
  the zero time.

### CustomClaims Interface

Interface for custom claims types.

```go
type CustomClaims interface {
    GetRegisteredClaims() *RegisteredClaims
    Validate() error
}
```

### RateLimitKeyer Interface

Optional interface for custom claims types to provide a rate limit key.
Custom types without a Subject that do not implement it skip the per-subject
limiter (the global limiter, if enabled, still applies). The built-in
`*Claims` resolves its key as Subject → UserID → Username instead.

```go
type RateLimitKeyer interface {
    RateLimitKey() string
}
```

---

## Error Types

### Sentinel Errors

Use `errors.Is()` to check for specific error types.

```go
var (
    // Configuration errors
    ErrInvalidConfig        = errors.New("invalid configuration")
    ErrInvalidSecretKey     = errors.New("invalid secret key")
    ErrInvalidSigningMethod = errors.New("invalid signing method")

    // Token errors
    ErrInvalidToken       = errors.New("invalid token")
    ErrEmptyToken         = errors.New("empty token")
    ErrAlgorithmMismatch  = errors.New("token algorithm does not match configured signing method")
    ErrCritHeaderUnsupported = errors.New("unsupported crit header parameter") // RFC 7515 §4.1.11 — never accepted
    ErrTokenRevoked       = errors.New("token revoked")
    ErrTokenMissingID     = errors.New("token missing ID")
    ErrTokenTypeMismatch  = errors.New("token type mismatch")
    ErrRefreshRotationFailed = errors.New("refresh rotation failed")
    ErrExpirationRequired = errors.New("token missing expiration claim")
    ErrTypHeaderMismatch  = errors.New("token typ header does not match JWT")
    ErrUnknownKeyID       = errors.New("token kid header does not match any configured verification key")
    ErrTokenExpired       = errors.New("token expired")
    ErrTokenNotValidYet   = errors.New("token not valid yet")
    ErrTokenInvalidIssuer   = errors.New("token invalid issuer")
    ErrTokenInvalidSubject  = errors.New("token invalid subject")
    ErrTokenInvalidIssuedAt = errors.New("token issued-at claim is in the future")
    ErrTokenInvalidAudience = errors.New("token invalid audience")

    // Blacklist errors
    ErrBlacklistTTLCapped = errors.New("blacklist entry ttl capped; token outlives its revocation")

    // Claims errors
    ErrInvalidClaims       = errors.New("invalid claims")
    ErrClaimsArrayTooLarge = errors.New("claims array exceeds decoded element limit")
    ErrClaimsTooLarge      = errors.New("claims payload exceeds the signing size cap")

    // Rate limiting errors
    ErrRateLimitExceeded = errors.New("rate limit exceeded")

    // Blacklist errors
    ErrBlacklistNotConfigured = errors.New("blacklist not configured")

    // Lifecycle errors
    ErrProcessorClosed         = errors.New("processor closed")
    ErrProcessorNotInitialized = errors.New("processor not initialized; create it with New")
    ErrStoreClosed             = errors.New("blacklist store is closed")
)
```

### Error Handling Pattern

```go
claims, err := processor.Parse(token)
if err != nil {
    switch {
    case errors.Is(err, jwt.ErrTokenExpired):
        // Token has expired - prompt re-login
    case errors.Is(err, jwt.ErrTokenRevoked):
        // Token was revoked - force re-login
    case errors.Is(err, jwt.ErrTokenNotValidYet):
        // Token nbf is in the future - clock sync issue
    case errors.Is(err, jwt.ErrTokenInvalidIssuer):
        // Token issuer mismatch
    case errors.Is(err, jwt.ErrTokenInvalidAudience):
        // Token audience mismatch
    case errors.Is(err, jwt.ErrProcessorClosed):
        // Processor closed - fatal error
    default:
        // Other validation error
    }
    return
}
```

### Per-method error surfaces

Every method reports `ErrProcessorClosed` on a closed processor; all
sentinels below are reachable via `errors.Is` (parse-layer sentinels arrive
wrapped under `ErrInvalidToken`).

| Method | Additional sentinels |
|--------|----------------------|
| `Create` / `CreateRefresh` | `ErrInvalidClaims`, `ErrClaimsTooLarge` (claims JSON exceeds the signing size cap — the token is not minted), `ErrRateLimitExceeded` |
| `Parse` / `ParseInto` | `ErrEmptyToken`, `ErrInvalidToken`, `ErrClaimsArrayTooLarge` (under `ErrInvalidToken`), `ErrAlgorithmMismatch`, `ErrCritHeaderUnsupported` (under `ErrInvalidToken`), `ErrUnknownKeyID` (under `ErrInvalidToken`, only with `VerificationKeys` configured), `ErrExpirationRequired` (default-on gate), `ErrTokenMissingID` (default-on `RequireJTI` gate), `ErrTypHeaderMismatch` (default-on gate), `ErrTokenExpired`, `ErrTokenNotValidYet`, `ErrTokenInvalidIssuedAt` (opt-in `RejectFutureIat` gate), `ErrTokenInvalidIssuer`, `ErrTokenInvalidSubject` (only with `ExpectedSubject` set), `ErrTokenInvalidAudience`, `ErrTokenRevoked`, `ErrInvalidClaims`, `ErrTokenTypeMismatch` (default-on `RejectRefreshAsAccess` gate) |
| `Refresh` / `RefreshInto` | Same list as `Parse`/`ParseInto`, plus `ErrRefreshRotationFailed` and `ErrTokenMissingID` (only with `RotateRefreshTokens`) and `ErrClaimsTooLarge` (the minted replacement exceeds the signing size cap) and `ErrRateLimitExceeded`; here `ErrTokenTypeMismatch` means an access token was supplied, and `ErrTokenMissingID` also fires on jti-less tokens with `RequireJTI`; `ErrBlacklistNotConfigured` is a defensive branch, unreachable via `New` |
| `Revoke` | `ErrEmptyToken`, `ErrBlacklistNotConfigured`, `ErrInvalidToken` (incl. `ErrAlgorithmMismatch` / `ErrCritHeaderUnsupported` under it), `ErrTokenInvalidIssuer`, `ErrTokenInvalidSubject` (only with `ExpectedSubject` set), `ErrTokenInvalidAudience`, `ErrTokenMissingID`, `ErrBlacklistTTLCapped` |
| `IsRevoked` | `ErrEmptyToken`, `ErrInvalidToken` (incl. `ErrAlgorithmMismatch` / `ErrCritHeaderUnsupported` under it), `ErrTokenInvalidIssuer`, `ErrTokenInvalidSubject` (only with `ExpectedSubject` set), `ErrTokenInvalidAudience`, `ErrTokenMissingID` (returns `(false, nil)` when no blacklist is configured) |
| `ParseUnverified` | `ErrEmptyToken`, `ErrClaimsArrayTooLarge`, wrapped parse error (incl. empty-signature-segment, `ErrCritHeaderUnsupported`, duplicate-alg, insecure-algorithm rejections) |
| `Close` | `ErrProcessorClosed` on repeat calls |
| `BlacklistStats` | None (zero value on nil / closed / not-configured / no-stats store) |

### ValidationError

Field-level validation failure with context.

```go
type ValidationError struct {
    Field   string
    Message string
    Err     error
}
```

---

## Interfaces

### TokenManager

The primary interface for JWT token operations. All methods must be safe for concurrent use.

This is a wide aggregate interface kept for API compatibility. Where a narrower
contract suffices, define a smaller interface in the consuming package with
only the methods you call — `*Processor` satisfies it automatically.

```go
type TokenManager interface {
    // Token operations (accept CustomClaims — use &Claims{} for built-in)
    Create(claims CustomClaims) (string, error)
    Parse(tokenString string) (Claims, error)
    CreateRefresh(claims CustomClaims) (string, error)
    Refresh(refreshTokenString string) (string, error)

    // Custom claims target operations
    ParseInto(tokenString string, claims CustomClaims) (CustomClaims, error)
    RefreshInto(refreshTokenString string, claims CustomClaims) (string, error)

    // Common operations
    Revoke(tokenString string) error
    IsRevoked(tokenString string) (bool, error)
    ParseUnverified(tokenString string, claims any) error
    Close() error
    IsClosed() bool
}
```

> **Breaking change:** the former `Validate`/`ValidateInto` methods have been
> removed; use `Parse`/`ParseInto` (identical behavior, the redundant `bool`
> is dropped).

### RateLimitProvider

Interface for custom rate limiters. Implementations must be safe for concurrent use.

```go
type RateLimitProvider interface {
    Allow(key string) bool // Check if a single request is allowed
    Reset(key string)      // Remove rate limit state for a key
    Close()                // Release resources
}
```

The built-in `RateLimiter` also exposes `AllowN(key string, n int) bool` for
batch checks, but that method is not part of the `RateLimitProvider` interface.

### BlacklistStore

Interface for custom blacklist storage backends.

```go
type BlacklistStore interface {
    Add(tokenID string, expiresAt time.Time) error
    Contains(tokenID string) (bool, error)
    Close() error
}
```

### ClockProvider

Interface for custom clock (testing).

```go
type ClockProvider interface {
    Now() time.Time
}

// Built-in implementations:
type SystemClock struct{} // Uses time.Now()
type FixedClock struct { T time.Time } // Returns fixed time
```

---

## Constants

### Signing Methods

```go
const (
    // HMAC signing methods (symmetric)
    SigningMethodHS256 SigningMethod = "HS256"
    SigningMethodHS384 SigningMethod = "HS384"
    SigningMethodHS512 SigningMethod = "HS512"

    // RSA signing methods (asymmetric, PKCS#1 v1.5)
    SigningMethodRS256 SigningMethod = "RS256"
    SigningMethodRS384 SigningMethod = "RS384"
    SigningMethodRS512 SigningMethod = "RS512"

    // RSA-PSS signing methods (asymmetric, recommended over PKCS#1 v1.5)
    SigningMethodPS256 SigningMethod = "PS256"
    SigningMethodPS384 SigningMethod = "PS384"
    SigningMethodPS512 SigningMethod = "PS512"

    // ECDSA signing methods (asymmetric)
    SigningMethodES256 SigningMethod = "ES256"
    SigningMethodES384 SigningMethod = "ES384"
    SigningMethodES512 SigningMethod = "ES512"

    // EdDSA signing method (asymmetric, Ed25519)
    SigningMethodEdDSA SigningMethod = "EdDSA"
)
```

### Validation Limits

The following limits are enforced internally (not exported):

| Limit | Value | Description |
|-------|-------|-------------|
| String field max length | 256 | Maximum length for string fields (checked by byte count, not characters) |
| Array max size | 100 | Maximum elements in arrays (creation) |
| Array decode cap | 1000 | Maximum elements per claims array field at decode time (`aud`/`permissions`/`scopes`/`extra`, nested containers inside an extra value included; pre-verification DoS guard, hard rejection on both decode paths) |
| Extra map decode cap | 1000 | Maximum entries in the merged Extra map at decode time, cumulative across duplicate `extra` occurrences; a declined segment (escaped keys/values, nested containers, non-ASCII keys and Unicode fold aliases like `ſcopes`) is additionally rejected beyond 1000 string tokens counted over the whole segment (same pre-verification DoS guard, hard rejection with `ErrClaimsArrayTooLarge`) |
| Extra claims max fields | 50 | Maximum keys in Extra map |
| Token max size | 196608 | Maximum token size in bytes |
| Segment max length | 174768 | Maximum base64 segment size (internal: `maxSegmentLength`) |
| Decoded payload max size | 131072 | Maximum decoded segment size (internal: `maxDecodedSize`) |
| Signing claims cap | 131070 | Maximum decoded claims payload the sign path accepts; larger claims fail at Create with `ErrClaimsTooLarge` (fail closed — a minted token is always parseable; escape-heavy strings can expand up to 3x in JSON) |

Key-shape rules enforced by `Config.Validate` / `New`: RSA signing and
verification keys must be at least 2048 bits (`ErrInvalidSecretKey`), the
ECDSA curve must match the method (ES256 → P-256, ES384 → P-384,
ES512 → P-521), and EdDSA keys must be full-length Ed25519 keys
(`*ed25519.PrivateKey` 64 bytes, `*ed25519.PublicKey` 32 bytes). Rate limiting bounds: `RateLimitRate` /
`GlobalRateLimitRate` must not exceed 1,000,000 and rate-limit windows must
not exceed 30 days (checked only when `EnableRateLimit` /
`EnableGlobalRateLimit` is true); `NewRateLimiter` clamps a larger window to
that bound regardless of those flags.

Additional parse-time hardening: a header declaring the top-level `alg` key
more than once is rejected (`duplicate alg header parameter` wrapped in
`ErrInvalidToken`), and HMAC secret keys must be at least as long as the
method's hash output (32/48/64 bytes for HS256/HS384/HS512, RFC 7518 §3.2).

These header checks (crit, duplicate `alg`, and nesting depth) run in a
structural scan BEFORE the header is decoded into a map, so a rejected header
cannot amplify its bytes into map allocations before the signature is
verified. A header whose member values nest more than 9999 levels — the exact
depth `encoding/json`'s map decode still accepts — is rejected outright
(`header nesting exceeds maximum supported depth` wrapped in
`ErrInvalidToken`) instead of reaching `encoding/json`'s own depth error,
which fired only after allocating the nested maps; the parse verdict is
unchanged, the pre-verification allocation is gone. Headers within the bound
parse exactly as before (via the fast path, which never decodes the header
into a map); no legitimate JOSE header nests at all. Precedence for a header
violating several rules: crit, then duplicate `alg`, then depth.

---

## Helper Functions

### NewNumericDate

Creates a NumericDate from time.Time.

```go
func NewNumericDate(t time.Time) NumericDate
```

### DefaultBlacklistConfig

Returns default blacklist configuration.

```go
func DefaultBlacklistConfig() BlacklistConfig
```

### NewRateLimiter

Creates a new rate limiter with the specified parameters.

```go
func NewRateLimiter(maxRate int, window time.Duration) *RateLimiter
```

Most callers do not need this constructor: set `Config.EnableRateLimit` (with
`RateLimitRate` / `RateLimitWindow`) and the `Processor` builds its limiter
internally. Use `NewRateLimiter` directly only for a standalone limiter or to
inject a pre-configured one via `Config.RateLimiter` — note that
`Processor.Close` closes an injected limiter.

The limiter tracks at most 10000 keys (override via the `MaxKeys` field
immediately after construction, before first use); when full, stale buckets
are evicted first, then the oldest ~10% are dropped in batches.

---

## Type Assertions

### Checking Algorithm Type

```go
switch cfg.SigningMethod {
case jwt.SigningMethodHS256, jwt.SigningMethodHS384, jwt.SigningMethodHS512:
    // HMAC - symmetric key
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
case jwt.SigningMethodRS256, jwt.SigningMethodRS384, jwt.SigningMethodRS512,
    jwt.SigningMethodPS256, jwt.SigningMethodPS384, jwt.SigningMethodPS512:
    // RSA / RSA-PSS - asymmetric key
    cfg.SigningKey = rsaPrivateKey
case jwt.SigningMethodES256, jwt.SigningMethodES384, jwt.SigningMethodES512:
    // ECDSA - asymmetric key
    cfg.SigningKey = ecdsaPrivateKey
}
```

---
