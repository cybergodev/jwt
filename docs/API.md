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
    SigningKey      any           // For asymmetric algorithms (*rsa.PrivateKey or *ecdsa.PrivateKey)
    VerificationKey any           // Optional: public key for verification only (*rsa.PublicKey or *ecdsa.PublicKey); ECDSA key's curve must match the method (ErrInvalidSecretKey)
    SigningMethod   SigningMethod // HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512

    // Token configuration
    AccessTokenTTL    time.Duration // Default: 15 minutes (supports YAML/JSON: access_token_ttl)
    RefreshTokenTTL   time.Duration // Default: 7 days (supports YAML/JSON: refresh_token_ttl)
    Issuer            string        // Default: "jwt-service" (supports YAML/JSON: issuer)
    ExpectedAudience  string        // Optional: reject tokens without matching aud claim (supports YAML/JSON: expected_audience)
    RequireExpiration bool          // Optional: reject tokens missing exp with ErrExpirationRequired (Default: false; supports YAML/JSON: require_expiration)
    RejectRefreshAsAccess bool      // Optional: Parse/ParseInto reject token_type "refresh" tokens with ErrTokenTypeMismatch; Refresh/RefreshInto are unaffected (Default: false; supports YAML/JSON: reject_refresh_as_access)
    RejectTypMismatch bool           // Optional: Parse/ParseInto/Refresh/RefreshInto reject tokens whose typ header is present but not exactly "JWT" with ErrTypHeaderMismatch; typ-less tokens stay accepted; Revoke/IsRevoked/ParseUnverified are unaffected (Default: false; supports YAML/JSON: reject_typ_mismatch)
    RotateRefreshTokens bool        // Optional: one-time-use refresh — Refresh/RefreshInto revoke the old jti before minting, fail-closed (Default: false; supports YAML/JSON: rotate_refresh_tokens)
    ClockSkew        time.Duration  // Optional: leeway for exp/nbf to tolerate issuer/validator clock drift; rejected if negative or above 1 hour (Default: 0; supports YAML/JSON: clock_skew)

    // Blacklist configuration (embedded)
    Blacklist BlacklistConfig // Supports YAML/JSON: blacklist

    // Rate limiting
    EnableRateLimit bool              // Default: false (supports YAML/JSON: enable_rate_limit)
    RateLimitRate   int               // Default: 100 (supports YAML/JSON: rate_limit_rate)
    RateLimitWindow time.Duration     // Default: 1 minute (supports YAML/JSON: rate_limit_window)
    RateLimiter     RateLimitProvider // Optional: custom rate limiter (not serialized)
    EnableGlobalRateLimit bool          // Default: false (supports YAML/JSON: enable_global_rate_limit)
    GlobalRateLimitRate   int           // Default: 10x RateLimitRate (supports YAML/JSON: global_rate_limit_rate)
    GlobalRateLimitWindow time.Duration // Default: RateLimitWindow (supports YAML/JSON: global_rate_limit_window)

    // Clock provider for time operations (optional, defaults to SystemClock)
    Clock ClockProvider // Optional: inject custom clock for testing (not serialized)
}
```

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
| `RateLimitRate` | 100 |
| `RateLimitWindow` | 1 minute |
| `Blacklist` | DefaultBlacklistConfig() |

### BlacklistConfig

Configuration for the token blacklist.

```go
type BlacklistConfig struct {
    CleanupInterval   time.Duration  // Cleanup interval (default: 5 minutes; built-in store only)
    MaxSize           int            // Maximum entries (default: 100000; built-in store only)
    EnableAutoCleanup bool           // Enable automatic cleanup (default: true; effectively advisory — the built-in store always cleans up expired entries regardless of this flag, and a custom Store manages its own expiry)
    Store             BlacklistStore // Optional: custom store; when set, CleanupInterval, MaxSize, and EnableAutoCleanup are ignored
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
- `claims` - Must be a pointer to a type implementing `CustomClaims`. Populated in place. On error the struct is reset to its zero value, so no unverified token data survives.

**Returns:**
- `CustomClaims` - The same claims pointer on success
- `error` - Error if validation fails (nil means valid)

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

#### RefreshInto

Refreshes a custom-claims refresh token into a new access token.

```go
func (p *Processor) RefreshInto(refreshTokenString string, claims CustomClaims) (string, error)
```

**Parameters:**
- `refreshTokenString` - Valid refresh token
- `claims` - Must be a pointer to a type implementing `CustomClaims`

**Returns:**
- `string` - New access token
- `error` - Error if refresh fails

### Token Revocation

#### Revoke

Adds a token to the blacklist.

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

Checks if a token has been revoked.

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
`ErrProcessorClosed` (`IsClosed` reports `true`) instead of panicking. The same
guarantee covers a typed-nil `*RateLimiter` injected via `Config.RateLimiter`
(requests are denied, fail-closed).

#### Close

Releases resources and securely clears sensitive data.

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
    ErrTokenRevoked       = errors.New("token revoked")
    ErrTokenMissingID     = errors.New("token missing ID")
    ErrTokenTypeMismatch  = errors.New("token type mismatch")
    ErrRefreshRotationFailed = errors.New("refresh rotation failed")
    ErrExpirationRequired = errors.New("token missing expiration claim")
    ErrTypHeaderMismatch  = errors.New("token typ header does not match JWT")
    ErrTokenExpired       = errors.New("token expired")
    ErrTokenNotValidYet   = errors.New("token not valid yet")
    ErrTokenInvalidIssuer   = errors.New("token invalid issuer")
    ErrTokenInvalidAudience = errors.New("token invalid audience")

    // Blacklist errors
    ErrBlacklistTTLCapped = errors.New("blacklist entry ttl capped; token outlives its revocation")

    // Claims errors
    ErrInvalidClaims       = errors.New("invalid claims")
    ErrClaimsArrayTooLarge = errors.New("claims array exceeds decoded element limit")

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
    case errors.Is(err, jwt.ErrRateLimitExceeded):
        // Rate limit exceeded - retry later
    case errors.Is(err, jwt.ErrProcessorClosed):
        // Processor closed - fatal error
    default:
        // Other validation error
    }
    return
}
```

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
)
```

### Validation Limits

The following limits are enforced internally (not exported):

| Limit | Value | Description |
|-------|-------|-------------|
| String field max length | 256 | Maximum length for string fields |
| Array max size | 100 | Maximum elements in arrays (creation) |
| Array decode cap | 1000 | Maximum elements per claims array field at decode time (`aud`/`permissions`/`scopes`/`extra`; pre-verification DoS guard) |
| Extra claims max fields | 50 | Maximum keys in Extra map |
| Token max size | 131072 | Maximum token size in bytes |
| Segment max length | 87384 | Maximum base64 segment size (internal: `maxSegmentLength`) |
| Decoded payload max size | 65536 | Maximum decoded segment size (internal: `maxDecodedSize`) |

Additional parse-time hardening: a header declaring the top-level `alg` key
more than once is rejected (`duplicate alg header parameter` wrapped in
`ErrInvalidToken`), and HMAC secret keys must be at least as long as the
method's hash output (32/48/64 bytes for HS256/HS384/HS512, RFC 7518 §3.0.2).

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
