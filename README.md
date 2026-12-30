# Go JWT Library

[![Go Version](https://img.shields.io/github/go-mod/go-version/cybergodev/jwt)](https://github.com/cybergodev/jwt/blob/main/go.mod)
[![pkg.go.dev](https://pkg.go.dev/badge/github.com/cybergodev/jwt.svg)](https://pkg.go.dev/github.com/cybergodev/jwt)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A Go JWT library built entirely on the standard library. HMAC, RSA, RSA-PSS,
and ECDSA signing; built-in token revocation, rate limiting, and hardened
validation defaults; struct-based configuration.

**[中文文档](README_zh-CN.md)** | **[www.cybergo.dev/jwt](https://www.cybergo.dev/jwt)**

---

## Key Features

- **Simple API** — create, validate, and revoke tokens with a few lines of code
- **Input validation** — length limits, control-character filtering, injection-pattern detection, decode-side DoS caps
- **Performance** — object pooling and single-pass claim encoding on the hot paths (see [PERFORMANCE.md](docs/PERFORMANCE.md))
- **Zero dependencies** — built entirely on the Go standard library
- **Thread-safe** — all `Processor` operations are goroutine-safe (see [CONCURRENCY.md](docs/CONCURRENCY.md))
- **Multiple algorithms** — HMAC, RSA, RSA-PSS, ECDSA, and EdDSA (Ed25519) signing methods

## Installation

Requires **Go 1.26** or later.

```bash
go get github.com/cybergodev/jwt
```

## Quick Start

### Minimal Configuration (HMAC)

The simplest way to use the library - start with `DefaultConfig()`:

```go
package main

import (
    "fmt"
    "log"

    "github.com/cybergodev/jwt"
)

func main() {
    // Start with DefaultConfig() for sensible defaults
    // Then customize only what you need
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"

    processor, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer processor.Close()

    // Create user claims
    claims := jwt.Claims{
        UserID:      "user123",
        Username:    "john_doe",
        Role:        "admin",
        SessionID:   "session_12345",
        Permissions: []string{"read", "write"},
    }

    // Create token (pass pointer - Claims implements CustomClaims via pointer receiver)
    token, err := processor.Create(&claims)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("Token:", token)

    // Validate token
    parsedClaims, err := processor.Parse(token)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("User: %s, Role: %s\n", parsedClaims.Username, parsedClaims.Role)

    // Revoke token (add to blacklist)
    err = processor.Revoke(token)
    if err != nil {
        log.Printf("Revocation failed: %v", err)
    }
}
```

### Full Configuration (Recommended for Production)

For applications needing full configuration control:

```go
package main

import (
    "fmt"
    "log"
    "time"

    "github.com/cybergodev/jwt"
)

func main() {
    // Use DefaultConfig() as a starting point
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
    cfg.AccessTokenTTL = 15 * time.Minute
    cfg.RefreshTokenTTL = 7 * 24 * time.Hour
    cfg.Issuer = "my-app"
    // HMAC key minimums: 32/48/64 bytes for HS256/HS384/HS512. The 44-byte
    // sample key satisfies HS256; use a longer key for HS384/HS512.
    cfg.SigningMethod = jwt.SigningMethodHS256

    // Optional: Enable rate limiting
    cfg.EnableRateLimit = true
    cfg.RateLimitRate = 100
    cfg.RateLimitWindow = time.Minute

    // Optional: Configure blacklist (shown at its defaults; the built-in
    // store always runs auto-cleanup)
    cfg.Blacklist = jwt.BlacklistConfig{
        MaxSize:         100000,
        CleanupInterval: 5 * time.Minute,
    }

    processor, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer processor.Close()

    claims := jwt.Claims{
        UserID:   "user123",
        Username: "john_doe",
        Role:     "admin",
    }

    // Create access token (pass pointer)
    accessToken, err := processor.Create(&claims)
    if err != nil {
        log.Fatal(err)
    }

    // Create refresh token (longer TTL)
    refreshToken, err := processor.CreateRefresh(&claims)
    if err != nil {
        log.Fatal(err)
    }

    // Validate token
    parsedClaims, err := processor.Parse(accessToken)
    if err != nil {
        log.Fatal("Invalid token")
    }
    fmt.Printf("User: %s\n", parsedClaims.Username)

    // Refresh access token using refresh token
    newAccessToken, err := processor.Refresh(refreshToken)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("New access token:", newAccessToken[:50]+"...")

    // Revoke token
    err = processor.Revoke(accessToken)
    if err != nil {
        log.Printf("Revocation failed: %v", err)
    }

    // Check if token is revoked
    isRevoked, err := processor.IsRevoked(accessToken)
    if err != nil {
        log.Printf("Check failed: %v", err)
    }
    fmt.Printf("Token revoked: %v\n", isRevoked)
}
```

### Asymmetric Signing (RSA/ECDSA)

For distributed systems requiring public/private key separation:

```go
package main

import (
    "crypto/rand"
    "crypto/rsa"
    "fmt"
    "log"

    "github.com/cybergodev/jwt"
)

func main() {
    // Generate RSA key pair (use 2048+ bits in production)
    privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
    if err != nil {
        log.Fatal(err)
    }

    // Create processor with RSA private key
    cfg := jwt.DefaultConfig()
    cfg.SigningKey = privateKey           // *rsa.PrivateKey or *ecdsa.PrivateKey
    cfg.SigningMethod = jwt.SigningMethodRS256
    cfg.Issuer = "my-secure-service"

    processor, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer processor.Close()

    claims := jwt.Claims{
        UserID:   "user123",
        Username: "john_doe",
        Role:     "admin",
    }

    token, err := processor.Create(&claims)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("RSA Token:", token[:50]+"...")

    // Validate token
    parsedClaims, err := processor.Parse(token)
    if err != nil {
        log.Fatal("Invalid token")
    }
    fmt.Printf("User: %s\n", parsedClaims.Username)
}
```

For ECDSA, replace the key generation lines and method (ES256 uses the P-256
curve; ES384/ES512 use P-384/P-521):

```go
privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
if err != nil {
    log.Fatal(err)
}
cfg.SigningKey = privateKey // *ecdsa.PrivateKey
cfg.SigningMethod = jwt.SigningMethodES256
```

Add `"crypto/ecdsa"` and `"crypto/elliptic"` to the imports.

For Ed25519 (EdDSA — deterministic signing, fixed 64-byte signatures):

```go
pub, priv, err := ed25519.GenerateKey(rand.Reader)
if err != nil {
    log.Fatal(err)
}
cfg.SigningKey = &priv // *ed25519.PrivateKey
cfg.SigningMethod = jwt.SigningMethodEdDSA
```

Add `"crypto/ed25519"` to the imports.

> **VerificationKey**: For verification-only services, set `cfg.VerificationKey` to the public key. When set, verification uses `VerificationKey` instead of deriving the public key from `SigningKey`. See [Asymmetric Example](examples/04_asymmetric/main.go) for a complete demonstration.
>
> **VerificationKeys (kid rotation)**: Set `cfg.VerificationKeys` to a map of key-ID → public key to accept tokens whose `kid` header names an entry — useful while rotating verification keys. Tokens without a `kid` keep verifying against `VerificationKey`. Asymmetric methods only; an unknown `kid` is rejected with `ErrUnknownKeyID`.

### Custom Claims

For applications needing custom claim types:

```go
package main

import (
    "errors"
    "fmt"
    "log"

    "github.com/cybergodev/jwt"
)

// Define custom claims type
type MyClaims struct {
    UserID string   `json:"user_id"`
    TeamID string   `json:"team_id"`
    Roles  []string `json:"roles,omitempty"`
    jwt.RegisteredClaims
}

// Implement jwt.CustomClaims interface
func (c *MyClaims) GetRegisteredClaims() *jwt.RegisteredClaims {
    return &c.RegisteredClaims
}

func (c *MyClaims) Validate() error {
    if c.UserID == "" {
        return errors.New("user_id is required")
    }
    return nil
}

func main() {
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"

    processor, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer processor.Close()

    // Create token with custom claims
    claims := &MyClaims{
        UserID: "user123",
        TeamID: "team-abc",
        Roles:  []string{"admin", "developer"},
    }

    token, err := processor.Create(claims)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("Token:", token[:50]+"...")

    // Validate token with custom claims
    // (on error the claims struct is reset to zero — no unverified data survives)
    parsedClaims := &MyClaims{}
    result, err := processor.ParseInto(token, parsedClaims)
    if err != nil {
        log.Fatal("Invalid token")
    }
    fmt.Printf("UserID: %s, TeamID: %s\n", result.(*MyClaims).UserID, result.(*MyClaims).TeamID)
}
```

## Configuration

### Configuration Options

```go
cfg := jwt.DefaultConfig()

// === Signing configuration (choose one) ===
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"  // For HMAC algorithms
// cfg.SecretKeyBytes = keyBytes                              // []byte alternative — set exactly one; lets the caller zero the original after New
cfg.SigningKey = privateKey                                  // For RSA/ECDSA/Ed25519 (*rsa.PrivateKey, *ecdsa.PrivateKey, or *ed25519.PrivateKey)
cfg.VerificationKey = publicKey                              // Optional: public key for verification only (tokens without a kid)
// cfg.VerificationKeys = map[string]any{"new-key-id": pub}  // Optional: kid-keyed verification keys (key rotation; asymmetric methods only)
cfg.SigningMethod = jwt.SigningMethodHS256                   // See table below

// === Token settings ===
cfg.AccessTokenTTL = 15 * time.Minute
cfg.RefreshTokenTTL = 7 * 24 * time.Hour
cfg.Issuer = "my-app"
cfg.ExpectedAudience = "my-api"                              // Optional: validate that aud contains this value; empty skips the check
cfg.ExpectedSubject = "svc-a"                                // Optional: validate that sub equals this value exactly; empty skips the check
cfg.RequireExpiration = true                                 // Default true: validate that the token carries exp; false skips the check
cfg.RequireJTI = true                                        // Default true: validate that the token carries jti; false skips the check
cfg.RejectRefreshAsAccess = true                             // Default true: validate that the token is not a refresh token; false skips the check
cfg.RejectTypMismatch = true                                 // Default true: validate that a present typ header is JWT; false skips the check
cfg.RejectFutureIat = false                                  // Optional (default false): reject tokens whose iat is in the future beyond ClockSkew
// cfg.StrictTokenTypes = true                               // Optional (default false): token_type must be exactly "access" (Parse) / "refresh" (Refresh)
cfg.RotateRefreshTokens = true                               // Optional: one-time-use refresh; revoke old token before minting (default false)
cfg.ClockSkew = 30 * time.Second                             // Optional: leeway for exp/nbf/iat vs clock drift (default 0)

// === Blacklist settings (embedded in Config) ===
cfg.Blacklist = jwt.BlacklistConfig{
    MaxSize:          100000,           // Default: 100000
    CleanupInterval:  5 * time.Minute,  // Default: 5 * time.Minute
    OnActiveEviction: nil,              // Optional: built-in store only — invoked once per still-active revocation dropped at saturation (the fail-open moment); ignored when Store is set
    Store:            nil,              // Optional: custom BlacklistStore implementation
}

// === Rate limiting ===
cfg.EnableRateLimit = true
cfg.RateLimitRate = 100            // Max requests per subject per window (Default: 100)
cfg.RateLimitWindow = time.Minute  // Per-user rate limit window (Default: 1 * time.Minute)
cfg.RateLimiter = nil              // Optional: custom RateLimitProvider implementation
cfg.EnableGlobalRateLimit = false  // Processor-wide bucket over all operations (Default: false)
cfg.GlobalRateLimitRate = 1000     // Default: 10x RateLimitRate (capped at 1000000)
cfg.GlobalRateLimitWindow = time.Minute

// === Clock provider (optional, for testing) ===
cfg.Clock = jwt.FixedClock{T: time.Now()}  // Defaults to SystemClock

processor, err := jwt.New(cfg)
if err != nil {
    log.Fatal(err)
}
defer processor.Close()
```

### Production Security Checklist

The four hardening flags default to **on** — every token this
library mints carries `exp`, `jti`, `token_type`, and `typ:"JWT"`, so
deployments that both issue and validate with this library are unaffected.
The flags govern foreign tokens; review them when consuming tokens from other
issuers, and set a flag to `false` to restore the historical acceptance
behavior:

| Setting | Default | Why it is on | Turn it off when |
|---------|---------|--------------|------------------|
| `RequireExpiration` | `true` | Tokens without `exp` never expire (RFC 8725 §3.1) | Consuming exp-less tokens from a legacy issuer |
| `RequireJTI` | `true` | Tokens without `jti` bypass every revocation check and cannot be revoked | Consuming jti-less tokens when revocation is not used |
| `RejectRefreshAsAccess` | `true` | A 7-day refresh token otherwise works as an access credential via `Parse` | Legacy flows that present refresh tokens to access endpoints |
| `RejectTypMismatch` | `true` | Rejects tokens whose `typ` header is present but not `JWT` (RFC 8725 §3.11) — a present-but-non-string or empty typ counts as present; typ-less tokens stay accepted | Consuming RFC 9068-style tokens (`typ: "at+jwt"`) or other non-JWT typ conventions; note tokens minted by older releases carry the truncated `typ: "JW"` and need re-issuing under this default |

Still opt-in (default `false`):

| Setting | Recommended | Why |
|---------|-------------|-----|
| `EnableRateLimit` | `true` | Per-subject limiting keys on Subject → UserID → Username |
| `EnableGlobalRateLimit` | `true` | Processor-wide backstop for subject rotation; also covers custom claims types that resolve no rate-limit key |

### Supported Signing Methods

| Method | Type | Description |
|--------|------|-------------|
| `SigningMethodHS256` | HMAC | SHA-256 (default; secret key ≥ 32 bytes) |
| `SigningMethodHS384` | HMAC | SHA-384 (secret key ≥ 48 bytes) |
| `SigningMethodHS512` | HMAC | SHA-512 (secret key ≥ 64 bytes) |
| `SigningMethodRS256` | RSA | SHA-256 (2048+ bit key) |
| `SigningMethodRS384` | RSA | SHA-384 (2048+ bit key) |
| `SigningMethodRS512` | RSA | SHA-512 (2048+ bit key) |
| `SigningMethodPS256` | RSA-PSS | SHA-256 (2048+ bit key, recommended over RS*) |
| `SigningMethodPS384` | RSA-PSS | SHA-384 (2048+ bit key) |
| `SigningMethodPS512` | RSA-PSS | SHA-512 (2048+ bit key) |
| `SigningMethodES256` | ECDSA | SHA-256 (P-256 curve) |
| `SigningMethodES384` | ECDSA | SHA-384 (P-384 curve) |
| `SigningMethodES512` | ECDSA | SHA-512 (P-521 curve) |
| `SigningMethodEdDSA` | EdDSA | Ed25519 (deterministic signing, fixed 64-byte signature; `*ed25519.PrivateKey` to sign, `*ed25519.PublicKey` to verify) |

## Claims Structure

### Built-in Claims

```go
claims := jwt.Claims{
    // Custom fields
    UserID:      "user123",
    Username:    "john_doe",
    Role:        "admin",
    Permissions: []string{"read", "write"},
    Scopes:      []string{"api:read", "api:write"},
    SessionID:   "sess-abc123",
    ClientID:    "client-xyz789",

    // Extra fields (any additional data)
    Extra: map[string]any{
        "department": "engineering",
        "location":   "us-west",
    },

    // Standard JWT claims (embedded RegisteredClaims)
    // Issuer, Subject, Audience, ExpiresAt, NotBefore, IssuedAt, ID
}
```

> **Extra field restrictions**: Values in the `Extra` map support the JSON scalars (`nil`, `bool`, `int`, `int64`, `float64`), `string`, `[]string`, and flat `[]any` arrays of those scalars — the same shapes token decoding produces, so parsed claims round-trip through `Create`. Nested maps and nested arrays are rejected during validation. Maximum 50 keys per map.

> **Logging note**: string claim values may legitimately contain tab, newline, and carriage return (every other control character is rejected at creation). Escape claim values before writing them to logs — a newline inside `Username` or `Role` forges log lines downstream.

### Registered Claims (Standard JWT)

| Field | JSON Key | Description |
|-------|----------|-------------|
| `Issuer` | `iss` | Token issuer |
| `Subject` | `sub` | Token subject |
| `Audience` | `aud` | Intended audience (accepts string or array) |
| `ExpiresAt` | `exp` | Expiration time |
| `NotBefore` | `nbf` | Not valid before |
| `IssuedAt` | `iat` | Issued at time |
| `ID` | `jti` | Unique token ID |
| `TokenType` | `token_type` | `"access"` or `"refresh"`; set by `Create`/`CreateRefresh`, checked by the refresh paths |

## HTTP Server Integration

### Gin Framework

```go
func JWTMiddleware(processor *jwt.Processor) gin.HandlerFunc {
    return func(c *gin.Context) {
        authHeader := c.GetHeader("Authorization")
        token := strings.TrimPrefix(authHeader, "Bearer ")
        if token == authHeader {
            c.JSON(401, gin.H{"error": "Invalid authorization format"})
            c.Abort()
            return
        }

        claims, err := processor.Parse(token)
        if err != nil {
            c.JSON(401, gin.H{"error": "Invalid token"})
            c.Abort()
            return
        }

        c.Set("user", claims)
        c.Next()
    }
}
```

### Standard Library

```go
func loginHandler(processor *jwt.Processor) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        claims := jwt.Claims{
            UserID:   "user123",
            Username: "john_doe",
            Role:     "admin",
        }

        token, err := processor.Create(&claims)
        if err != nil {
            http.Error(w, err.Error(), http.StatusInternalServerError)
            return
        }

        json.NewEncoder(w).Encode(map[string]string{
            "access_token": token,
            "token_type":   "Bearer",
        })
    }
}

func protectedHandler(processor *jwt.Processor) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        authHeader := r.Header.Get("Authorization")
        tokenString := strings.TrimPrefix(authHeader, "Bearer ")
        if tokenString == authHeader {
            http.Error(w, "Invalid authorization format", http.StatusUnauthorized)
            return
        }

        claims, err := processor.Parse(tokenString)
        if err != nil {
            http.Error(w, "Invalid token", http.StatusUnauthorized)
            return
        }

        json.NewEncoder(w).Encode(map[string]string{
            "message": "Access granted",
            "user":    claims.Username,
            "role":    claims.Role,
        })
    }
}
```

## Security Features

### Input Validation
- **Secret Key Requirements**: Minimum 32/48/64 bytes for HS256/HS384/HS512 (RFC 7518 §3.2) with entropy validation
- **Claims Validation**: String length limits, array size limits, control character filtering
- **Pattern Detection**: Blocks suspicious patterns (XSS, SQL injection, path traversal)
- **Size Limits**: Maximum 256 bytes per string field, 100 items per array (creation), 50 keys in Extra
- **Parse Hardening**: Duplicate `alg` header keys rejected; claims arrays capped at 1000 elements and the Extra map capped at 1000 merged entries at decode time; a failed `ParseInto`/`RefreshInto` resets the claims struct to zero so no unverified token data survives

### Token Security
- **Algorithm Verification**: Strict signing method validation (prevents algorithm confusion attacks)
- **Header Hardening**: Duplicate `alg` headers, `crit` parameters (RFC 7515 §4.1.11), and insecure algorithms are rejected; header-supplied key material (`jku`/`x5c`) is ignored — keys come only from configuration. A `kid` header is honored only as an index into the operator-configured `VerificationKeys` map (verification-side key rotation); by default `kid` is ignored too
- **Token Revocation**: Blacklist support with configurable cleanup
- **Expiration Enforcement**: Automatic validation of `exp` and `nbf` claims; optional `RejectFutureIat` rejects absurd future-dated `iat` values (RFC 8725 §3.6)
- **Issuer/Subject/Audience Validation**: Issuer validation is always on (an empty `Issuer` defaults to `jwt-service` and cannot be disabled); subject (`ExpectedSubject`) and audience (`ExpectedAudience`) validation are optional

### Operational Security
- **Rate Limiting**: Token bucket algorithm with per-user limits
- **Thread Safety**: All operations are goroutine-safe
- **Secure Cleanup**: Secret keys are zeroed on processor close
- **Resource Limits**: Configurable blacklist size

## Error Handling

### Error Checking Pattern

```go
claims, err := processor.Parse(token)
if err != nil {
    switch {
    case errors.Is(err, jwt.ErrTokenExpired):
        // Token has expired
    case errors.Is(err, jwt.ErrTokenRevoked):
        // Token was revoked
    case errors.Is(err, jwt.ErrInvalidToken):
        // Token is malformed or invalid signature (also wraps
        // ErrAlgorithmMismatch / ErrCritHeaderUnsupported /
        // ErrClaimsArrayTooLarge from the parse paths)
    case errors.Is(err, jwt.ErrTokenNotValidYet):
        // Token nbf claim is in the future
    case errors.Is(err, jwt.ErrTokenInvalidIssuer):
        // Token issuer does not match
    case errors.Is(err, jwt.ErrTokenInvalidAudience):
        // Token audience does not match
    case errors.Is(err, jwt.ErrExpirationRequired):
        // Token has no exp claim while RequireExpiration is enabled
    case errors.Is(err, jwt.ErrTokenTypeMismatch):
        // Refresh token used as access token (RejectRefreshAsAccess), or access token used for refresh
    case errors.Is(err, jwt.ErrInvalidClaims):
        // Claims validation failed
    default:
        // Other error
    }
}
```

### Available Errors

| Error | Description |
|-------|-------------|
| `ErrInvalidConfig` | Configuration validation failed (including both `SecretKey` and `SecretKeyBytes` set) |
| `ErrInvalidSecretKey` | Key is missing, too short, or too weak — also wrong key type or ECDSA curve mismatch |
| `ErrInvalidSigningMethod` | Unsupported signing method |
| `ErrInvalidToken` | Token is malformed or signature invalid (parse-path wrapper: `ErrAlgorithmMismatch`, `ErrCritHeaderUnsupported`, and `ErrClaimsArrayTooLarge` are reachable under it via `errors.Is`) |
| `ErrClaimsArrayTooLarge` | A decoded claims array or the `Extra` map exceeds the 1000-element decode cap (pre-verification DoS guard) |
| `ErrClaimsTooLarge` | Claims payload's JSON encoding exceeds the signing-side size cap (~128 KiB decoded) — the token is not minted (Create/CreateRefresh/Refresh/RefreshInto) |
| `ErrEmptyToken` | Empty token string provided |
| `ErrAlgorithmMismatch` | Token algorithm does not match configured method |
| `ErrCritHeaderUnsupported` | Token header carries a `crit` parameter — never accepted; the library implements no critical extensions (RFC 7515 §4.1.11) |
| `ErrTokenRevoked` | Token exists in blacklist |
| `ErrTokenExpired` | Token has expired |
| `ErrTokenNotValidYet` | Token nbf claim is in the future |
| `ErrTokenInvalidIssuer` | Token issuer does not match |
| `ErrTokenInvalidSubject` | Token subject does not match the configured subject (`ExpectedSubject`) |
| `ErrTokenInvalidAudience` | Token audience does not match |
| `ErrTokenInvalidIssuedAt` | Token `iat` claim is in the future beyond `ClockSkew` while `RejectFutureIat` is set (off by default) |
| `ErrUnknownKeyID` | Token `kid` names no key in `VerificationKeys` (wrapped under `ErrInvalidToken` on the verification paths) |
| `ErrTokenMissingID` | Token missing jti claim — rotation requires it; validation rejects jti-less tokens while `RequireJTI` is set (default on) |
| `ErrTokenTypeMismatch` | Refresh received a non-refresh token; or a refresh token presented to Parse/ParseInto while `RejectRefreshAsAccess` is set (default on); or any non-exact token_type on the validation paths while `StrictTokenTypes` is set (opt-in) |
| `ErrRefreshRotationFailed` | Rotation enabled and revoking the old refresh token failed |
| `ErrBlacklistTTLCapped` | Token blacklisted, but its remaining validity exceeds the entry TTL cap (30d) or it has no exp; the entry was written and the token becomes acceptable again once the entry expires |
| `ErrExpirationRequired` | Token missing exp while `RequireExpiration` set (default on) |
| `ErrTypHeaderMismatch` | Token `typ` header is present but not `JWT` while `RejectTypMismatch` set (default on) — non-string and empty typ count as present (typ-less tokens stay accepted) |
| `ErrInvalidClaims` | Claims validation failed |
| `ErrRateLimitExceeded` | Rate limit exceeded (Create/CreateRefresh/Refresh/RefreshInto only — the validation paths never return it) |
| `ErrBlacklistNotConfigured` | Blacklist operation without configuration |
| `ErrProcessorClosed` | Processor has been closed |
| `ErrProcessorNotInitialized` | Processor constructed as a zero value instead of via `New` |
| `ErrStoreClosed` | Store has been closed |

### Structured Error Types

For applications needing programmatic access to error details:

```go
// ValidationError - field-level validation failures (from claims deep validation)
var verr *jwt.ValidationError
if errors.As(err, &verr) {
    fmt.Println("Field:", verr.Field, "Issue:", verr.Message)
}
```

## API Reference

### Creating a Processor

```go
// Minimal — start from DefaultConfig()
cfg := jwt.DefaultConfig()
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
processor, err := jwt.New(cfg)
```

```go
// Full configuration — override what you need
cfg := jwt.DefaultConfig()
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~" // 44 bytes: sized for HS256 (HS384/HS512 need 48/64)
cfg.Issuer = "my-app"
cfg.SigningMethod = jwt.SigningMethodHS256
processor, err := jwt.New(cfg)
```

### Processor Methods

| Method | Description |
|--------|-------------|
| `Create(claims CustomClaims) (string, error)` | Create access token |
| `Parse(token string) (Claims, error)` | Validate token and return built-in Claims |
| `CreateRefresh(claims CustomClaims) (string, error)` | Create refresh token |
| `Refresh(refreshToken string) (string, error)` | Refresh access token |
| `ParseInto(token string, claims CustomClaims) (CustomClaims, error)` | Validate with custom claims type |
| `RefreshInto(refreshToken string, claims CustomClaims) (string, error)` | Refresh with custom claims type |
| `Revoke(token string) error` | Add token to blacklist |
| `IsRevoked(token string) (bool, error)` | Check if token is revoked |
| `BlacklistStats() BlacklistStats` | Snapshot of blacklist size/capacity/dropped-active count (built-in store; zero for custom stores without stats) |
| `ParseUnverified(token string, claims any) error` | Parse without signature verification — claims are NOT validated; inspection/logging only |
| `Close() error` | Release resources |
| `IsClosed() bool` | Check if processor is closed |

### CustomClaims Interface

```go
type CustomClaims interface {
    GetRegisteredClaims() *RegisteredClaims
    Validate() error
}
```

`*Claims` implements `CustomClaims` automatically. Pass `&claims` to methods accepting `CustomClaims`.

### Optional Interfaces

Custom claims types may implement `RateLimitKeyer` to provide a rate limit key when `Subject` is empty:

```go
type RateLimitKeyer interface {
    RateLimitKey() string
}
```

The built-in `*Claims` needs no keyer: its key resolves Subject → UserID → Username, so username-only claims are rate limited too.

### Extensibility Interfaces

| Interface | Purpose |
|-----------|---------|
| `TokenManager` | Core token operations (implemented by `*Processor`) |
| `BlacklistStore` | Custom blacklist storage backend (e.g., Redis) |
| `RateLimitProvider` | Custom rate limiting implementation |
| `ClockProvider` | Time injection (use `SystemClock` or `FixedClock` for testing) |

#### Custom Blacklist Store Example

```go
// Implement BlacklistStore for Redis or other backends
type RedisStore struct {
    client *redis.Client
}

func (s *RedisStore) Add(tokenID string, expiresAt time.Time) error {
    return s.client.Set(context.Background(), "blacklist:"+tokenID, "1", time.Until(expiresAt)).Err()
}

func (s *RedisStore) Contains(tokenID string) (bool, error) {
    n, err := s.client.Exists(context.Background(), "blacklist:"+tokenID).Result()
    return n > 0, err
}

func (s *RedisStore) Close() error {
    return s.client.Close()
}

// Use in config
cfg.Blacklist = jwt.BlacklistConfig{
    Store: &RedisStore{client: rdb},
}
```

## Helper Types & Functions

| Symbol | Description |
|--------|-------------|
| `NumericDate` | JSON numeric date (Unix timestamp) for JWT time claims |
| `NewNumericDate(t time.Time) NumericDate` | Create NumericDate from time.Time |
| `StringOrSlice` | Audience claim type — accepts string or array per RFC 7519 |
| `RateLimiter` | Built-in token bucket rate limiter (implements `RateLimitProvider`) |
| `NewRateLimiter(maxRate int, window time.Duration) *RateLimiter` | Create a new rate limiter |
| `DefaultBlacklistConfig() BlacklistConfig` | Returns blacklist config with sensible defaults |

> **NumericDate interop note**: decoding accepts only integer Unix timestamps —
> fractional (`1.5`), exponent (`1e3`), and negative values are rejected outright (fail-closed),
> although RFC 7519 §2 technically permits them; tokens from an issuer that emits such
> timestamps are refused. Encoding writes the Unix second (sub-second precision is truncated
> silently) and errors only on out-of-range values (pre-1970, beyond year 9999).

```go
// NumericDate for JWT time claims
expiresAt := jwt.NewNumericDate(time.Now().Add(time.Hour))

// StringOrSlice for audience claims
claims.Audience = jwt.StringOrSlice{"api-v1", "api-v2"}

// Standalone rate limiter
rl := jwt.NewRateLimiter(100, time.Minute)
rl.Allow("user:123")  // true/false
rl.Close()

// Default blacklist config
blCfg := jwt.DefaultBlacklistConfig()
// MaxSize: 100000, CleanupInterval: 5 * time.Minute
```

## Detailed Documentation

| Documentation | Content | Use Case |
|---------------|---------|----------|
| [API Reference](docs/API.md) | Complete API documentation | Development reference |
| [Security Guide](docs/SECURITY.md) | Security features explained | Security audits |
| [Performance Guide](docs/PERFORMANCE.md) | Performance optimization tips | High-concurrency scenarios |
| [Integration Examples](docs/EXAMPLES.md) | Framework integration code | Project integration |
| [Best Practices](docs/BEST_PRACTICES.md) | Production environment guide | Deployment |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Common problem solutions | Issue diagnosis |
| [Concurrency Guide](docs/CONCURRENCY.md) | Thread safety and patterns | Concurrent applications |
| [Blacklist Guide](docs/BLACKLIST.md) | Revocation backends & Redis reference | Production revocation |

## License

MIT License - See [LICENSE](LICENSE) file for details.
