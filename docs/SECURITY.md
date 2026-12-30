# JWT Library - Security Guide

This document describes the security features and best practices for using the JWT library.

## Security Overview

The JWT library implements multiple security layers including input validation, rate limiting, token revocation, and secure key handling.

### Attack Protection

| Attack Type             | Protection Method                    |
|-------------------------|--------------------------------------|
| **Algorithm Confusion** | Strict algorithm validation          |
| **Timing Attacks**      | Constant-time comparison (`hmac.Equal`) |
| **Injection Attacks**   | Input validation — injection patterns are rejected |
| **DoS Attacks**         | Rate limiting and resource limits    |
| **Replay Attacks**      | Token blacklist with CSPRNG unique IDs (`tok_` + 32 hex characters); optional one-time-use refresh rotation (fail-closed — the old jti is revoked before the new token is minted) |
| **Brute Force**         | Per-subject rate limiting on token creation |

### Security Testing

Security checks (injection patterns, weak keys, hostile tokens, panic guards)
live in the distributed test files rather than a single suite, so run the full
test set with race detection, plus the fuzz targets for the parsing entry
points:

```bash
go test -race ./...
go test -fuzz=FuzzParseWithClaimsHMAC -fuzztime=30s ./internal
```

## Secret Key Security

### Key Requirements

The library enforces strict secret key requirements:

- **Minimum Length**: 32/48/64 bytes for HS256/HS384/HS512 (RFC 7518 §3.2 — the key must be at least as long as the hash output)
- **Entropy**: Must have sufficient character diversity
- **Pattern Detection**: Rejects common weak patterns

### Weak Key Detection

The following keys will be rejected:

```go
// Too short
"short"

// Low entropy
"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"abababababababababababababababab"

// Common patterns
"12345678901234567890123456789012"
"qwertyuiopasdfghjklzxcvbnm123456"
"passwordpasswordpasswordpassword"
```

### Generating Secure Keys

```go
// Use crypto/rand for secure key generation
import (
    crypto_rand "crypto/rand"
    "encoding/base64"
)

func generateSecureKey() (string, error) {
    key := make([]byte, 64)
    _, err := crypto_rand.Read(key)
    if err != nil {
        return "", err
    }
    return base64.URLEncoding.EncodeToString(key), nil
}
```

## Timing Attack Protection

### Constant-Time Operations

The library uses `hmac.Equal` for constant-time signature comparison internally. This prevents attackers from measuring response time differences to deduce information about the expected signature.

```go
// Internal implementation (in internal/hmac.go):
// hmac.Equal(sigBytes, expectedSigBytes) is used for all HMAC verification
// This provides constant-time comparison regardless of input
```

### Uniform Error Responses

Signature mismatch errors return the same generic message (`"signature verification failed"`) in every algorithm family, so the failure reason does not leak information about the expected signature. A signature that is not valid base64 is rejected earlier with a distinct decode-error message; it reveals only the encoding problem, not the expected value.

Error text that echoes attacker-influenced input (algorithm headers, claim keys, malformed timestamp values) is sanitized and truncated (`internal.SanitizeEcho`) before it reaches an error string — control characters are escaped and content is bounded, closing log-injection (CWE-117) and log-flooding channels.

## Memory Security

### Secure Memory Clearing

The library securely clears sensitive data when the processor is closed:

```go
// Internal implementation (in internal/memory.go):
func ZeroBytes(data []byte) {
    clear(data)
    runtime.KeepAlive(data)
}
```

When `Processor.Close()` is called, the secret key bytes are cleared from memory using `ZeroBytes` to minimize the window of exposure.

Rejected tokens cannot leave claims data in the caller's struct either: `ParseInto` and `RefreshInto` reset the claims struct to its zero value on ANY error — including a closed processor or an empty token, before any decoding begins — so no unverified token data and no pre-existing field values survive in it.

### Processor Cleanup

```go
processor, err := jwt.New(cfg)
if err != nil {
    return err
}
defer processor.Close() // Clears secret key from memory

// After Close():
// - Secret key bytes are zeroed
// - Blacklist resources are released
// - Rate limiters are shut down (including an injected one)
// - Shared HMAC hasher pools are drained (pooled key copies zeroed; other
//   processors rebuild their hashers transparently on next use)
// - Further operations return ErrProcessorClosed
```

## DoS Protection

### Input Validation

The library enforces internal limits to prevent DoS attacks:

| Limit | Value | Description |
|-------|-------|-------------|
| `maxTokenLength` | 196608 | Maximum token size in bytes (internal) |
| `maxSegmentLength` | 174768 | Maximum base64 segment size (internal) |
| `maxDecodedSize` | 131072 | Maximum decoded size per JWT segment, header or payload (internal) |
| signing claims cap | 131070 | Maximum decoded claims payload the sign path accepts; larger claims fail at Create with `ErrClaimsTooLarge` instead of minting a token Parse would reject |
| `MaxSize` | 100000 | Default maximum blacklist entries |

### Rate Limiting

Enable rate limiting to protect against abuse:

```go
cfg := jwt.DefaultConfig()
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
cfg.EnableRateLimit = true
cfg.RateLimitRate = 100
cfg.RateLimitWindow = time.Minute

processor, err := jwt.New(cfg)
```

The per-subject limit keys on Subject → UserID → Username for the built-in
`*Claims` (username-only claims are limited too — an empty key does not
bypass the limiter). Custom claims types without a Subject must implement
`RateLimitKeyer` or their requests skip the per-subject limiter; enable
`EnableGlobalRateLimit` for a processor-wide bucket that covers them anyway.

### Error Handling

```go
token, err := processor.Create(&claims)
if err != nil {
    if errors.Is(err, jwt.ErrRateLimitExceeded) {
        http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
        return
    }
    // Handle other errors
}
```

## Token Revocation & Blacklist

### Token Revocation

Revoke tokens to prevent replay attacks:

```go
err := processor.Revoke(tokenString)
if err != nil {
    return fmt.Errorf("failed to revoke token: %w", err)
}
```

Revocation is keyed by the token's `jti`, generated from `crypto/rand`
(`tok_` + 32 hex characters). The blacklist entry covers the token's `exp`
plus the `ClockSkew` acceptance window, capped at 30 days; tokens without
`exp` (or already expired) get a 7-day entry. When the entry cannot cover
the token's remaining validity (no `exp`, or `exp` + skew beyond the cap),
the entry is still written and `Revoke` returns `ErrBlacklistTTLCapped` —
the token becomes acceptable again once the entry expires, so rotate the
signing key or supply a custom store without the cap when full coverage is
required.

Revocation only reaches tokens that carry a `jti`. A token without one
bypasses every blacklist check (the lookup is skipped for an empty ID) for
its whole lifetime. `Revoke` itself rejects jti-less tokens with
`ErrTokenMissingID`; `Config.RequireJTI` (default on) also refuses
such tokens at validation time — turn it off only when consuming jti-less
tokens from other issuers and revocation is not used.
Tokens issued by this processor always carry a generated `jti`, so the flag
only gates tokens from other issuers.

### Blacklist Configuration

```go
cfg := jwt.DefaultConfig()
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
cfg.Blacklist = jwt.BlacklistConfig{
    MaxSize:         100000,
    CleanupInterval: 5 * time.Minute,
}

processor, err := jwt.New(cfg)
```

### Checking Revoked Tokens

Blacklist checking is automatic during validation:

```go
_, err := processor.Parse(tokenString)
if err != nil {
    if errors.Is(err, jwt.ErrTokenRevoked) {
        http.Error(w, "Token has been revoked", http.StatusUnauthorized)
        return
    }
}
```

## Input Validation

### Claims Validation

The library validates all claims fields to prevent injection attacks:

```go
// Automatic validation during token creation
claims := &jwt.Claims{
    UserID:   "user123",
    Username: "john.doe",
    Role:     "admin",
}

token, err := processor.Create(claims)
if err != nil {
    return fmt.Errorf("validation failed: %w", err)
}
```

### Field Limits

- Maximum field length: 256 bytes (strings are length-checked by byte count; a multi-byte UTF-8 character counts per byte)
- Maximum array size: 100 elements (creation — this includes `[]string` values inside `extra`, which are capped like every other array)
- Maximum decoded array elements: 1000 per claims array field (parse; pre-verification DoS guard — a decode-time hard rejection, distinct from the creation-side 100-element cap)
- Maximum decoded extra map entries: 1000, cumulative across duplicate `extra` occurrences; a declined extra segment (escaped keys/values, nested containers) is additionally rejected beyond 1000 string tokens over the whole segment (same pre-verification DoS guard — bounds what decodes before the signature is checked; the creation-side cap is 50)
- Maximum extra claims: 50 entries
- Maximum claims payload at signing: ~128 KiB decoded — claims whose JSON encoding exceeds the parse-side segment bound fail at Create with `ErrClaimsTooLarge` (fail closed: the library never mints a token its own Parse would reject as oversized; escape-heavy strings such as runs of `\t` or invalid UTF-8 can expand up to 3x in JSON and reach this cap at the documented per-field limits)
- Null bytes and control characters below 0x20 are rejected in string values — `tab`, `\n`, and `\r` are the legitimate exceptions (escape claim values before writing them to logs; 0x7F/DEL is escaped on encode, not rejected); Extra keys additionally reject `\r`/`\n`
- Duplicate `alg` header keys are rejected (RFC 8259 §4 Objects: names SHOULD be unique — duplicates are ambiguous, last-wins in some parsers, an error in others)
- Out-of-range timestamps (`exp`/`nbf`/`iat` before 1970 or beyond year 9999) fail closed:
  marshaling is an error, so token creation refuses them instead of minting a silent
  `null` claim (for `exp`, a credential that never expires)
- Refresh re-checks the deep creation constraints (length limits, injection patterns)
  for the built-in `*Claims`, so refresh cannot launder field values `Create` would
  reject (relevant when sibling services share the signing key)

## Algorithm Validation

### Strict Algorithm Enforcement

The library enforces strict algorithm validation:

- Rejects "none" algorithm tokens
- Supports HMAC: HS256, HS384, HS512
- Supports RSA: RS256, RS384, RS512
- Supports RSA-PSS: PS256, PS384, PS512
- Supports ECDSA: ES256, ES384, ES512
- Supports EdDSA: Ed25519 (EdDSA, RFC 8037)
- Validates algorithm in token header matches configured algorithm
- Prevents algorithm confusion attacks

```go
cfg := jwt.DefaultConfig()
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
cfg.SigningMethod = jwt.SigningMethodHS256

processor, err := jwt.New(cfg)
```

### Header Parameter Policy

- **`crit` rejection** (RFC 7515 §4.1.11): a token whose header carries a
  top-level `crit` (critical) parameter is always rejected with
  `ErrCritHeaderUnsupported` — the RFC requires rejecting tokens that use
  critical extensions the implementation does not understand, and this library
  implements none. Tokens issued by this library never carry `crit`. `crit`
  strings inside values or nested containers are not header parameters and do
  not trigger the rejection.
- **Duplicate `alg` rejection**: a header declaring `alg` more than once is
  rejected (RFC 8259 §4 Objects duplicate-name ambiguity).
- **Header-supplied key material is ignored**: `jku`, `jwk`, `x5u`, `x5c` are
  never read — verification keys come only from `Config` (RFC 8725 §3.6), so
  key-injection via header parameters is structurally impossible. A `kid`
  header is honored only when `Config.VerificationKeys` is configured, and
  then solely as an index into that operator-managed map — the key material
  itself still comes only from configuration. Without `VerificationKeys`,
  `kid` is ignored like the other key headers.

## Thread Safety

All public APIs are goroutine-safe:

```go
processor, err := jwt.New(cfg)

// Multiple goroutines can safely use the same processor
go func() {
    claims, _ := processor.Parse(token1)
}()

go func() {
    claims, _ := processor.Parse(token2)
}()
```

### Resource Management

Always close processors to release resources:

```go
processor, err := jwt.New(cfg)
if err != nil {
    return err
}
defer processor.Close()
```

Resource-lifecycle invariants (audited, pinned by `lifecycle_test.go`):

- The library owns exactly **one background goroutine** (the built-in
  blacklist store's auto-cleanup loop) plus its ticker. `Close()` stops the
  ticker, closes the shutdown channel, and waits on the goroutine's
  WaitGroup before returning — after `Close`, no library goroutine remains.
  A Processor dropped without `Close` is reclaimed by the GC fallback (which
  also closes custom `BlacklistStore` implementations).
- The library performs **no file or network I/O** and holds no file handles;
  `context` propagation does not apply (no blocking operations — all inputs
  are size-bounded and processed synchronously).
- **Memory is bounded**: both stores evict under capacity pressure
  (`MaxSize` / `MaxKeys`, stale-first then oldest-batch) and clear their
  scratch slices on `Close`; every `sync.Pool` entry is GC-drainable with
  size guards, pooled `Core` structs are field-cleared before reuse, and
  secret key material is zeroed on `Close`.

### Panic Safety Contract

The audited bounds of the library's panic protection:

- **Library code never panics on any input**, including hostile tokens: every
  failure path returns an error, and the hand-rolled header/claims scanners
  are bounds-checked with fail-closed fallbacks to `encoding/json`. (The
  only `panic` sites in the package are init-time developer invariants
  that cannot fire from a public API call.)
- **Nil, zero-value, and closed receivers are guarded**: operations on a nil
  or zero-value Processor report `ErrProcessorClosed` /
  `ErrProcessorNotInitialized`; typed-nil claims report `ErrInvalidClaims`;
  typed-nil `Clock` / `RateLimiter` / `Blacklist.Store` are rejected at
  construction (`ErrInvalidConfig`) instead of panicking on first use. The
  built-in claims types' pointer-receiver methods are nil-receiver safe too:
  `(*Claims)(nil).Validate` reports an error and `GetRegisteredClaims`
  returns nil, and the JSON marshal/unmarshal methods of `Claims`,
  `NumericDate`, and `StringOrSlice` emit `null` or report an error rather
  than panicking.
- **User-supplied implementations run on the caller's own goroutine** —
  `CustomClaims.Validate` / `GetRegisteredClaims`, `Clock.Now`,
  `BlacklistStore` methods, a custom `RateLimiter`, and
  `BlacklistConfig.OnActiveEviction`. Per Go convention their panics
  propagate to the caller; wrap your own callbacks if you need error
  conversion.
- **Library-controlled background paths are panic-contained**: the GC-time
  fallback that closes the blacklist store when a Processor is dropped
  without `Close`, and the built-in store's auto-cleanup goroutine, both
  recover from a panicking user implementation (custom store `Close`,
  custom clock) instead of crashing the process. An explicit `Close()`
  still propagates store errors and panics to its caller.

## Security Best Practices

### Key Management

```go
// Use environment variables
secretKey := os.Getenv("JWT_SECRET_KEY")
if secretKey == "" {
    log.Fatal("JWT_SECRET_KEY required")
}

// Never hardcode secrets
// secretKey := "hardcoded-secret" // BAD
```

### Token Expiration

```go
cfg := jwt.DefaultConfig()
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
cfg.AccessTokenTTL = 15 * time.Minute
cfg.RefreshTokenTTL = 7 * 24 * time.Hour

processor, err := jwt.New(cfg)
```

### Error Handling

```go
claims, err := processor.Parse(token)
if err != nil {
    http.Error(w, "Invalid token", http.StatusUnauthorized)
    // Avoid logging the actual token value
    return
}
```

### Security Checklist

- [ ] Secret key is at least 32 bytes
- [ ] Key stored in environment variables
- [ ] Access token TTL is short (15 minutes recommended)
- [ ] Hardening flags verified (default on): `RequireExpiration` (tokens without `exp` never expire otherwise), `RequireJTI`, `RejectRefreshAsAccess` (refresh tokens must not serve as access credentials), `RejectTypMismatch` — set one to `false` only when consuming foreign tokens of that shape
- [ ] Rate limiting enabled in production (`EnableRateLimit` + `EnableGlobalRateLimit`)
- [ ] Blacklist management configured
- [ ] Error handling doesn't leak information
- [ ] Security tests pass: `go test -race ./...`

## Security Resources

### Standards & Specifications

- [RFC 7519 - JSON Web Token (JWT)](https://tools.ietf.org/html/rfc7519)
- [RFC 7515 - JSON Web Signature (JWS)](https://tools.ietf.org/html/rfc7515)
- [OWASP JWT Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)

### Security Testing

```bash
go test -race ./...
go vet ./...
```

---

For security questions or to report vulnerabilities, please follow responsible disclosure practices.
