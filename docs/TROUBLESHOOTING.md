# JWT Library - Troubleshooting Guide

Common issues, solutions, and debugging techniques for the JWT library.

## Table of Contents

- [Common Errors](#common-errors)
- [Configuration Issues](#configuration-issues)
- [Token Issues](#token-issues)
- [Performance Issues](#performance-issues)
- [Security Issues](#security-issues)
- [Debugging Techniques](#debugging-techniques)
- [FAQ](#faq)

---

## Common Errors

### ErrInvalidSecretKey

**Symptoms:**
```
invalid secret key: minimum 32 bytes required for HS256, got 16
```

**Cause:** Secret key is too short for the signing method (HS256 ≥32, HS384 ≥48, HS512 ≥64 bytes per RFC 7518 §3.2) or has insufficient entropy.

**Solution:**
```go
// ❌ Too short
cfg.SecretKey = "short-key"

// ✅ At least 32 bytes with good entropy
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+"

// ✅ Generate programmatically — crypto/rand only, never math/rand
// (import crypto_rand "crypto/rand"; see SECURITY.md for the full import block)
func generateKey() (string, error) {
    key := make([]byte, 32)
    if _, err := crypto_rand.Read(key); err != nil {
        return "", err
    }
    return base64.URLEncoding.EncodeToString(key), nil
}
```

### ErrTokenExpired

**Symptoms:**
```
token expired
```

**Cause:** Token's `exp` claim is in the past.

**Solution:**
```go
_, err := processor.Parse(token)
if errors.Is(err, jwt.ErrTokenExpired) {
    // Option 1: Prompt user to refresh
    return &RefreshRequiredError{}

    // Option 2 (in the non-expired branch): mint a fresh access token with
    // newToken, err := processor.Refresh(refreshToken)
}

// Prevent expiration by setting appropriate TTL
cfg.AccessTokenTTL = 15 * time.Minute

// Note: Config.ClockSkew also tolerates clock drift on exp — a token is
// accepted up to ClockSkew past its expiration time.
```

### ErrTokenRevoked

**Symptoms:**
```
token revoked
```

**Cause:** Token exists in the blacklist.

**Solutions:**

1. **Expected behavior** - User logged out, token was revoked
2. **Saturation eviction** - When the built-in store reaches `MaxSize`, it
   evicts entries with the earliest expiry first, which can drop
   still-active revocations (fail-open). Detect it via
   `processor.BlacklistStats().ActiveEvictions` or the `OnActiveEviction`
   callback, and size the store for peak revocation volume (see
   BLACKLIST.md).
3. **Custom store issue** - Only with a custom `BlacklistStore`: a store
   that fails to expire entries keeps reporting tokens as revoked. The
   built-in store always cleans up expired entries automatically, so this
   cause cannot occur with it.

```go
// Size the built-in store for peak revocation volume and monitor saturation
cfg.Blacklist = jwt.BlacklistConfig{
    CleanupInterval: 5 * time.Minute,
    MaxSize:         100000,
}
cfg.Blacklist.OnActiveEviction = func(tokenID string, expiresAt time.Time) {
    log.Printf("WARNING: active revocation evicted: %s", tokenID)
}
```

### ErrTokenNotValidYet

**Symptoms:**
```
token not valid yet
```

**Cause:** Token's `nbf` (not before) claim is in the future.

**Common causes:**
1. Clock skew between servers
2. Token created with future `nbf`

**Solution:**
```go
// Add clock skew tolerance via Config.ClockSkew.
// It applies to both exp and nbf: a token is accepted from ClockSkew
// before its nbf and up to ClockSkew after its exp.
// Keep it minimal — seconds, not minutes.
cfg.ClockSkew = 30 * time.Second

// Check server time synchronization
// Ensure NTP is configured on all servers
```

### ErrProcessorClosed

**Symptoms:**
```
processor closed
```

**Cause:** Attempting to use processor after `Close()` was called.

**Solution:**
```go
// Check before using
if processor.IsClosed() {
    return errors.New("service unavailable")
}

// Or handle gracefully
_, err := processor.Parse(token)
if errors.Is(err, jwt.ErrProcessorClosed) {
    // Return service unavailable
    return &ServiceUnavailableError{}
}
```

Note: a nil `*Processor` also reports `ErrProcessorClosed`. A Processor
constructed as a zero value (bypassing `New`) reports
`ErrProcessorNotInitialized` instead — `IsClosed()` returns `false` for it,
because it was never closed.

### ErrProcessorNotInitialized

**Symptoms:**
```
processor not initialized; create it with New
```

**Cause:** A `Processor` was constructed as a zero value
(`var p jwt.Processor` or `&jwt.Processor{}`) instead of via `jwt.New(cfg)`,
so it has no clock or signing material.

**Solution:**
```go
// ❌ Zero value is not usable — every operation reports
// ErrProcessorNotInitialized. Do not declare one:
var broken jwt.Processor

// ✅ Always construct via New
processor, err := jwt.New(cfg)
if err != nil {
    log.Fatal(err)
}
```

### ErrExpirationRequired

**Symptoms:**
```
token missing expiration claim
```

**Cause:** `Config.RequireExpiration` is enabled (default on) and
the token carries no `exp` claim — such a token would otherwise never expire.
Tokens issued by this processor always carry `exp` (derived from the TTL), so
this concerns third-party or legacy tokens.

**Solution:**
```go
cfg.RequireExpiration = true // default on

// Reject tokens without exp (the default) or accept the risk explicitly
// (flag false, historical behavior) when consuming exp-less tokens from a
// legacy issuer.
```

### ErrCritHeaderUnsupported

**Symptoms:**
```
unsupported crit header parameter
```

**Cause:** The token's header carries a top-level `crit` (critical) header
parameter. RFC 7515 §4.1.11 requires rejecting tokens that use critical
extensions the implementation does not understand; this library implements
none, so every crit-bearing header is rejected — on
Parse/ParseInto/Refresh/RefreshInto, Revoke/IsRevoked, and ParseUnverified
alike. Tokens created by this library never carry `crit`, so this always
concerns tokens from another issuer or a hand-crafted token.

**Solution:**
```go
// The token cannot be accepted by this library. Either have the issuer stop
// declaring crit extensions, or verify such tokens with a JOSE library that
// implements the extension the crit list names (e.g. "b64", RFC 7797).
```

### ErrTokenMissingID (RequireJTI)

**Symptoms:**
```
token missing ID
```
on `Parse` / `ParseInto` / `Refresh` / `RefreshInto` for a signature-valid token.

**Cause:** `Config.RequireJTI` is enabled (default on) and the
token carries no `jti` claim. Without `jti` a token bypasses every revocation
check and cannot be revoked, so revocation-dependent deployments reject it.
(The same sentinel appears on `Revoke` for jti-less tokens regardless of the
flag — revocation is keyed on the ID — and on `Refresh` with
`RotateRefreshTokens` when rotation cannot revoke the old token.)

**Solution:**
```go
// Issue tokens through this processor (Create always stamps a random jti),
// or have the co-issuer add jti to its tokens. Disable the flag
// (cfg.RequireJTI = false) only if you accept that jti-less tokens are
// unrevokable.
```

### ErrTypHeaderMismatch

**Symptoms:**
```
token typ header does not match JWT
```

**Cause:** `Config.RejectTypMismatch` is enabled (default on) and
the token's `typ` header parameter is present but not exactly `"JWT"`.
Presence includes a present-but-non-string or present-but-empty `typ`; a
genuinely absent `typ` is accepted (many external issuers omit it). Affects
Parse/ParseInto/Refresh/RefreshInto; Revoke, IsRevoked, and ParseUnverified
are never affected.

**Solution:**
```go
// Tokens created by this library always carry typ:"JWT" and are unaffected.
// Disable the gate (cfg.RejectTypMismatch = false) when consuming tokens
// with other typ conventions (e.g. RFC 9068 "at+jwt") or when tokens from
// older releases carrying the truncated typ "JW" must keep verifying until
// they can be re-issued.
```

### ErrTokenInvalidSubject

**Symptoms:**
```
token invalid subject
```

**Cause:** `Config.ExpectedSubject` is set and the token's `sub` claim is
missing or not exactly equal to it (case-sensitive), mirroring the issuer
rule. Applied on every verification path, including `Revoke`/`IsRevoked`.

**Solution:**
```go
// Set RegisteredClaims.Subject = cfg.ExpectedSubject on the claims you pass
// to Create/CreateRefresh (creation never stamps sub), or have the co-issuer
// stamp the expected value. Leave ExpectedSubject empty to skip the check.
```

### ErrTokenInvalidIssuedAt

**Symptoms:**
```
token issued-at claim is in the future
```

**Cause:** `Config.RejectFutureIat` is enabled (opt-in, default off) and the
token's `iat` claim lies more than `ClockSkew` in the future — an absurd
timestamp per RFC 8725 §3.6 that indicates a misconfigured or hostile issuer.
`Revoke`/`IsRevoked` are unaffected (they never check timestamp claims).

**Solution:**
```go
// Fix the issuer's clock or token minting. Raise ClockSkew only if the
// future stamp is a known clock-drift artifact. Disable the gate
// (cfg.RejectFutureIat = false) to restore the lenient default.
```

### ErrUnknownKeyID

**Symptoms:**
```
token kid header does not match any configured verification key
```
reachable via `errors.Is` under `ErrInvalidToken` on the verification paths.

**Cause:** `Config.VerificationKeys` is configured and the token's `kid`
header names no entry in the map. Tokens WITHOUT a `kid` verify against
`VerificationKey` instead; `VerificationKeys` applies only to asymmetric
methods and is rejected at `New` for HMAC.

**Solution:**
```go
// Add the kid to cfg.VerificationKeys (or rotate it out deliberately).
// A kid header is only ever an index into this operator-managed map —
// the key material itself always comes from configuration.
```

### ErrTokenTypeMismatch

**Symptoms:**
```
token type mismatch: refresh token presented as access token
```
or, on the Refresh/RefreshInto paths:
```
token type mismatch: expected refresh token, got access token
```

**Cause:** Wrong token type for the operation:

- Parse/ParseInto saw a `token_type: "refresh"` token while
  `RejectRefreshAsAccess` is enabled (default on; exact string
  match only — tokens without a `token_type` or with unknown values are
  unaffected).
- Refresh/RefreshInto received an access token (only an exact `"access"`
  token_type is rejected).
- `StrictTokenTypes` is enabled (opt-in, default off): Parse/ParseInto then
  accept only the exact `"access"` value and Refresh/RefreshInto only the
  exact `"refresh"` value — missing or unknown `token_type` values are
  rejected with this sentinel too.

**Solution:**
```go
// Route by endpoint: access tokens go to Parse, refresh tokens to Refresh
newAccess, err := processor.Refresh(refreshTokenString)
if err != nil {
    return err
}
// ... return newAccess to the caller

// The access-path guard is on by default so a long-lived refresh token
// cannot serve as an access credential for its full (long) TTL; set
// cfg.RejectRefreshAsAccess = false only for legacy flows that present
// refresh tokens to access endpoints. StrictTokenTypes (opt-in) tightens
// both routes to exact matches for deployments that consume only this
// library's tokens.
```

### ErrRefreshRotationFailed

**Symptoms:**
```
refresh rotation failed: <store error>
```

**Cause:** `Config.RotateRefreshTokens` is enabled and revoking the supplied
refresh token failed before a new token could be minted — **no new token was
issued** (fail-closed ordering: revocation precedes minting).

**Solution:**
```go
newToken, err := processor.Refresh(refreshToken)
if errors.Is(err, jwt.ErrRefreshRotationFailed) {
    // The revocation write FAILED: the old refresh token was NOT revoked
    // and remains valid until it expires or is explicitly revoked; no new
    // token was issued either. Inspect the wrapped error for the root
    // cause (e.g. a custom Redis store losing connectivity) and retry.
    return fmt.Errorf("rotation failed, token not revoked: %w", err)
}
```

Related: a refresh token without a `jti` claim cannot be revoked and is
rejected with `ErrTokenMissingID`.

### ErrBlacklistTTLCapped

**Symptoms:**
```
blacklist entry ttl capped; token outlives its revocation
```

**Cause:** A token was blacklisted, but its entry TTL was capped at 30 days
while the token remains valid longer (remaining validity beyond 30 days, or
no `exp` at all). The entry **was written**; the token becomes acceptable
again once the entry expires.

**Solution:**
```go
err := processor.Revoke(token)
if errors.Is(err, jwt.ErrBlacklistTTLCapped) {
    // Coverage is partial: rotate the signing key or supply a custom
    // BlacklistStore without the cap when full coverage is required.
    // Refresh rotation ignores this condition and proceeds.
    log.Printf("partial revocation coverage for token")
}
```

### ErrClaimsArrayTooLarge

**Symptoms:**
```
invalid token: claims array exceeds decoded element limit: limit 1000
```

**Cause:** A decoded claims array field (`aud`, `permissions`, `scopes`, or
a value inside `extra` — nested containers included) exceeded the
1000-element decode cap, the `extra` map itself exceeded 1000 merged
entries (cumulative across duplicate `extra` occurrences), or a segment
declined at its key — non-ASCII keys and Unicode fold aliases such as
`ſcopes` (U+017F folds to `s`) count toward the same 1000-string-token
segment cap. This is a pre-verification DoS guard against quote-dense
payloads; the token is rejected outright with no fallback decode.
Reachable from Parse/ParseInto/Refresh/RefreshInto and ParseUnverified.

**Solution:**
```go
_, err := processor.Parse(token)
if errors.Is(err, jwt.ErrClaimsArrayTooLarge) {
    // Also matches ErrInvalidToken — check the specific sentinel first.
    // Fix at the issuer: keep array claims within 1000 elements and the
    // extra map within 1000 entries.
}
```

### ErrRateLimitExceeded

**Symptoms:**
```
rate limit exceeded
```

**Cause:** A token operation (Create/CreateRefresh/Refresh) hit a rate
limit:

- The **per-subject** limiter, keyed by Subject → UserID → Username (or a
  `RateLimitKeyer` implementation on custom claims), or
- The **processor-wide global** bucket (only when `EnableGlobalRateLimit`
  is set), which applies across all subjects and is checked first.

One configuration-related case surfaces as this error as well: an injected
limiter closed by `Processor.Close` denies everything afterwards, because
`Allow` returns false once a limiter is closed. (A typed-nil `*RateLimiter`
cannot reach this path — `Config.Validate` rejects it at construction with
`ErrInvalidConfig`.)

**Solution:**
```go
// Raise the subject limit or widen the window
cfg.EnableRateLimit = true
cfg.RateLimitRate = 1000
cfg.RateLimitWindow = time.Minute

// If the global bucket is the binding constraint, raise it
cfg.EnableGlobalRateLimit = true
cfg.GlobalRateLimitRate = 20000 // default: 10x the subject rate, capped at 1000000
```

---

## Configuration Issues

### Issue: Config validation fails with no clear error

**Symptoms:**
```
invalid configuration
```

**Debug:**
```go
cfg := jwt.DefaultConfig()
cfg.SecretKey = os.Getenv("JWT_SECRET")

if err := cfg.Validate(); err != nil {
    // Config errors wrap a sentinel and carry the concrete reason in the
    // message. (*jwt.ValidationError is only produced by claims validation
    // during Create/Parse — never by Config.Validate.)
    switch {
    case errors.Is(err, jwt.ErrInvalidSecretKey):
        log.Printf("Secret key problem: %v", err)
    case errors.Is(err, jwt.ErrInvalidSigningMethod):
        log.Printf("Signing method problem: %v", err)
    case errors.Is(err, jwt.ErrInvalidConfig):
        log.Printf("Configuration problem: %v", err)
    default:
        log.Printf("Configuration invalid: %v", err)
    }
}
```

**Common causes:**
1. Empty `SecretKey`
2. `AccessTokenTTL >= RefreshTokenTTL`
3. Invalid `SigningMethod`
4. Missing `SigningKey` for asymmetric methods

### Issue: Asymmetric key validation fails

**Symptoms:**
```
invalid secret key: RSA method requires *rsa.PrivateKey, got string
```

**Solution:**
```go
// Ensure proper key type
block, _ := pem.Decode(keyData)
if block == nil {
    log.Fatal("failed to decode PEM block")
}

privateKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
if err != nil {
    log.Fatal(err)
}
rsaKey, ok := privateKey.(*rsa.PrivateKey)
if !ok {
    log.Fatal("not an RSA private key")
}

cfg := jwt.DefaultConfig()
cfg.SigningKey = rsaKey  // Must be *rsa.PrivateKey, not []byte or string
cfg.SigningMethod = jwt.SigningMethodRS256
```

### Issue: Blacklist configuration ignored

**Symptoms:** Blacklist settings not taking effect.

**Cause:** The built-in blacklist store normalizes zero-valued fields. `normalizeConfig` fills `MaxSize` and `CleanupInterval` from defaults when left at zero. The built-in store always cleans up expired entries (auto-cleanup is not configurable — this prevents unbounded memory growth), and a custom `BlacklistStore` owns its own expiry handling.

**Solution:**
```go
// Both forms work — normalizeConfig applies blacklist defaults automatically:
cfg := jwt.DefaultConfig()
cfg.SecretKey = key
cfg.Blacklist.MaxSize = 50000
cfg.Blacklist.CleanupInterval = 10 * time.Minute

// or, starting from a zero Config (defaults are still applied):
cfg := jwt.Config{SecretKey: key}

// With a custom store, expiry handling is the store's responsibility
// (e.g. Redis keys with TTLs):
// cfg.Blacklist.Store = myStore
```

---

## Token Issues

### Issue: Token works on one server but not another

**Symptoms:** Token validates on server A but fails on server B.

**Causes:**

1. **Different secret keys**
```bash
# Check environment variables
echo $JWT_SECRET_KEY
```

2. **Clock skew**
```bash
# Check server time
date
# Ensure NTP is synchronized
timedatectl status
```

3. **Different configuration**
```go
// Log configuration on startup
log.Printf("Config: %+v", cfg)
```

### Issue: Token claims are empty after validation

**Symptoms:** Token validates but claims fields are empty.

**Cause:** Claims type mismatch.

**Solution:**
```go
// If using custom claims, use ParseInto with jwt.RegisteredClaims embedding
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

claims := &MyClaims{}
if _, err := processor.ParseInto(token, claims); err != nil {
    log.Fatal(err)
}
fmt.Println(claims.TeamID) // Now accessible
```

### Issue: Token too large

**Symptoms:**
```
token too large: maximum 196608 characters allowed
```

**Cause:** The total token string (header.payload.signature) exceeds the
196608-character limit — too many claims or large claim values.

A related large-payload failure on the creation side is
`claims payload exceeds the signing size cap` (`ErrClaimsTooLarge`):
Create refuses claims whose JSON encoding exceeds the parse-side segment
bound (~128 KiB decoded) instead of minting a token Parse would reject —
escape-heavy strings (runs of `\t` or invalid UTF-8) can expand up to 3x
in JSON and cross the cap at the documented per-field limits.

Another related large-payload failure is
`invalid token: claims array exceeds decoded element limit`
(`ErrClaimsArrayTooLarge`): the token fits within the size limit but a
decoded array claim exceeds the 1000-element cap (or a key-declined
segment exceeds the 1000-string-token cap).

**Solution:**
```go
// Minimize claims
claims := &jwt.Claims{
    UserID: "user123", // Essential only
    Role:   "admin",
}

// Avoid large Extra map
// ❌ Bad
claims.Extra = map[string]any{
    "permissions": make([]string, 100),
    "metadata":    largeObject,
}

// ✅ Good - keep Extra minimal
claims.Extra = map[string]any{
    "org_id": "org-123",
}
```

---

## Performance Issues

### Issue: High memory usage

**Symptoms:** Memory keeps growing.

**Causes:**

1. **Blacklist growing without cleanup**
```go
// The built-in store always cleans up expired entries automatically
// (a custom Store manages its own expiry). Tune the cleanup cadence and capacity instead:
cfg.Blacklist.CleanupInterval = 5 * time.Minute
cfg.Blacklist.MaxSize = 100000

// Monitor: if MaxSize is saturated, still-active revocations get evicted
stats := processor.BlacklistStats()
if stats.Size >= stats.MaxSize {
    log.Printf("blacklist at capacity: %d/%d, dropped=%d",
        stats.Size, stats.MaxSize, stats.ActiveEvictions)
}
```

2. **Creating processor per request**
```go
// ❌ Bad - creates new processor each time
func handler(w http.ResponseWriter, r *http.Request) {
    processor, _ := jwt.New(cfg)
    defer processor.Close()
}

// ✅ Good - reuse processor
var processor *jwt.Processor
func init() {
    processor, _ = jwt.New(cfg)
}
```

### Issue: Slow token validation

**Symptoms:** Token validation takes too long.

**Debug:**
```go
start := time.Now()
_, err := processor.Parse(token)
log.Printf("Validation took: %v", time.Since(start))
```

**Causes:**

1. **Rate limiting overhead** - Disable if not needed
2. **Blacklist check** - Large blacklist
3. **RSA/ECDSA algorithms** - Switch to HMAC if possible

**Solution:**
```go
// Profile the operation
func BenchmarkValidation(b *testing.B) {
    processor, _ := jwt.New(cfg)
    defer processor.Close()

    token, _ := processor.Create(claims)
    b.ResetTimer()

    for i := 0; i < b.N; i++ {
        processor.Parse(token)
    }
}
```

### Issue: High GC pressure

**Symptoms:** Frequent garbage collection pauses.

**Causes:**
1. Creating many Claims objects
2. Large blacklist

**Solution:**
```go
// Reuse processor (it has internal pooling)
// Limit blacklist size
cfg.Blacklist.MaxSize = 10000
```

```bash
# Profile memory
go test -memprofile=mem.out -bench=.
go tool pprof mem.out
```

---

## Security Issues

### Issue: Weak key warning

**Symptoms:**
```
invalid secret key: key must have sufficient entropy and complexity
```

**Cause:** Key has low entropy (repeated characters, patterns).

**Solution:**
```go
// ❌ Rejected keys
"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"  // Low entropy
"12345678901234567890123456789012"  // Pattern
"qwertyuiopasdfghjklzxcvbnm123456"  // Keyboard pattern

// ✅ Good keys
"Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"

// Generate secure key — crypto/rand with error handling
// (import crypto_rand "crypto/rand"; see SECURITY.md for the full import block)
func generateSecureKey() (string, error) {
    key := make([]byte, 32)
    if _, err := crypto_rand.Read(key); err != nil {
        return "", err
    }
    return base64.StdEncoding.EncodeToString(key), nil
}
```

### Issue: Algorithm confusion attack

**Symptoms:** None — this library enforces algorithm pinning on every
verification path, so a wrong-algorithm token is rejected before signature
verification is even attempted.

**Protection:**

- The parse layer rejects any token whose `alg` header differs from the
  configured `SigningMethod`: `ErrAlgorithmMismatch`, wrapped under
  `ErrInvalidToken` and reachable via `errors.Is`.
- An `alg` header declared more than once is rejected.
- `alg: "none"` and every other unrecognized algorithm are rejected outright.

**Configuration:**
```go
// Set the algorithm explicitly — New fills HS256 for an empty value,
// but an explicit value keeps the security posture reviewable.
cfg.SigningMethod = jwt.SigningMethodHS256

// A token signed with any other algorithm is rejected:
// errors.Is(err, jwt.ErrAlgorithmMismatch) → true under ErrInvalidToken.
```

---

## Debugging Techniques

### Enable Debug Logging

```go
// Wrap processor with logging
type LoggingProcessor struct {
    *jwt.Processor
    logger *slog.Logger
}

func (p *LoggingProcessor) Parse(token string) (jwt.Claims, error) {
    p.logger.Debug("validating token")

    start := time.Now()
    claims, err := p.Processor.Parse(token)

    p.logger.Debug("validation result",
        "user_id", claims.UserID,
        "duration", time.Since(start),
        "error", err,
    )

    return claims, err
}
```

### Inspect Token Claims

```go
// Parse without validation (for debugging only)
func inspectToken(tokenString string) {
    parts := strings.Split(tokenString, ".")
    if len(parts) != 3 {
        fmt.Println("Invalid token format")
        return
    }

    // Decode header
    headerJSON, _ := base64.RawURLEncoding.DecodeString(parts[0])
    fmt.Printf("Header: %s\n", headerJSON)

    // Decode claims
    claimsJSON, _ := base64.RawURLEncoding.DecodeString(parts[1])
    fmt.Printf("Claims: %s\n", claimsJSON)

    // Signature (base64)
    fmt.Printf("Signature: %s\n", parts[2])
}
```

### Test Configuration

```go
func TestConfig(t *testing.T) {
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = os.Getenv("JWT_SECRET_KEY")

    // Validate config
    if err := cfg.Validate(); err != nil {
        t.Fatalf("Config validation failed: %v", err)
    }

    // Create processor
    processor, err := jwt.New(cfg)
    if err != nil {
        t.Fatalf("Failed to create processor: %v", err)
    }
    defer processor.Close()

    // Test round-trip
    claims := &jwt.Claims{UserID: "test"}
    token, err := processor.Create(claims)
    if err != nil {
        t.Fatalf("Failed to create token: %v", err)
    }

    if _, err := processor.Parse(token); err != nil {
        t.Fatalf("Token validation failed: %v", err)
    }
}
```

---

## FAQ

### Q: How do I implement "remember me" functionality?

```go
func createSession(processor *jwt.Processor, userID string, rememberMe bool) (*Session, error) {
    claims := &jwt.Claims{UserID: userID}

    accessToken, err := processor.Create(claims)
    if err != nil {
        return nil, err
    }

    // For "remember me", create a longer-lived refresh token using a separate
    // processor with a longer RefreshTokenTTL. The Processor is immutable after
    // New(), so you cannot adjust an existing processor's TTL.
    if rememberMe {
        rememberCfg := jwt.DefaultConfig()
        rememberCfg.SecretKey = os.Getenv("JWT_SECRET_KEY")
        rememberCfg.RefreshTokenTTL = 30 * 24 * time.Hour // 30 days
        rememberProc, err := jwt.New(rememberCfg)
        if err != nil {
            return nil, err
        }
        defer rememberProc.Close()
        refreshToken, err := rememberProc.CreateRefresh(claims)
        if err != nil {
            return nil, err
        }
        return &Session{AccessToken: accessToken, RefreshToken: refreshToken}, nil
    }

    refreshToken, err := processor.CreateRefresh(claims)
    if err != nil {
        return nil, err
    }
    return &Session{AccessToken: accessToken, RefreshToken: refreshToken}, nil
}
```

### Q: How do I invalidate all tokens for a user?

```go
// Option 1: Use token version in claims
type VersionedClaims struct {
    UserID       string `json:"user_id"`
    TokenVersion int    `json:"token_version"`
    jwt.RegisteredClaims
}

func (c *VersionedClaims) GetRegisteredClaims() *jwt.RegisteredClaims {
    return &c.RegisteredClaims
}

func (c *VersionedClaims) Validate() error {
    if c.UserID == "" {
        return errors.New("user_id is required")
    }
    return nil
}

// Store version in database.
// When validating, use ParseInto and check version matches database.
// Increment version to invalidate all tokens.

// Option 2: Track all tokens in blacklist
// (Not recommended for large-scale applications)
```

### Q: How do I handle token refresh in mobile apps?

```go
// Mobile apps typically use longer-lived refresh tokens
cfg := jwt.DefaultConfig()
cfg.AccessTokenTTL = 15 * time.Minute
cfg.RefreshTokenTTL = 30 * 24 * time.Hour // 30 days

// On app launch, try to refresh access token
// If refresh fails, prompt for re-login
```

### Q: How do I implement multi-tenant JWT?

Define tenant claims as a standalone `CustomClaims` type (own fields plus the
embedded `jwt.RegisteredClaims`). Do **not** embed `jwt.Claims`: its
`UnmarshalJSON` is promoted to the outer type and silently drops unknown keys,
so a field like `tenant_id` would stay empty after parsing.

```go
type TenantClaims struct {
    TenantID string `json:"tenant_id"`
    jwt.RegisteredClaims
}

func (c *TenantClaims) GetRegisteredClaims() *jwt.RegisteredClaims {
    return &c.RegisteredClaims
}

func (c *TenantClaims) Validate() error {
    if c.TenantID == "" {
        return errors.New("tenant_id is required")
    }
    return nil
}

// ParseInto populates TenantID; check tenant access afterwards
claims := &TenantClaims{}
if _, err := processor.ParseInto(token, claims); err != nil {
    return err
}
func validateTenantAccess(claims *TenantClaims, requestedTenant string) bool {
    return claims.TenantID == requestedTenant
}
```

### Q: Can I use custom error messages?

```go
// Wrap errors with context
func wrapError(err error) error {
    switch {
    case errors.Is(err, jwt.ErrTokenExpired):
        return errors.New("your session has expired, please log in again")
    case errors.Is(err, jwt.ErrTokenRevoked):
        return errors.New("this session has been terminated")
    default:
        return errors.New("authentication failed")
    }
}
```

---

## Getting Help

1. **Check documentation**: [API Reference](API.md), [Best Practices](BEST_PRACTICES.md)
2. **Search issues**: [GitHub Issues](https://github.com/cybergodev/jwt/issues)
3. **Enable debug logging**: See [Debugging Techniques](#debugging-techniques)
4. **Report bugs**: Include Go version, library version, and minimal reproduction

---
