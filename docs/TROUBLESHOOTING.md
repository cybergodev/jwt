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

**Cause:** Secret key is too short for the signing method (HS256 ≥32, HS384 ≥48, HS512 ≥64 bytes per RFC 7518 §3.0.2) or has insufficient entropy.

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
    return base64.StdEncoding.EncodeToString(key), nil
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

    // Option 2: Use refresh token to get new access token
    newToken, err := processor.Refresh(refreshToken)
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
2. **Blacklist cleanup issue** - Blacklist not cleaning expired tokens

```go
// Check blacklist configuration
cfg.Blacklist = jwt.BlacklistConfig{
    EnableAutoCleanup: true,
    CleanupInterval:   5 * time.Minute,
    MaxSize:           10000,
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

**Cause:** The built-in blacklist store normalizes zero-valued fields. `normalizeConfig` fills `MaxSize` and `CleanupInterval` from defaults when left at zero, and **forces `EnableAutoCleanup` to `true`** for the built-in store regardless of what you set (this prevents unbounded memory growth). The flag is effectively inert: the built-in store always cleans up, and a custom `BlacklistStore` owns its own expiry handling — the library never consults this flag for either.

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

**Symptoms:** Token exceeds size limit.

**Cause:** Too many claims or large claim values.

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
// Enable auto cleanup
cfg.Blacklist.EnableAutoCleanup = true
cfg.Blacklist.CleanupInterval = 5 * time.Minute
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

**Symptoms:** Token with wrong algorithm accepted.

**Cause:** Not explicitly setting expected algorithm.

**Solution:**
```go
// Always set expected algorithm
cfg.SigningMethod = jwt.SigningMethodHS256

// Library validates algorithm in header matches config
// If token has different algorithm, validation fails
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
