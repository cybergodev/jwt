# JWT Library - Best Practices

Production-ready guidelines for using the JWT library securely and efficiently.

## Table of Contents

- [Security Best Practices](#security-best-practices)
- [Configuration Best Practices](#configuration-best-practices)
- [Token Lifecycle Management](#token-lifecycle-management)
- [Error Handling](#error-handling)
- [Production Deployment](#production-deployment)
- [Monitoring and Observability](#monitoring-and-observability)

---

## Security Best Practices

### Secret Key Management

```go
// ✅ GOOD: Load from environment variable
func getSecretKey() string {
    key := os.Getenv("JWT_SECRET_KEY")
    if key == "" {
        log.Fatal("JWT_SECRET_KEY environment variable is required")
    }
    if len(key) < 32 { // 48 for HS384, 64 for HS512 (RFC 7518 §3.2)
        log.Fatal("JWT_SECRET_KEY must be at least 32 bytes for HS256")
    }
    return key
}

// ❌ BAD: Hardcoded secret key
cfg := jwt.DefaultConfig()
cfg.SecretKey = "my-secret-key" // Never do this!
```

### Key Rotation Strategy

A `*Processor` verifies with its configured key only — a token signed by the
previous key fails with `ErrInvalidToken`. During a rotation window, keep one
processor per key and try them in order:

```go
type KeyRotator struct {
    current  *jwt.Processor // verifies with the new key
    previous *jwt.Processor // verifies with the old key until it is retired
    mu       sync.RWMutex
}

func (r *KeyRotator) Rotate(next *jwt.Processor) {
    r.mu.Lock()
    defer r.mu.Unlock()
    if r.previous != nil {
        _ = r.previous.Close() // best-effort cleanup
    }
    r.previous = r.current
    r.current = next
}

// During the rotation window, try the current key, then the previous one.
func (r *KeyRotator) Validate(token string) (jwt.Claims, error) {
    r.mu.RLock()
    defer r.mu.RUnlock()

    claims, err := r.current.Parse(token)
    if err == nil {
        return claims, nil
    }

    if r.previous != nil {
        return r.previous.Parse(token) // token signed before rotation
    }
    return jwt.Claims{}, err
}

// EndOfWindow retires the previous processor once all old tokens have expired.
func (r *KeyRotator) EndOfWindow() {
    r.mu.Lock()
    defer r.mu.Unlock()
    if r.previous != nil {
        _ = r.previous.Close() // best-effort cleanup
    }
    r.previous = nil
}
```

Keep the overlap no longer than the access-token TTL: after it lapses, every
old token is expired anyway and `EndOfWindow` can drop the previous processor.

### Token Expiration Guidelines

| Token Type | Recommended TTL | Maximum TTL |
|------------|-----------------|-------------|
| Access Token | 15 minutes | 1 hour |
| Refresh Token | 7 days | 30 days |
| Password Reset | 15 minutes | 1 hour |
| Email Verification | 24 hours | 7 days |
| API Key | Never expires | N/A |

> Maximum TTL values are deployment recommendations, not library limits:
> the library only enforces `RefreshTokenTTL > AccessTokenTTL`
> (`Config.Validate`). The 30-day refresh guideline matches the blacklist
> entry TTL cap — a refresh token valid longer than that loses full
> revocation coverage while the cap holds (see `ErrBlacklistTTLCapped`).

> If an API key is issued as a JWT by this library, enabling
> `RequireExpiration` means it must carry an `exp` (otherwise
> `Parse` rejects it with `ErrExpirationRequired`). Prefer a non-JWT
> credential for that case, or give the token a long but finite TTL.

```go
cfg := jwt.DefaultConfig()
cfg.AccessTokenTTL = 15 * time.Minute   // Short-lived access
cfg.RefreshTokenTTL = 7 * 24 * time.Hour // Week-long refresh
```

### Algorithm Selection

```go
// ✅ Recommended for most use cases (symmetric, single service)
cfg.SigningMethod = jwt.SigningMethodHS256

// ✅ Recommended for distributed systems (asymmetric, public/private key)
cfg.SigningMethod = jwt.SigningMethodES256

// ❌ Never use "none" algorithm
// The library rejects this automatically
```

| Use Case | Algorithm | Key Size |
|----------|-----------|----------|
| Single service, high throughput | HS256 | 256+ bits |
| Microservices, API gateway | ES256 | P-256 curve |
| Legacy systems | RS256 | 2048+ bits |
| Maximum security | HS512 or ES512 | 512-bit key (HS512) / P-521 curve (ES512) |

---

### Security-Relevant Defaults

Four hardening flags are **on by default** (tokens this library
mints carry exp/jti/token_type/typ:"JWT", so issuing and validating with the
library is unaffected — the flags govern foreign tokens). The rotation lever
and the additional gates below are opt-in:

| Config field | Default | Effect when enabled |
|--------------|---------|---------------------|
| `RejectRefreshAsAccess` | `true` | Refresh tokens cannot serve as access credentials for their full (long) TTL (`ErrTokenTypeMismatch`) |
| `RequireExpiration` | `true` | Tokens without an `exp` claim (which would otherwise never expire) are rejected (`ErrExpirationRequired`) |
| `RequireJTI` | `true` | Tokens without a `jti` claim — which bypass every revocation check and cannot be revoked — are rejected (`ErrTokenMissingID`) |
| `RejectTypMismatch` | `true` | Tokens whose `typ` header is present but not exactly `"JWT"` are rejected (RFC 8725 §3.11 type-confusion guard; `ErrTypHeaderMismatch`) |
| `ExpectedSubject` | `""` (off) | When set, tokens whose `sub` claim is not exactly this value are rejected (`ErrTokenInvalidSubject`), mirroring the issuer rule |
| `RejectFutureIat` | `false` (off) | Tokens whose `iat` claim is in the future beyond `ClockSkew` are rejected (RFC 8725 §3.6 absurd-timestamp guard; `ErrTokenInvalidIssuedAt`) |
| `StrictTokenTypes` | `false` (off) | Parse/ParseInto accept only `token_type` exactly `"access"` and Refresh/RefreshInto only exactly `"refresh"` (RFC 8725 §3.5 confusion resistance; `ErrTokenTypeMismatch`) |
| `RotateRefreshTokens` | `false` | Refresh tokens become one-time-use: the old token is revoked before the new one is minted (the rate-limit gate runs before the revocation, so a rate-limited refresh does not burn the old token) |

```go
// DefaultConfig already carries the four hardening flags; the remaining
// production lever is one-time-use refresh:
cfg := jwt.DefaultConfig()
cfg.RotateRefreshTokens = true

// Each hardening flag has a one-line opt-out for foreign-token shapes:
// cfg.RequireExpiration = false, cfg.RequireJTI = false,
// cfg.RejectRefreshAsAccess = false, cfg.RejectTypMismatch = false
// The opt-in gates follow the same shape: cfg.ExpectedSubject = "svc-a",
// cfg.RejectFutureIat = true
```

## Configuration Best Practices

### Complete Production Configuration

```go
func NewProductionProcessor(secretKey string) (*jwt.Processor, error) {
    cfg := jwt.DefaultConfig()

    // Security settings
    cfg.SecretKey = secretKey
    cfg.SigningMethod = jwt.SigningMethodHS256

    // Token settings
    cfg.AccessTokenTTL = 15 * time.Minute
    cfg.RefreshTokenTTL = 7 * 24 * time.Hour
    cfg.Issuer = "my-app-production"

    // Blacklist settings
    cfg.Blacklist = jwt.BlacklistConfig{
        MaxSize:         100000,
        CleanupInterval: 5 * time.Minute,
    }

    // Rate limiting (protect against brute force)
    cfg.EnableRateLimit = true
    cfg.RateLimitRate = 100
    cfg.RateLimitWindow = time.Minute

    return jwt.New(cfg)
}
```

### Environment-Specific Configuration

```go
func GetConfig(env string) jwt.Config {
    cfg := jwt.DefaultConfig()

    switch env {
    case "production":
        cfg.AccessTokenTTL = 15 * time.Minute
        cfg.EnableRateLimit = true
        cfg.Blacklist.MaxSize = 100000

    case "staging":
        cfg.AccessTokenTTL = 30 * time.Minute
        cfg.EnableRateLimit = true
        cfg.Blacklist.MaxSize = 10000

    case "development":
        cfg.AccessTokenTTL = 1 * time.Hour
        cfg.EnableRateLimit = false
        cfg.Blacklist.MaxSize = 1000

    default:
        log.Fatalf("unknown environment: %s", env)
    }

    cfg.SecretKey = os.Getenv("JWT_SECRET_KEY")
    return cfg
}
```

---

## Token Lifecycle Management

### Token Creation Pattern

```go
func (s *AuthService) CreateSession(userID string) (*Session, error) {
    // 1. Create minimal claims
    claims := &jwt.Claims{
        UserID:    userID,
        SessionID: generateSessionID(),
    }

    // 2. Create tokens
    accessToken, err := s.processor.Create(claims)
    if err != nil {
        return nil, fmt.Errorf("failed to create access token: %w", err)
    }

    refreshToken, err := s.processor.CreateRefresh(claims)
    if err != nil {
        return nil, fmt.Errorf("failed to create refresh token: %w", err)
    }

    // 3. Return session
    return &Session{
        AccessToken:  accessToken,
        RefreshToken: refreshToken,
        ExpiresAt:    time.Now().Add(s.cfg.AccessTokenTTL),
    }, nil
}
```

### Token Refresh Pattern

Enable `RotateRefreshTokens` for one-time-use refresh semantics — the
processor revokes the old refresh token (by its `jti`) before minting the new
access token, so a replayed refresh token is rejected with `ErrTokenRevoked`.
Note this blocks serial replay; two *racing* `Refresh` calls can both pass
validation before either revocation lands (see [BLACKLIST.md](BLACKLIST.md)
for the concurrency caveat and a Redis `SET NX` recipe that closes it):

```go
func NewAuthService() (*AuthService, error) {
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = os.Getenv("JWT_SECRET_KEY")
    cfg.RotateRefreshTokens = true // fail-closed: revoke old token before minting
    processor, err := jwt.New(cfg)
    if err != nil {
        return nil, err
    }
    return &AuthService{processor: processor}, nil
}

func (s *AuthService) RefreshAccessToken(refreshToken string) (string, error) {
    // Refresh validates the token; with rotation enabled it also revokes it,
    // so a replayed token fails with jwt.ErrTokenRevoked.
    newAccess, err := s.processor.Refresh(refreshToken)
    if err != nil {
        if errors.Is(err, jwt.ErrTokenRevoked) {
            return "", errors.New("refresh token already used — possible replay")
        }
        return "", fmt.Errorf("refresh failed: %w", err)
    }

    // Optionally check that the subject is still active before issuing.
    return newAccess, nil
}
```

> **Note**: the rate-limit gate runs *before* the revocation, so a
> rate-limited refresh leaves the old token intact (the subject can retry
> when the bucket refills). Revocation itself precedes minting (fail-closed):
> a minting failure after the gate burns the old token, though the remaining
> failure modes (CSPRNG failure generating the new jti, claims exceeding the
> signing size cap) are practically unreachable after the creation-constraint
> recheck. Keep rotation off and call `Revoke(refreshToken)` manually after a
> successful `Refresh` when best-effort semantics are acceptable.

### Token Revocation Pattern

```go
func (s *AuthService) Logout(tokenString string) error {
    // 1. Revoke the token directly (Revoke parses the token internally,
    //    so it works even with expired tokens)
    if err := s.processor.Revoke(tokenString); err != nil {
        return fmt.Errorf("failed to revoke token: %w", err)
    }

    return nil
}
```

---

## Error Handling

### Comprehensive Error Handling

```go
func (h *Handler) handleTokenValidation(token string) (*jwt.Claims, error) {
    claims, err := h.processor.Parse(token)

    if err != nil {
        switch {
        case errors.Is(err, jwt.ErrTokenExpired):
            // Token expired - suggest refresh
            return nil, &APIError{
                Code:    "TOKEN_EXPIRED",
                Message: "Token has expired, please refresh",
                Status:  http.StatusUnauthorized,
            }

        case errors.Is(err, jwt.ErrTokenRevoked):
            // Token revoked - force re-login
            return nil, &APIError{
                Code:    "TOKEN_REVOKED",
                Message: "Token has been revoked",
                Status:  http.StatusUnauthorized,
            }

        case errors.Is(err, jwt.ErrTokenNotValidYet):
            // Clock skew issue
            return nil, &APIError{
                Code:    "TOKEN_NOT_VALID_YET",
                Message: "Token is not yet valid",
                Status:  http.StatusUnauthorized,
            }

        case errors.Is(err, jwt.ErrTokenInvalidIssuer):
            // Potential security issue
            h.logger.Warn("invalid issuer in token")
            return nil, &APIError{
                Code:    "INVALID_TOKEN",
                Message: "Invalid token",
                Status:  http.StatusUnauthorized,
            }

        case errors.Is(err, jwt.ErrProcessorClosed):
            // Server shutting down
            return nil, &APIError{
                Code:    "SERVICE_UNAVAILABLE",
                Message: "Service temporarily unavailable",
                Status:  http.StatusServiceUnavailable,
            }

        default:
            // Generic error
            return nil, &APIError{
                Code:    "INVALID_TOKEN",
                Message: "Invalid token",
                Status:  http.StatusUnauthorized,
            }
        }
    }

    return &claims, nil
}
```

> `Parse` never returns `ErrRateLimitExceeded`: rate limiting only gates
> `Create`/`CreateRefresh`/`Refresh`/`RefreshInto`. Add a rate-limit branch to
> those call sites, not here.

### Logging Best Practices

```go
func (h *Handler) validateToken(token string) (*jwt.Claims, error) {
    claims, err := h.processor.Parse(token)

    if err != nil {
        // On failure Parse returns zero-value claims, so extract the token's
        // context with ParseUnverified for logging only (never for authz
        // decisions — the claims are not verified).
        var rejected jwt.Claims
        _ = h.processor.ParseUnverified(token, &rejected) // best-effort context

        // Log security-relevant events
        switch {
        case errors.Is(err, jwt.ErrTokenRevoked):
            h.logger.Warn("revoked token used",
                "user_id", rejected.UserID,
                "token_id", rejected.ID,
            )

        case errors.Is(err, jwt.ErrTokenInvalidIssuer):
            h.logger.Warn("invalid issuer claim",
                "issuer", rejected.Issuer,
                "expected", h.cfg.Issuer,
            )
        }

        // Never log the actual token or secret key
        return nil, err
    }

    return &claims, nil
}
```

> **Log hygiene**: claim values parsed from an unverified token may contain
> attacker-chosen text — a newline inside `Username` or `UserID` forges log
> lines downstream. Escape or re-encode claim values before logging them
> (structured loggers such as `slog`'s default handler escape strings for
> you; raw `fmt.Printf`-style logging does not).

---

## Production Deployment

### Health Check

```go
func (h *Handler) HealthCheck(w http.ResponseWriter, r *http.Request) {
    // Check processor status
    if h.processor.IsClosed() {
        http.Error(w, "processor closed", http.StatusServiceUnavailable)
        return
    }

    // Basic health check
    w.WriteHeader(http.StatusOK)
    json.NewEncoder(w).Encode(map[string]bool{
        "healthy": true,
    })
}
```

### Graceful Shutdown

```go
func main() {
    processor, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err)
    }

    server := &http.Server{Addr: ":8080"}

    // Handle shutdown signals
    quit := make(chan os.Signal, 1)
    signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

    go func() {
        <-quit
        log.Println("Shutting down...")

        // 1. Stop accepting new connections
        ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
        defer cancel()
        server.Shutdown(ctx)

        // 2. Close JWT processor (clears secret key)
        if err := processor.Close(); err != nil {
            log.Printf("Error closing processor: %v", err)
        }

        log.Println("Shutdown complete")
    }()

    server.ListenAndServe()
}
```

### Container Deployment

```dockerfile
# Dockerfile
FROM golang:1.26-alpine AS builder
WORKDIR /app
COPY . .
RUN go build -o server ./cmd/server

FROM alpine:latest
RUN apk --no-cache add ca-certificates
WORKDIR /root/
COPY --from=builder /app/server .

# Run as non-root user
RUN adduser -D -u 1000 appuser
USER appuser

EXPOSE 8080
CMD ["./server"]
```

```yaml
# kubernetes deployment
apiVersion: apps/v1
kind: Deployment
metadata:
  name: auth-service
spec:
  template:
    spec:
      containers:
      - name: auth
        image: auth-service:latest
        env:
        - name: JWT_SECRET_KEY
          valueFrom:
            secretKeyRef:
              name: jwt-secrets
              key: secret-key
        resources:
          limits:
            memory: "256Mi"
            cpu: "500m"
          requests:
            memory: "128Mi"
            cpu: "100m"
        livenessProbe:
          httpGet:
            path: /health
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /ready
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 5
```

---

## Monitoring and Observability

### Metrics Collection

```go
type MetricsMiddleware struct {
    processor    *jwt.Processor
    tokensCreated    prometheus.Counter
    tokensValidated  prometheus.Counter
    tokensRevoked    prometheus.Counter
    validationErrors *prometheus.CounterVec
}

func (m *MetricsMiddleware) Create(claims jwt.CustomClaims) (string, error) {
    token, err := m.processor.Create(claims)
    if err == nil {
        m.tokensCreated.Inc()
    }
    return token, err
}

func (m *MetricsMiddleware) Validate(token string) (jwt.Claims, error) {
    claims, err := m.processor.Parse(token)
    m.tokensValidated.Inc()

    if err != nil {
        m.validationErrors.WithLabelValues(err.Error()).Inc()
    }

    return claims, err
}
```

### Logging Structured Events

```go
type LoggingMiddleware struct {
    processor *jwt.Processor
    logger    *slog.Logger
}

func (m *LoggingMiddleware) Validate(token string) (jwt.Claims, error) {
    start := time.Now()
    claims, err := m.processor.Parse(token)
    duration := time.Since(start)

    // Log validation event
    if err != nil {
        m.logger.Warn("token validation failed",
            "duration_ms", duration.Milliseconds(),
            "error", err,
        )
    } else {
        m.logger.Info("token validated",
            "user_id", claims.UserID,
            "duration_ms", duration.Milliseconds(),
        )
    }

    return claims, err
}
```

---

## Checklist

### Security Checklist
- [ ] Secret key loaded from environment variable
- [ ] Secret key length matches the method: 32/48/64 bytes for HS256/HS384/HS512 (RFC 7518 §3.2)
- [ ] Access token TTL ≤ 15 minutes
- [ ] Algorithm explicitly configured
- [ ] Rate limiting enabled in production
- [ ] Hardening flags verified (default on): RejectRefreshAsAccess, RejectTypMismatch, RequireExpiration, RequireJTI — opt out per flag only when consuming foreign tokens of that shape
- [ ] Optional gates considered for foreign-token ingestion: ExpectedSubject, RejectFutureIat, VerificationKeys (kid-based key rotation)
- [ ] RotateRefreshTokens enabled, or explicit Revoke after Refresh (one-time-use refresh)
- [ ] Token revocation implemented
- [ ] Graceful shutdown implemented

### Operational Checklist
- [ ] Health check endpoint implemented
- [ ] Metrics collection enabled
- [ ] Structured logging implemented
- [ ] Error handling comprehensive
- [ ] Graceful shutdown implemented
- [ ] Container running as non-root
- [ ] Resource limits configured

---
