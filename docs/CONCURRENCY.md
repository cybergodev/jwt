# JWT Library - Concurrency Guide

This guide covers thread safety, concurrent patterns, and best practices for using the JWT library in concurrent applications.

## Table of Contents

- [Thread Safety Guarantees](#thread-safety-guarantees)
- [Concurrent Patterns](#concurrent-patterns)
- [Synchronization](#synchronization)
- [Memory Model](#memory-model)
- [Common Pitfalls](#common-pitfalls)
- [Testing Concurrent Code](#testing-concurrent-code)
- [Concurrency Checklist](#concurrency-checklist)

---

## Thread Safety Guarantees

### Processor is Thread-Safe

All public methods of `Processor` are safe for concurrent use:

```go
// SAFE: Multiple goroutines can use the same processor
processor, _ := jwt.New(cfg)
defer processor.Close()

// Goroutine 1
go func() {
    token, _ := processor.Create(claims1)
}()

// Goroutine 2
go func() {
    claims, _ := processor.Parse(token2)
}()

// Goroutine 3
go func() {
    processor.Revoke(token3)
}()
```

### Thread-Safe Components

| Component | Thread-Safe | Notes |
|-----------|-------------|-------|
| `Processor` | ✅ Yes | All methods are concurrent-safe |
| Built-in `*Claims` | ✅ Yes | Create/CreateRefresh sign a pooled copy — one shared value may be passed to concurrent calls |
| Custom claims types | ⚠️ Caution | Signing briefly rewrites the embedded `RegisteredClaims` in place — never share one struct across goroutines, even read-only (see Pitfall 2) |
| `Config` | ❌ No | Configure before creating Processor |
| `BlacklistStore` | ✅ Yes | Built-in implementations are thread-safe |
| `RateLimiter` | ✅ Yes | Built-in implementation is thread-safe |

### What's Protected Internally

```go
type Processor struct {
    // Leads the struct on purpose: its 16 padded mutex lines are RMW'd on every
    // operation and must not share cache lines with the read-mostly fields below
    // (notably closed, which every operation loads).
    opLocks [opLockShards]opLock // 16 cache-line-padded sharded RWMutexes; each operation read-locks exactly one shard (picked per goroutine), Close() write-locks all of them

    // These fields are protected by atomic operations or the opLocks protocol:
    closed            atomic.Bool       // Atomic flag (CAS'd by Close())
    blacklistManager  *internal.Manager // Thread-safe via its store; the built-in memoryStore is sharded (16 shards, each a sync.RWMutex) with a global mutex serializing mutations
    rateLimiter       RateLimitProvider // Interface requires thread-safety
    globalRateLimiter *RateLimiter      // Processor-wide bucket (EnableGlobalRateLimit); built in New, closed by Close

    // These are read-only after creation:
    secretKey             []byte         // Immutable after New() (zeroed on Close)
    asymmetricKey         any            // Immutable after New() (nil'd on Close)
    verificationKey       any            // Immutable after New() (nil'd on Close)
    signingMethod         SigningMethod  // Immutable after New()
    signingMethodImpl     internal.Method // Immutable after New() (cached method implementation)
    accessTokenTTL        time.Duration  // Immutable after New()
    refreshTokenTTL       time.Duration  // Immutable after New()
    issuer                string         // Immutable after New()
    audience              string         // Immutable after New()
    requireExpiration     bool           // Immutable after New()
    requireJTI            bool           // Immutable after New()
    rejectRefreshAsAccess bool           // Immutable after New()
    rejectTypMismatch     bool           // Immutable after New()
    rotateRefreshTokens   bool           // Immutable after New()
    clockSkew             time.Duration  // Immutable after New()
    clock                 ClockProvider  // Immutable after New()
    isAsymmetric          bool           // Immutable after New()
}
```

---

## Concurrent Patterns

### Pattern 1: Shared Processor

The most common pattern - share a single processor across all goroutines:

```go
// Global processor (or dependency-injected)
var processor *jwt.Processor

func init() {
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = os.Getenv("JWT_SECRET")
    var err error
    processor, err = jwt.New(cfg)
    if err != nil {
        log.Fatalf("failed to create processor: %v", err)
    }
}

func handler(w http.ResponseWriter, r *http.Request) {
    // Each request uses the same processor concurrently
    token := r.Header.Get("Authorization")
    claims, err := processor.Parse(token)
    // ...
}
```

### Pattern 2: Worker Pool

For batch processing with worker pools:

```go
func processTokens(processor *jwt.Processor, tokens <-chan string, results chan<- Result) {
    for token := range tokens {
        claims, err := processor.Parse(token)
        results <- Result{
            Token:  token,
            Claims: claims,
            Valid:  err == nil,
            Error:  err,
        }
    }
}

func main() {
    processor, _ := jwt.New(cfg)
    defer processor.Close()

    tokens := make(chan string, 100)
    results := make(chan Result, 100)

    // Start workers
    for i := 0; i < 10; i++ {
        go processTokens(processor, tokens, results)
    }

    // Send tokens
    for _, token := range tokenList {
        tokens <- token
    }
    close(tokens)

    // Collect results
    for i := 0; i < len(tokenList); i++ {
        result := <-results
        // Process result
    }
}
```

### Pattern 3: Per-Request Context

Pass processor through request context. Use a custom key type so context
values from other middleware cannot collide:

```go
type contextKey string

const claimsKey contextKey = "claims"

func middleware(processor *jwt.Processor) func(http.Handler) http.Handler {
    return func(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            token := r.Header.Get("Authorization")
            claims, err := processor.Parse(token)

            if err != nil {
                http.Error(w, "Unauthorized", http.StatusUnauthorized)
                return
            }

            // Add claims to context
            ctx := context.WithValue(r.Context(), claimsKey, claims)
            next.ServeHTTP(w, r.WithContext(ctx))
        })
    }
}

func handler(w http.ResponseWriter, r *http.Request) {
    claims := r.Context().Value(claimsKey).(jwt.Claims)
    // Use claims...
}
```

### Pattern 4: Token Refresh Pipeline

Concurrent token refresh with rate limiting:

```go
type TokenRefresher struct {
    processor *jwt.Processor
    mu        sync.RWMutex
    cache     map[string]cachedToken
}

type cachedToken struct {
    accessToken string
    expiresAt   time.Time
}

func (r *TokenRefresher) GetToken(userID string) (string, error) {
    // Check cache first (read lock)
    r.mu.RLock()
    if cached, ok := r.cache[userID]; ok {
        if time.Now().Before(cached.expiresAt.Add(-time.Minute)) {
            r.mu.RUnlock()
            return cached.accessToken, nil
        }
    }
    r.mu.RUnlock()

    // Create new token (write lock)
    r.mu.Lock()
    defer r.mu.Unlock()

    // Double-check after acquiring write lock
    if cached, ok := r.cache[userID]; ok {
        if time.Now().Before(cached.expiresAt.Add(-time.Minute)) {
            return cached.accessToken, nil
        }
    }

    claims := &jwt.Claims{UserID: userID}
    token, err := r.processor.Create(claims)
    if err != nil {
        return "", err
    }

    r.cache[userID] = cachedToken{
        accessToken: token,
        expiresAt:   time.Now().Add(15 * time.Minute),
    }

    return token, nil
}
```

---

## Synchronization

### Internal Synchronization

The library uses these synchronization primitives:

1. **sync.Pool**: Object pooling for buffers and structs (signing/encoding/parsing buffers, `Claims`, pooled HMAC hashers, parser cores)
2. **sync.RWMutex**: 16 sharded ones on `Processor` — every operation holds the read lock of exactly one shard (its `beginOp` pick) for its duration and `Close()` takes all 16 write locks, so the coordination contract matches a single mutex while the per-operation readerCount update spreads across cache lines instead of serializing every core on one (see [Memory Model](#memory-model)); the built-in blacklist `memoryStore` adds 16 per-shard `RWMutex`es plus a global mutex serializing mutations
3. **sync.Mutex**: Per-shard locks in the rate limiter (16 shards) plus a `globalMu` serializing its capacity-critical sections (at-capacity inserts, eviction scans, `Reset`, `Close`)
4. **atomic.Bool / atomic.Int32 / atomic.Int64 / atomic.Pointer**: Closed flags (Processor, rate limiter, memory store), bucket/size counters, the cumulative dropped-active-evictions counter, and the CSPRNG chunk buffer

### Claims Synchronization

Claims objects are NOT thread-safe for writes:

```go
// BAD: Concurrent writes to Claims
claims := &jwt.Claims{UserID: "user123"}

go func() {
    claims.Role = "admin" // Race condition!
}()

go func() {
    claims.Role = "user" // Race condition!
}()

// GOOD: Each goroutine has its own Claims
go func() {
    claims1 := &jwt.Claims{UserID: "user123", Role: "admin"}
    token1, _ := processor.Create(claims1)
}()

go func() {
    claims2 := &jwt.Claims{UserID: "user456", Role: "user"}
    token2, _ := processor.Create(claims2)
}()
```

### Blacklist Thread Safety

The blacklist is fully thread-safe:

```go
// SAFE: Concurrent blacklist operations
go func() {
    processor.Revoke(token1) // Safe
}()

go func() {
    processor.IsRevoked(token2) // Safe
}()

go func() {
    processor.Parse(token3) // Safe (checks blacklist internally)
}()
```

---

## Memory Model

### Happens-Before Guarantees

1. **Processor creation happens-before any operation**

```go
processor, _ := jwt.New(cfg)
// All goroutines see fully initialized processor
go processor.Create(claims)
```

2. **Close() sets atomic flag preventing new operations**

```go
go processor.Create(claims)
processor.Close() // CAS's closed flag, then blocks on the write lock
// After Close() returns: all in-flight operations have completed AND new
// operations return ErrProcessorClosed. Close does not return early.
```

3. **Blacklist operations are sequentially consistent**

```go
processor.Revoke(token)
revoked, _ := processor.IsRevoked(token)
// revoked is always true (no stale reads)
```

### Closed-State Guard (read/write lock protocol)

Every operation is guarded by `beginOp()` / `endOp()`, not a bare atomic check:

```go
// beginOp is nil-receiver safe, takes one shard's read lock FIRST, then checks
// the closed flag under it. The shard is picked per goroutine from 16
// cache-line-padded locks, so concurrent operations don't all hammer one
// readerCount; the coordination contract is identical to a single mutex.
func (p *Processor) beginOp() (*sync.RWMutex, error) {
    if p == nil {
        return nil, ErrProcessorClosed
    }
    mu := &p.opLocks[rand.IntN(opLockShards)].mu
    mu.RLock()
    if p.closed.Load() {
        mu.RUnlock()
        return nil, ErrProcessorClosed
    }
    if p.clock == nil {
        mu.RUnlock()
        return nil, ErrProcessorNotInitialized
    }
    return mu, nil
}

func (p *Processor) endOp(mu *sync.RWMutex) { mu.RUnlock() }

// Each public method brackets its work with the two:
func (p *Processor) Create(claims CustomClaims) (string, error) {
    mu, err := p.beginOp()
    if err != nil {
        return "", err
    }
    defer p.endOp(mu)
    // ... actual work ...
}
```

`Close()` flips the flag with `CompareAndSwap`, then acquires **all 16 write
locks** (in index order; every operation holds exactly one, so there is no
lock-ordering cycle):

```go
func (p *Processor) Close() error {
    if p == nil {
        return ErrProcessorClosed
    }
    if !p.closed.CompareAndSwap(false, true) {
        return ErrProcessorClosed // already closed
    }
    for i := range p.opLocks {
        p.opLocks[i].mu.Lock() // waits for every in-flight operation's RLock to release
    }
    // ... close store, rate limiter, zero the secret key ...
    // All locks released together via defer.
}
```

Because the closed check happens *under* the read lock and `Close` needs every
write lock, the two are mutually exclusive: once `Close` holds a shard's write
lock, no `beginOp` picking that shard can pass its check, and once all 16 are
held, all in-flight operations have already released their read locks. This is
why `Close` blocks until in-flight work is done rather than racing it.

---

## Common Pitfalls

### Pitfall 1: Modifying Claims After Creation

```go
// BAD
claims := &jwt.Claims{UserID: "user123"}
token, _ := processor.Create(claims)
claims.UserID = "user456" // Doesn't affect the token

// Token still has UserID: "user123"
```

### Pitfall 2: Sharing Claims Across Goroutines

```go
// BAD
claims := &jwt.Claims{UserID: "user123"}

for i := 0; i < 10; i++ {
    go func(idx int) {
        claims.Extra = map[string]any{"index": idx} // Race!
        processor.Create(claims)
    }(i)
}

// GOOD
for i := 0; i < 10; i++ {
    go func(idx int) {
        claims := &jwt.Claims{
            UserID: "user123",
            Extra:  map[string]any{"index": idx},
        }
        processor.Create(claims)
    }(i)
}
```

The distinction above covers the built-in `*Claims`, whose signing path
works on a pooled copy. Custom claims types (anything not `*Claims`) are
stricter: signing temporarily rewrites their embedded `RegisteredClaims`
and restores it afterwards, so concurrent `Create` calls sharing one
custom-claims struct race even when every goroutine only reads its own
fields — give each goroutine its own value.

### Pitfall 3: Using Closed Processor

```go
// BAD
processor, _ := jwt.New(cfg)
processor.Close()

token, err := processor.Create(claims)
// err == ErrProcessorClosed

// GOOD
processor, _ := jwt.New(cfg)
defer processor.Close()

// Check before use
if processor.IsClosed() {
    return errors.New("processor unavailable")
}
```

### Pitfall 4: Not Closing Processor

```go
// BAD: Memory leak, secret key not cleared
func handler(w http.ResponseWriter, r *http.Request) {
    processor, _ := jwt.New(cfg)
    // Missing: defer processor.Close()
    // Secret key remains in memory
}

// GOOD
func main() {
    processor, _ := jwt.New(cfg)
    defer processor.Close() // Always close
}
```

### Pitfall 5: Sharing a Store or Limiter Across Processors

`Processor.Close` closes an injected `BlacklistStore` and an injected
`RateLimiter` — including ones another live processor still uses:

```go
// BAD
store := NewRedisStore(...)
cfg1.Blacklist.Store = store
cfg2.Blacklist.Store = store // Both processors reference the same store
processor1.Close()           // Closes the shared store!
// processor2's revocation checks now fail

// GOOD
cfg1.Blacklist.Store = NewRedisStore(...)
cfg2.Blacklist.Store = NewRedisStore(...) // One store per processor
```

If two processors must share one backend, give each its own `BlacklistStore`
instance over that backend (or wrap it so `Close` becomes a no-op while
other processors still need it), and keep their lifetimes independent.

---

## Testing Concurrent Code

### Race Detector

Always test with the race detector:

```bash
go test -race ./...
```

### Concurrent Test Pattern

```go
func TestConcurrentTokenOperations(t *testing.T) {
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
    processor, err := jwt.New(cfg)
    require.NoError(t, err)
    defer processor.Close()

    const goroutines = 100
    const operations = 100

    var wg sync.WaitGroup
    errs := make(chan error, goroutines*operations)

    for i := 0; i < goroutines; i++ {
        wg.Add(1)
        go func(id int) {
            defer wg.Done()
            for j := 0; j < operations; j++ {
                claims := &jwt.Claims{
                    UserID: fmt.Sprintf("user-%d-%d", id, j),
                }

                token, err := processor.Create(claims)
                if err != nil {
                    errs <- err
                    return
                }

                if _, err := processor.Parse(token); err != nil {
                    errs <- fmt.Errorf("validation failed")
                    return
                }
            }
        }(i)
    }

    wg.Wait()
    close(errs)

    for err := range errs {
        t.Errorf("concurrent operation failed: %v", err)
    }
}
```

### Benchmarking Concurrency

```go
// Name it distinctly from the repository's built-in
// BenchmarkConcurrentTokenValidation (benchmark_test.go) to avoid collisions
// if you add it to the package's own tests.
func BenchmarkMyConcurrentValidation(b *testing.B) {
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
    processor, err := jwt.New(cfg)
    if err != nil {
        b.Fatal(err)
    }
    defer processor.Close()

    claims := &jwt.Claims{UserID: "user123"}
    token, err := processor.Create(claims)
    if err != nil {
        b.Fatal(err)
    }

    b.ResetTimer()
    b.RunParallel(func(pb *testing.PB) {
        for pb.Next() {
            _, _ = processor.Parse(token)
        }
    })
}
```

### Stress Testing

```go
func TestStressTokenRevocation(t *testing.T) {
    if testing.Short() {
        t.Skip("skipping stress test")
    }

    cfg := jwt.DefaultConfig()
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
    processor, err := jwt.New(cfg)
    if err != nil {
        t.Fatal(err)
    }
    defer processor.Close()

    var wg sync.WaitGroup

    // Revoke goroutines
    for i := 0; i < 10; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            for j := 0; j < 1000; j++ {
                claims := &jwt.Claims{UserID: fmt.Sprintf("user-%d", j)}
                token, _ := processor.Create(claims)
                processor.Revoke(token)
            }
        }()
    }

    // Validate goroutines
    for i := 0; i < 10; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            for j := 0; j < 1000; j++ {
                claims := &jwt.Claims{UserID: fmt.Sprintf("user-%d", j)}
                token, _ := processor.Create(claims)
                processor.Parse(token)
            }
        }()
    }

    wg.Wait()
}
```

---

## Concurrency Checklist

- [ ] Processor created once at startup
- [ ] Processor closed on shutdown
- [ ] Each goroutine creates its own Claims
- [ ] Tests run with `-race` flag
- [ ] No concurrent writes to shared Claims
- [ ] Proper error handling for closed processor
- [ ] Stress tests for critical paths
- [ ] Benchmark parallel operations

---
