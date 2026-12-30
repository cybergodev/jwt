# JWT Library - Performance Guide

This guide covers performance characteristics, optimization techniques, and benchmarking for high-throughput JWT operations.

## Table of Contents

- [Performance Characteristics](#performance-characteristics)
- [Benchmarks](#benchmarks)
- [Memory Management](#memory-management)
- [Optimization Techniques](#optimization-techniques)
- [Profiling](#profiling)
- [Best Practices](#best-practices)
- [Performance Anti-Patterns](#performance-anti-patterns)
- [Performance Tuning Checklist](#performance-tuning-checklist)

---

## Performance Characteristics

### Benchmark Results (Intel Ultra 9 185H)

Representative figures (laptop CPUs vary ~15-20% run-to-run from thermal
throttling; allocations are deterministic). HMAC-SHA256 (HS256), minimal claims.
Measured via interleaved paired benchmark runs to cancel thermal drift; the
runs used a Go 1.27 toolchain, while `go.mod` declares `go 1.26`. Individual
rows may originate from different build rounds, so treat each row as
representative rather than additive; reproduce current figures on your own
hardware with the commands under [Benchmarks](#benchmarks).

| Operation | Time | Memory | Allocations |
|-----------|------|--------|-------------|
| Token Creation | ~0.9µs | ~417 B | 2 allocs |
| Token Validation | ~1.2µs | ~96 B | 1 alloc |
| Create + Validate | ~2.1µs | ~516 B | 3 allocs |
| Concurrent Creation | ~390ns | ~423 B | 2 allocs |
| Concurrent Validation | ~280ns | ~97 B | 1 alloc |
| Blacklist Validation | ~1.2µs | ~96 B | 1 alloc |
| Mixed Concurrent (create/validate/revoke) | ~400ns | ~271 B | 1 alloc |

### Throughput

| Scenario | Operations/sec |
|----------|----------------|
| Single-threaded token creation | ~1,100,000 |
| Single-threaded validation | ~810,000 |
| Concurrent mixed operations (22 logical CPUs) | ~2,400,000+ |

### Algorithm Comparison

| Algorithm | Create + Validate | Notes |
|-----------|-------------------|-------|
| HS256 | ~2.1µs | Fastest, recommended for HMAC |
| HS384 | ~4.1µs | More secure, slightly slower |
| HS512 | ~4.0µs | Most secure HMAC option |
| RS256 | ~0.95ms | Asymmetric; RSA-2048 signing dominates the cost |
| ES256 | ~100µs | Asymmetric, much faster than RSA |

> HS figures come from `BenchmarkDifferentSigningMethods`, which covers the
> HMAC family only. The RS256/ES256 figures above are historical measurements
> (taken outside this repository); `BenchmarkAsymmetricSignVerify` (2048-bit
> RSA / P-256 key, combined Create + Validate) now covers the asymmetric
> families in the same shape and can reproduce them on your hardware.

---

## Benchmarks

### Running Benchmarks

```bash
# Run all benchmarks
go test -bench=. -benchmem ./...

# Run specific benchmarks
go test -bench=BenchmarkTokenCreation -benchmem ./...

# Run with CPU profiling (profile flags require a single package — all
# benchmarks live in the root package, so run against `.`)
go test -bench=. -cpuprofile=cpu.out .
go tool pprof cpu.out

# Run with memory profiling
go test -bench=. -memprofile=mem.out .
go tool pprof mem.out

# Race detection + benchmarks
go test -race -bench=. -benchmem ./...
```

### Available Benchmarks

| Benchmark | Description |
|-----------|-------------|
| `BenchmarkTokenCreation` | Token creation performance |
| `BenchmarkTokenValidation` | Token validation performance |
| `BenchmarkBlacklistOperations` | Token revocation |
| `BenchmarkBlacklistValidation` | Validation with blacklist check |
| `BenchmarkConcurrentTokenCreation` | Parallel token creation |
| `BenchmarkConcurrentTokenValidation` | Parallel validation |
| `BenchmarkDifferentSigningMethods` | Algorithm comparison (HS256/HS384/HS512 only) |
| `BenchmarkAsymmetricSignVerify` | Algorithm comparison (RS256/PS256/ES256, combined Create+Parse) |
| `BenchmarkLargeClaimsToken` | Performance with large claims |
| `BenchmarkHighConcurrencyMixed` | Mixed concurrent operations |
| `BenchmarkProcessorCreation` | Processor initialization overhead |
| `BenchmarkRateLimiterAtCapacity` | RateLimiter `Allow()` at key capacity (ratelimit_test.go) |
| `BenchmarkRateLimiterConcurrentDistinctKeys` | RateLimiter throughput, distinct keys |
| `BenchmarkRateLimiterConcurrentHotKeys` | RateLimiter throughput, contended hot keys |

### Custom Benchmarks

```go
func BenchmarkMyUseCase(b *testing.B) {
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
    processor, err := jwt.New(cfg)
    if err != nil {
        b.Fatal(err)
    }
    defer processor.Close()

    claims := &jwt.Claims{
        UserID:   "user123",
        Username: "benchmark_user",
        Role:     "admin",
    }

    b.ResetTimer()
    b.ReportAllocs()

    for i := 0; i < b.N; i++ {
        token, _ := processor.Create(claims)
        _, _ = processor.Parse(token)
    }
}
```

---

## Memory Management

### Object Pooling

The library uses `sync.Pool` for frequently allocated objects:

- **Signing buffers**: Reused for token signing operations (`signingBufPool`, `encoderBufPool`)
- **Claims encoding buffers**: Claims JSON written via `Claims.AppendJSON` before base64 encoding (`claimsBufPool`)
- **Claims objects**: Pooled to reduce GC pressure (`claimsPool`)
- **Parse buffers**: Reused for token parsing (`parseBufPool`, `decodeBufPool`)
- **Core structs**: Pooled for parsed token objects (`corePool`)
- **Hash.Hash instances**: Pooled for HMAC, RSA, and ECDSA operations (per-method hash pools)
- **ECDSA big.Int/sig buffers**: Pooled for signature encoding/decoding (`bigIntPool`, `sigPool`)
- **CSPRNG chunk**: Token IDs (jti) are carved from a shared 4 KiB random chunk, refilled from `crypto/rand` about once per 256 tokens (see [Create-Path Syscall Amortization](#create-path-syscall-amortization))

### Memory Allocation Breakdown

| Component | Allocation Source |
|-----------|-------------------|
| Header encoding | Precomputed base64 constants (zero allocation for standard headers) |
| Claims marshaling | Appended into a pooled claims buffer (`claimsBufPool`) via `Claims.AppendJSON` (pooled `json.Encoder` fallback for other claims types) |
| Base64 encoding | Encoded in place into the pooled signing buffer |
| Signature computation | Pooled HMAC hashers (built once per key, reused) |
| Token string | A single string allocation for the final token |

### Memory Optimization Features

1. **Precomputed Headers**: Standard JWT headers are pre-encoded to base64
2. **Buffer Pooling**: Signing buffers are pooled via `sync.Pool`
3. **Claims Pooling**: Claims objects are pooled for reuse

### Parse-Path CPU Fast-Paths

Profiling (baseline → pprof → optimize → verify) drove these validate-path
optimizations:

1. **SIMD token split**: `fastSplit3` uses `strings.IndexByte` (vectorized on
   amd64/arm64) instead of a byte-by-byte loop to find the two `.` separators —
   ~2.3x faster in isolation (historical micro-benchmark; the tables above hold
   the current end-to-end figures).
2. **Insecure-algorithm fast path**: `isInsecureAlgorithm` short-circuits on the
   read-only method registry (`globalMethods`), so the common case — a valid
   standard algorithm — returns in one O(1) lookup instead of a case-insensitive
   scan over the nine non-empty entries of the insecure-algorithm table.
3. **Specialized claims decoder** (`claims_json.go`): a strict, allocation-light
   JSON scanner fills the known `Claims` fields directly, replacing
   `encoding/json`'s reflection decode on the payload hot path. Any input the
   scanner cannot fully verify — escaped strings, unusual numbers, trailing
   garbage, ... — falls back to `encoding/json`, which owns the authoritative
   decoded values and error messages (pinned by differential tests and fuzzing).
   Decoded strings pack into one shared slab, leaving **one allocation per
   validated token** (the slab itself; 11 → 1 allocs/op across the historical
   optimization rounds that produced these fast paths).
4. **Allocation-free header walk**: the `alg` header is extracted by a
   structure-aware scanner that validates values by bounds without
   materializing them, so parsing a standard escape-free header allocates
   nothing (historical micro-measurement: validation 3 → 1 allocs/op,
   −13% validation latency; the table above shows the current end-to-end
   figures).
5. **SIMD injection screening** (create path): the extra-map newline check and
   per-byte claim screening use `strings.IndexByte` and a merged flag table,
   replacing `strings.ContainsAny`'s rune-by-rune UTF-8 decode.
6. **Single-pass string classification** (validate path): `scanJSONString`
   reports escape-free-ASCII ("plain") in its existing validation pass; the
   field setters (`setJSONString`, `fastStringArray`, `setExtraMap`,
   `StringOrSlice`) consume that flag instead of re-scanning every string
   value and key a second time — five per-string content loops removed.
   Measured in the paired A/B suite: validation −8% to −11%
   (1.35µs → 1.19-1.24µs), corroborated by differential tests, a 10M-exec
   fuzz pass, and an isolated shard-hash micro-benchmark (below).
7. **Word-wise shard hash** (blacklist lookup): `shardIndex` folds the 36-byte
   jti 4 bytes per step (unaligned 32-bit load) instead of byte-wise —
   14.5ns → 5.8ns in isolation, on every blacklist lookup of every parse.
8. **Canonical-header fast path** (validate path): a header segment
   byte-identical to the precomputed header this package issues for the
   expected algorithm — every token `Create` mints — skips the header base64
   decode and the JSON walk entirely; the header facts (alg, typ, crit, no
   duplicate keys) follow from the exact constant match. Measured in the
   paired A/B suite: validation −8.1%, blacklist validation −5.1%,
   concurrent validation −2.9%, mixed concurrent −3.1%.
9. **Exact extra-map sizing** (validate path): `setExtraMap` sizes a fresh
   extra map from a commas+1 upper bound (flat objects carry exactly n−1
   separating commas) instead of a fixed hint, removing the map-growth
   allocation for payloads with more than 8 extra entries. Measured: large
   claims 21 → 20 allocs/op, −8.8% B/op. The hint is capped at 64 so
   comma-stuffed string values cannot inflate the pre-allocation.
10. **SWAR string-window prologue** (validate path): `ScanJSONStringAt`
   advances over eight-byte windows of verbatim-copyable bytes with word
   operations (one OR test per window), falling back to the unchanged byte
   loop at the first dirty byte — the prologue can only over-report
   dirtiness, never miss, so every verdict is bit-identical
   (differential-fuzzed against the byte loop, `FuzzScanJSONStringAt`).
   Measured in the interleaved paired A/B suite: validation −4.6% (4/5
   rounds faster), blacklist validation −6.6% (7/10 rounds faster).
11. **Copy-free HMAC verify** (validate path): the HMAC parse path hashes
   the signing string as three `Write` calls (header, `.`, payload) instead
   of materializing "header.payload" in a pooled buffer — parsing never
   needs it contiguous (only the token OUTPUT does), so the copy and the
   pool round-trip are gone; the digest is bit-identical (sha256 buffers
   partial blocks across writes).
12. **Empty-blacklist fast path** (validate path): `Contains` on a store
   with zero entries skips the shard hash, lock, and map probe (the size
   counter is exact; the closed-store verdict is reproduced with an
   unlocked atomic load of the monotonic flag).
13. **Batched base64url encoder** (sign path): `internal.Base64URLEncode`
   encodes twelve bytes per iteration (three big-endian word loads, two
   character-pair table lookups per quantum, one uint32 store each) —
   −15% vs `encoding/base64`'s generic Go path at JWT-payload size in
   isolation (the standard library has an amd64 assembly path only for the
   padded standard alphabet). Output is byte-for-byte identical
   (differential tests + fuzz); wired into every payload/signature encode
   site. End-to-end Create deltas sit inside machine noise (~±1%), so the
   win is tracked by the in-repo encoder micro-benchmarks.

### Known Measured Costs (kept by design)

- **Operation-scoped read lock** (`beginOp`/`endOp`): every Processor
  operation routed through `beginOp` holds the read lock of one of 16
  cache-line-padded shard mutexes so `Close` can guarantee
  "wait for in-flight operations, then zero the secret key" (`Close`
  write-locks all 16 in index order; the coordination contract matches a
  single mutex). Sharding keeps each operation's readerCount update off one
  shared cache line, which a single `RWMutex` turns into cross-core line
  ping-pong: the lock pair alone measured ~33ns per operation at 22-way
  parallelism on one shared mutex versus ~7ns sharded, and isolated serial
  cost is ~19ns including the per-goroutine shard pick (~14ns without
  sharding). SP-001 interleaved paired A/B runs (single-RWMutex tree vs
  sharded tree, same machine session, drift-control benchmark verified) put
  the sharded tree +4-6% on the saturated concurrent benchmarks
  (ConcurrentTokenValidation / ConcurrentTokenCreation /
  HighConcurrencyMixed) at unchanged single-thread cost.
  Snapshot/deferred-zero designs would remove the lock but weaken the
  documented timely-scrubbing contract, so the lock stays.
- **Irreducible crypto floor**: HMAC-SHA256 (~17-20% of a Create/Validate)
  and base64url decoding (encoding/base64, ~11-16%) dominate both hot paths
  after optimization. Decoder replacements were prototyped and rejected —
  4-char and 8-char batched/pair-table variants measured 5-20% slower than
  the standard library's `assemble64`-batched Go path at JWT sizes, so the
  stdlib decode stays (the ENCODER direction did win — see item 13 — but
  its end-to-end share is now too small to move Create outside noise).

### Create-Path Syscall Amortization

Token IDs (jti) are carved from a shared 4 KiB CSPRNG chunk instead of paying
one `crypto/rand` syscall per token (one syscall per ~256 tokens instead).
Profiling showed the per-call syscall dominating concurrent creation — each
call's entersyscall/exitsyscall scheduler work plus GC coordination — and
removing it cut `BenchmarkConcurrentTokenCreation` ~34% (interleaved paired
A/B) with sequential creation −15%. Uniqueness strength is unchanged: the
bytes are plain `crypto/rand` output, and the fast path is lock-free (two
atomic loads + one atomic add).

---

## Optimization Techniques

### 1. Reuse Processor

Create the processor once and reuse it:

```go
// GOOD: Global or dependency-injected processor
var processor *jwt.Processor

func init() {
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = os.Getenv("JWT_SECRET")
    p, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err) // the service cannot start without a valid key
    }
    processor = p
}

// BAD: Creating processor per request
func handler(w http.ResponseWriter, r *http.Request) {
    processor, _ := jwt.New(cfg) // Don't do this!
    defer processor.Close()
    // ...
}
```

### 2. Disable Unnecessary Features

```go
cfg := jwt.DefaultConfig()
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"

// Disable rate limiting if not needed
cfg.EnableRateLimit = false

// Minimize blacklist if not using revocation
// Note: the built-in store always runs auto-cleanup (enforced by the built-in
// store construction — BlacklistConfig.createManager always passes
// enableAutoCleanup=true — to prevent unbounded growth); a custom
// BlacklistStore manages its own expiry instead.
cfg.Blacklist.MaxSize = 1000 // Keep minimum; MaxSize must be > 0

processor, _ := jwt.New(cfg)
```

### 3. Use Appropriate Algorithm

| Use Case | Recommended Algorithm |
|----------|----------------------|
| High throughput, single service | HS256 |
| Multi-service, public/private key | ES256 |
| Maximum security | HS512 or ES512 |

### 4. Minimize Claims Size

```go
// GOOD: Minimal claims
claims := &jwt.Claims{
    UserID: "user123",
    Role:   "admin",
}

// BAD: Large claims (slower serialization)
claims := &jwt.Claims{
    UserID:      "user123",
    Permissions: make([]string, 100), // Large array
    Extra:       make(map[string]any, 50), // Large map
}
```

### 5. Pre-allocate Slices

```go
// GOOD: Pre-allocated
claims := &jwt.Claims{
    Permissions: []string{"read", "write", "delete"},
}

// Avoid growing slices dynamically
permissions := make([]string, 0, 3)
permissions = append(permissions, "read", "write", "delete")
```

### 6. Batch Operations

For bulk operations, consider batching:

```go
func validateTokens(processor *jwt.Processor, tokens []string) []jwt.Claims {
    results := make([]jwt.Claims, len(tokens))

    var wg sync.WaitGroup
    for i, token := range tokens {
        wg.Add(1)
        go func(idx int, t string) {
            defer wg.Done()
            claims, err := processor.Parse(t)
            if err == nil {
                results[idx] = claims
            }
        }(i, token)
    }
    wg.Wait()

    return results
}
```

---

## Profiling

### CPU Profiling

```bash
# Generate CPU profile (profile flags require a single package — use "." not "./...")
go test -bench=. -cpuprofile=cpu.out .

# Analyze
go tool pprof cpu.out

# Common pprof commands
# (pprof) top10
# (pprof) list SignedString
# (pprof) web
```

### Memory Profiling

```bash
# Generate memory profile (single package, as above)
go test -bench=. -memprofile=mem.out .

# Analyze
go tool pprof mem.out

# Common commands
# (pprof) top10
# (pprof) list Create
```

### Continuous Profiling

```go
import (
    "net/http"
    _ "net/http/pprof"
)

func init() {
    // Enable pprof endpoint
    go http.ListenAndServe("localhost:6060", nil)
}

// Access profiles at:
// http://localhost:6060/debug/pprof/profile?seconds=30
// http://localhost:6060/debug/pprof/heap
```

### Trace Analysis

```bash
# Generate trace (single package, as above)
go test -trace=trace.out .

# View trace
go tool trace trace.out
```

---

## Best Practices

### 1. Processor Lifecycle

```go
// Application startup
func main() {
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = os.Getenv("JWT_SECRET")
    processor, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer processor.Close()

    // Pass processor to handlers
    http.Handle("/api", apiHandler(processor))
    http.ListenAndServe(":8080", nil)
}
```

### 2. Connection Pooling (Blacklist)

When using Redis-backed blacklist:

```go
// Redis-backed blacklist for distributed systems
cfg := jwt.DefaultConfig()
cfg.Blacklist.Store = redisStore // Custom BlacklistStore implementation
```

### 3. Asymmetric Key Caching

For asymmetric algorithms, keys are loaded once:

```go
// Load keys at startup
func loadKeys() (*rsa.PrivateKey, error) {
    keyData, err := os.ReadFile("private.pem")
    if err != nil {
        return nil, err
    }
    block, _ := pem.Decode(keyData)
    if block == nil {
        return nil, fmt.Errorf("failed to decode PEM block")
    }
    key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
    if err != nil {
        return nil, err
    }
    rsaKey, ok := key.(*rsa.PrivateKey)
    if !ok {
        return nil, fmt.Errorf("not an RSA private key")
    }
    return rsaKey, nil
}

// Use cached keys
func main() {
    privateKey, _ := loadKeys()

    cfg := jwt.DefaultConfig()
    cfg.SigningKey = privateKey
    cfg.SigningMethod = jwt.SigningMethodRS256

    processor, _ := jwt.New(cfg)
    defer processor.Close()
}
```

### 4. Graceful Shutdown

```go
func main() {
    processor, _ := jwt.New(cfg)

    // HTTP server setup...

    // Graceful shutdown
    sigCh := make(chan os.Signal, 1)
    signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
    <-sigCh

    // Close processor (clears secret key from memory)
    processor.Close()
}
```

### 5. Monitoring

```go
// Expose metrics
func metricsHandler(processor *jwt.Processor) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        stats := map[string]interface{}{
            "processor_closed": processor.IsClosed(),
            "goroutines":       runtime.NumGoroutine(),
            // Add custom metrics
        }
        json.NewEncoder(w).Encode(stats)
    }
}
```

---

## Performance Anti-Patterns

### ❌ Creating Processor Per Request

```go
// BAD
func handler(w http.ResponseWriter, r *http.Request) {
    processor, _ := jwt.New(cfg)
    defer processor.Close()
    // This creates significant overhead
}
```

### ❌ Large Claims Objects

```go
// BAD
claims := &jwt.Claims{
    Extra: map[string]any{
        "data": hugeSlice, // Large data in claims
    },
}
```

### ❌ Blocking Operations in Hot Path

```go
// BAD
func handler(w http.ResponseWriter, r *http.Request) {
    claims, _ := processor.Parse(token)
    db.Query("SELECT * FROM users") // Database in hot path
}
```

### ❌ String Concatenation

```go
// BAD: intermediate strings at every step
token := header + "." + payload + "." + signature

// GOOD (what the library does internally): assemble "header.payload" in a
// pooled byte buffer with capacity reserved for the signature, write the
// signature in place right after the trailing '.', and convert to a string
// once — one allocation for the whole token, no intermediate strings.
buf := make([]byte, 0, len(header)+1+len(payload)+1+sigReserve) // pooled
buf = append(buf, header...)
buf = append(buf, '.')
buf = append(buf, payload...)
buf = append(buf, '.')
// ... signature is base64-encoded directly after the trailing '.'
token := string(buf) // the only string allocation
```

---

## Performance Tuning Checklist

- [ ] Processor created once at startup
- [ ] Processor closed on shutdown
- [ ] Rate limiting disabled if not needed
- [ ] Blacklist size minimized if not using revocation (it cannot be disabled, only sized down)
- [ ] Appropriate algorithm selected
- [ ] Minimal claims size
- [ ] Benchmarks run for critical paths
- [ ] Profiling enabled in development
- [ ] Memory limits understood

---
