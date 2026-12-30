# Changelog

All notable changes to the cybergodev/jwt library will be documented in this file.

---

## v1.3.1 - Hardened Defaults, EdDSA & Key Rotation, Parse Hardening (2026-12-31)

### Breaking

- `DefaultConfig()` flips four security flags to true — `RequireExpiration`, `RequireJTI`, `RejectRefreshAsAccess`, `RejectTypMismatch`; foreign tokens without `exp`/`jti`, refresh-as-access reuse, or `typ` mismatches are now rejected (tokens this library mints are unaffected; opt out per flag by setting it back to false)
- `BlacklistConfig.EnableAutoCleanup` removed — the field was inert (the built-in store always auto-cleans); delete it from config literals

### Added

- EdDSA signing — `SigningMethodEdDSA` (Ed25519, RFC 8037) with fixed 64-byte signatures and key-shape validation
- `Config.VerificationKeys` — kid-keyed public keys for verification-side rotation; kid-bearing headers select the key (`ErrUnknownKeyID` when unmatched)
- `Config.ExpectedSubject` — exact-match `sub` gate on every verification path including `Revoke`/`IsRevoked` (`ErrTokenInvalidSubject`)
- `Config.RejectFutureIat` — opt-in future-`iat` rejection (RFC 8725 §3.6; `ErrTokenInvalidIssuedAt`)
- `Config.StrictTokenTypes` — opt-in exact `token_type` matching for Parse/Refresh (RFC 8725 §3.5)
- `Config.RequireJTI` — reject jti-less tokens with `ErrTokenMissingID`, closing the revocation-bypass gap (default on — see Breaking)
- crit-header policy: any `crit` header parameter rejected on every parse path (RFC 7515 §4.1.11) with `ErrCritHeaderUnsupported`
- `ErrClaimsTooLarge` — `Create` fails closed when JSON escape expansion would mint a token that `Parse` rejects as oversized
- Typed-nil `Clock`/`RateLimiter`/blacklist `Store` rejected at `New` with `ErrInvalidConfig` (previously panicked at first use)

### Changed

- `typ` presence semantics: a present-but-non-string or empty `typ` counts as present and is rejected under `RejectTypMismatch` (RFC 8725 §3.11)
- `Refresh`/`RefreshInto` re-run creation constraints on the refresh token — shared-key issuers can no longer launder field values `Create` would reject into fresh access tokens
- Refresh error precedence: an access token always reports `ErrTokenTypeMismatch` regardless of field validity
- Rate-limited refresh no longer burns the old token — the rate-limit gate now precedes rotation revocation
- Rate limiter refills on the monotonic clock: wall-clock steps can no longer freeze or early-refill buckets; window clamped to 30 days, `MaxKeys` to `MaxInt32`
- `NumericDate` fails closed: out-of-range dates error on marshal instead of emitting `null` (which decoded to a token without expiration); decode stays integer-only
- Header structural policy (crit/duplicate-alg/depth) runs before map materialization — hostile headers cost zero allocations to reject; nesting capped at 9999 levels
- Token size bounds widened so documented-max claims round-trip (`maxDecodedSize` 64→128 KiB, `maxTokenLength` 128→192 KiB); `[]string` extra values capped at 100 elements
- Over-cap merged `extra` maps hard-reject with `ErrClaimsArrayTooLarge` instead of silently decoding
- Background-path panic containment: GC-fallback store `Close` panics and cleanup-goroutine panics can no longer crash the process
- Example programs numbered 01–08 as a simple-to-complex learning path (`go run ./examples/<NN_name>`)
- Docs suite and godoc audited end-to-end against the source; README error tables, limits and defaults re-verified

### Fixed

- SECURITY: decode-cap bypass via Unicode fold aliases (`ſcopes` → `Scopes`) and unbounded key-declined segments — forged payloads no longer materialize 10k+ elements pre-verification
- SECURITY: `Close` no longer abandons its write lock when user code (custom store/limiter `Close`) panics — subsequent operations previously deadlocked
- Nil-receiver guards: `(*Claims)(nil)` `Validate`/`GetRegisteredClaims` and `NumericDate`/`StringOrSlice` `UnmarshalJSON` report errors instead of panicking
- Re-revoking an existing ID at capacity no longer evicts unrelated entries or fires false `OnActiveEviction` callbacks
- Derived global-rate-limit default capped at the bound — subject rates near the limit previously failed at `New`
- Refill grant overflow for direct `NewRateLimiter` users with extreme `maxRate` (bucket previously stalled until full refill)
- `ParseInto`/`RefreshInto` zero the caller's claims struct even when a panicking `Validate` unwinds
- `ParseUnverified` rejects empty signature segments, matching the verified paths
- kid-bearing headers now route through key selection — previously the fast path silently fell back to `VerificationKey`
- Zero-time `FixedClock` (value, pointer, or wrapper form) rejected at `New` — it previously disabled expiration checks

### Performance

- Validation −4–8% across paired A/B rounds: SWAR claims scanning, copy-free HMAC verify, canonical-header fast path, empty-blacklist fast path
- Operation lock sharded into 16 cache-line-padded RWMutexes: concurrent validation −3–6%, concurrent creation −4–5%
- Batched base64url encoder on every sign path (~15% faster at JWT sizes; output byte-identical)
- Word-wise shard hashing for blacklist/limiter keys: 36-byte jti lookup 14.5→5.8 ns
- Test suite consolidated (259→221 functions); coverage 94.4%→96.9% (root), 96.5% (internal)

---

## v1.3.0 - Security Hardening, Sharded Concurrency & Performance (2026-12-09)

### Breaking

- `Processor.Validate`/`ValidateInto` removed (deprecated since v1.2.3) — migrate to `Parse`/`ParseInto`; third-party `TokenManager` implementations must swap the two methods
- HMAC minimum key lengths now follow RFC 7518 §3.0.2 — HS256/384/512 require 32/48/64-byte keys; short keys fail at `New` with `ErrInvalidSecretKey` (previously accepted)

### Added

- `Config.SecretKeyBytes` — `[]byte` HMAC key source with the same tiering/weak-key checks; copied at `New` and zeroed on `Close`; setting both key fields is rejected
- `Config.EnableGlobalRateLimit`/`GlobalRateLimitRate`/`GlobalRateLimitWindow` — processor-wide token bucket backstopping the subject-keyed limiter against subject rotation
- `BlacklistConfig.OnActiveEviction` callback and `Processor.BlacklistStats()` — detect/observe still-active revocations evicted under `MaxSize` saturation
- `ErrBlacklistTTLCapped` — signals a blacklisted token outliving its revocation entry; refresh rotation proceeds instead of failing
- `ErrClaimsArrayTooLarge` — decoded arrays (`aud`/`permissions`/`scopes`/`extra`) hard-capped at 1000 elements on every parse path, including declined/escaped shapes
- `ErrProcessorNotInitialized` — operations on a zero-value `Processor` report it instead of panicking
- `RateLimiter.MaxKeys` — configurable key cap (default 10000), set right after `NewRateLimiter`
- `Config.ClockSkew` upper bound of 1h (unbounded leeway effectively disabled expiration checking)
- Duplicate `"alg"` header keys rejected before any semantic check; the header walker reads `alg` exactly like `encoding/json`, so fast/slow paths cannot disagree
- Error strings sanitize attacker-influenced values — control-character escaping plus 64-byte truncation (CWE-117)
- Processors dropped without `Close` are reclaimed via `runtime.AddCleanup` — no permanent blacklist cleanup-goroutine leak

### Changed

- Blacklist entries anchored to the token's acceptance window (`exp` + `ClockSkew`, bounded by `MaxBlacklistTTL`) — a revoked token cannot revive inside the leeway window
- Parsed claims now round-trip through `Create`: validation accepts the JSON scalars and flat `[]any` arrays decoding produces
- Release-gate fuzz certification: ~266M executions across five targets, zero crashes/divergence; coverage 94.8%→96.1% (root) and 93.1%→94.3% (internal)
- Docs refreshed: `PERFORMANCE.md` benchmark tables; `API.md`/`BLACKLIST.md`/READMEs cover the new fields, sentinels and stats API

### Fixed

- Newly minted tokens carry a correct `"typ":"JWT"` header (the precomputed constant encoded a truncated `"typ":"JW"`); existing tokens stay valid, new ones differ byte-wise
- `ParseInto`/`RefreshInto` reset the caller's claims struct on any error — unverified payload data no longer survives a failed parse
- Typed-nil claims of any `CustomClaims` implementation rejected with `ErrInvalidClaims` (previously only `*Claims` was guarded; others panicked)
- ECDSA `VerificationKey` curve-method mismatch rejected at `New` (ES256 with a P-384 key previously passed construction and failed every verification)
- Oversized array caps no longer bypassed via escaped elements/keys; numeric header literals out of `float64` range route to the slow path (fuzz-found)
- Pool guards: oversized encoder/claims buffers dropped from pools; eviction scratch reused (saturated stores previously allocated ~2.4 MB per batch)
- `ParseUnverified` no longer leaks a non-pooled `Core` per call; `memoryStore.Add` panic-safe; double-revoke no longer drifts the size counter; `Manager.Close` idempotent

### Performance

- Sharded blacklist store & rate limiter (16 shards, exact global capacity/eviction semantics): mixed workload −42%, hot-key rate limiting −44%
- Buffered CSPRNG for token IDs (~1 syscall per 256 tokens): concurrent creation −34%, single-thread creation −15%
- Zero-allocation header walk + SIMD-friendly newline screening: validation 3→1 allocs/op (−13% time), concurrent validation −21%
- Oversized-array rejection skips the `encoding/json` fallback (~12× allocation amplification removed)

---

## v1.2.3 - Parse API, Refresh Rotation & Claims JSON Performance (2026-10-10)

### Added

- `Processor.Parse`/`Processor.ParseInto` — error-only counterparts of `Validate`/`ValidateInto` (nil error = valid; no redundant boolean)
- `Config.RejectRefreshAsAccess` (default false) — all four validation entry points reject `token_type: "refresh"` tokens with `ErrTokenTypeMismatch`; `Refresh`/`RefreshInto` unaffected
- `Config.RotateRefreshTokens` — opt-in one-time-use refresh semantics: the old jti is revoked before the new token is minted (fail-closed on store or minting failure)
- `ErrRefreshRotationFailed` sentinel error; double-`%w` wrap keeps both the sentinel and the underlying blacklist store error `errors.Is`-reachable
- Rate-limit sanity bounds validated when `EnableRateLimit` is set: rate ≤ 1e6, window ≤ 30 days, no negative values
- `Claims` gains `MarshalJSON`/`UnmarshalJSON`/`UnmarshalFastJSON` fast paths — byte-identical wire format, `encoding/json` fallback for anything the scanner cannot reproduce
- `docs/BLACKLIST.md` — revocation guide: built-in store saturation semantics, sizing guidance, Redis `BlacklistStore` reference implementation (zero new dependencies)
- `examples/` restructured into runnable `examples/<name>/` programs compiled by `go build ./...` (old flat tagged files removed); new `examples/security` covers tampering, algorithm confusion, token-type confusion and refresh rotation

### Changed

- `Validate`/`ValidateInto` deprecated in favor of `Parse`/`ParseInto` per the Signature Change Protocol; behavior and signatures unchanged
- `NumericDate.MarshalJSON` uses a value receiver so value-context marshaling also emits Unix numbers (pointer-path output unchanged)
- Test suite deduplicated and consolidated (root-package wall time 52s → ~26s); combined coverage 91.7% → 94.6%
- CI: govulncheck step added; coverage now measures library packages only (excludes `examples/`)

### Fixed

- `errors.Is(err, ErrAlgorithmMismatch)` now matches across the parse layer and public API — the documented contract was previously broken
- `ErrInvalidClaims` wraps custom `Validate()` causes with `%w`, so `errors.Is`/`errors.As` traverse to root causes
- RSA keys above 4096 bits round-trip: `Create` sizes the signature reserve from the key and `Verify` bounds the decode buffer by the modulus (previously signed successfully but failed every validation)
- Empty/degenerate key structs (`&rsa.PublicKey{}`, nil ECDSA curve) return `ErrInvalidSecretKey` or a validation error instead of panicking, at both config validation and internal `Sign`/`Verify`
- Nil-receiver safety: every `*Processor` method returns `ErrProcessorClosed`; a nil `*RateLimiter` (including typed-nil via `Config.RateLimiter`) fails closed with `ErrRateLimitExceeded` instead of panicking
- A `CustomClaims` implementation whose `GetRegisteredClaims()` returns nil now gets `ErrInvalidClaims` at every consumption site instead of panicking
- Rate limiter `AllowN` refills in uint64 with a 128-bit overflow guard — extreme (rate, window) configurations no longer wrap negative and stall the bucket
- The header fast path falls back to the slow path when its `alg` scan cannot resolve the header (a nested object with an early `"alg"` key no longer fails otherwise-valid tokens)
- `Config.Validate` reports an unrecognized signing method before other errors, so the root cause is no longer masked in doubly-invalid configs

### Performance

- Claims JSON fast paths cut `encoding/json` reflection from the sign/verify hot paths: `TokenCreation` −37% time / 4→2 allocs/op (the token-string + jti floor)
- Single-scan decode, string slabs and token_type interning stack on top: validation ≈2× faster overall, 11→1 allocs/op; `LargeClaims` 129→23 allocs/op
- `ConcurrentValidation` −48%; unchanged paths (RSA verify, `Processor` creation) verified regression-free via interleaved A/B benchstat

---

## v1.2.2 - Security Fixes, Production-Readiness & Performance (2026-06-20)

### Added

- `Config.ClockSkew` — leeway applied to `exp`/`nbf` during validation to tolerate issuer/validator clock drift (zero preserves the historical strict checks)
- `Config.RequireExpiration` — rejects tokens lacking `exp` with `ErrExpirationRequired`, closing the "no exp → never expires" footgun for external tokens
- `ErrExpirationRequired` sentinel error
- Testable `Example*` functions now render in pkg.go.dev (the library previously had none); godoc added for previously-undocumented exported symbols and fields

### Changed

- Rate limiter evicts stale buckets in batches, removing the per-insert O(n) full-map scan under sustained over-capacity traffic (DoS hardening)
- Examples restructured into `examples/<name>/main.go` subdirectories so `go build -tags example ./examples/...` compiles as a package (old flat `examples/N_name.go` paths removed; not part of the importable API)

### Fixed

- `Create`/`CreateRefresh` return `ErrInvalidClaims` instead of panicking on nil claims (nil interface or typed-nil `*Claims`)
- Create and Validate now agree on maximum payload size — large-but-valid tokens that could be created but failed to parse back now round-trip
- `memoryStore` with `maxSize < 10` no longer rejects `Add` forever once full (eviction floor guarantees at least one slot is freed)
- `Revoke`/`Validate`/`Refresh` godoc: fixed broken internal doc links and added `ErrExpirationRequired` to the documented error lists

### Performance

- Validation hot path: `NumericDate` parses timestamps with zero string allocations via `parseDecimalInt64`; `internAlg` interns standard algorithms through a `[5]byte` lookup (Validate 15→12 allocs/op, −7.4% B/op)
- Sign/verify (HMAC/RSA/ECDSA): a pooled `sum` output buffer eliminates the per-call `[64]byte` heap escape (TokenCreation 5→4 allocs/op, TokenValidation 12→11)

---

## v1.2.1 - Security Hardening, Performance & Code Quality (2026-05-08)

### Breaking

- `AllowN` removed from `RateLimitProvider` interface — remains on concrete `RateLimiter` type

### Added

- `TokenType` field on `RegisteredClaims` with `TokenTypeAccess`/`TokenTypeRefresh` constants
- `ErrTokenTypeMismatch` and `ErrStoreClosed` sentinel errors
- `StringOrSlice.MarshalJSON` serializes single-element slice as JSON string (RFC 7519)
- Internal `BlacklistVerified()` method for pre-verified token ID blacklisting

### Changed

- `Revoke()` verifies token signature, issuer, and audience before blacklisting
- `Refresh()`/`RefreshInto()` reject access tokens — only refresh type allowed
- `Close()` uses `sync.RWMutex` with `beginOp/endOp` for race-free concurrent shutdown
- `Close()` only clears HMAC caches for HMAC processors (skips asymmetric)
- `IsRevoked()` verifies signature and processor ownership before blacklist lookup
- `ParseWithClaims`/`parseFastPath` accept `expectedAlg` for early algorithm mismatch detection
- Signing method cached at construction time, eliminating per-sign map lookup
- `Sign()` delegates to `SignTo()` across HMAC/RSA/ECDSA (code dedup)
- `validateClaims()` deduplicates string-field validation (~12 lines removed)
- Extra map validation errors include actual key name (e.g. "extra.role")
- `memoryStore.mapCapacity` scales with `maxSize` instead of constant 8

### Fixed

- RSA minimum key size enforcement (2048 bits) — rejects insecure 512/1024-bit keys
- `Revoke()`/`IsRevoked()` verify signature before blacklist ops — prevents probing via forged tokens
- Data race between `Close()` and concurrent operations
- Error wrapping: double `%w` → `%w: %v` so `errors.Is()` matches sentinels
- Key type disclosure in HMAC/RSA/ECDSA error messages → generic "invalid key type"
- `Close()` sets `secretKey` to nil after zeroing
- `parseSlowPath` sets `token.Alg` for consistency with `parseFastPath`
- golangci-lint errcheck/staticcheck issues across all test files

### Performance

- HMAC specialization: `SignToHMAC`/`VerifyHMAC`/`ParseWithClaimsHMAC` eliminate interface boxing (−3 allocs/op)
- Pool-reused `hasherEntry` structs eliminate per-call key copy (−1 alloc/op sign + verify)
- Pattern matching: O(n*39) → O(n) via uint64 bitmask with `bits.TrailingZeros64` (−22% Create latency)
- Combined control char + dangerous pattern check into single string pass
- Shallow copy replaces deep copy in validation path (−5 allocs, −13% memory)
- Shallow struct copy replaces `copyClaims` for token creation

---

## v1.2.0 - API Unification, Performance & Security Hardening (2026-04-22)

### Breaking

- `Create(claims Claims)` → `Create(claims CustomClaims)` — accepts any CustomClaims including `*Claims`
- `ValidateFor` / `RefreshFor` renamed to `ValidateInto` / `RefreshInto`
- `CreateFor`, `CreateRefreshFor`, `ValidateTokenWith` removed — merged into unified methods
- `RegisteredClaims.Audience` changed from `[]string` to `StringOrSlice` (handles RFC 7519 string-or-array)
- Removed exported `SigningError` type, `NewTokenError` / `NewSigningError` constructors (dead code)
- Removed `ExtendedTokenManager` type alias — use `TokenManager` directly
- `DefaultBlacklistConfig`, `RateLimiter`, `NewRateLimiter`, `CreateManager`, `SignedString`, `NewManager` unexported (internal-only)
- Extra map values with unsupported types (int, float64, bool, nil, []any) now rejected by validation

### Added

- RSA-PSS signing methods: PS256, PS384, PS512 (`rsa.SignPSS`/`VerifyPSS` with `PSSSaltLengthEqualsHash`)
- `ErrAlgorithmMismatch` sentinel error for algorithm confusion attack detection (OWASP A07, CWE-345)
- `ErrBlacklistNotConfigured`, `ErrTokenInvalidAudience` sentinel errors for precise error matching
- `Config.Clock` field (`ClockProvider`) for testable time injection across all time-dependent operations
- `RateLimitKeyer` optional interface — custom claims types can provide rate limit keys when Subject is empty
- `BlacklistTokenString` TTL capped at 30 days (`MaxBlacklistTTL`) to prevent DoS via crafted exp claims
- `RefreshInto` method for custom-claims refresh token flow
- ECDSA curve validation — mismatched curves rejected at config time (e.g., AS256 requires P-256)
- Examples: `7_testing_clock.go` (ClockProvider/FixedClock), `8_custom_store.go` (custom BlacklistStore)

### Changed

- Extracted shared helpers (`checkRateLimit`, `setRegisteredDefaults`, `signClaims`, `parseToken`, `validateRegistered`, `checkBlacklist`) to eliminate duplicated logic
- `Refresh` now checks refresh token blacklist before issuing new access token
- `Validate` returns specific error types (`ErrTokenExpired`, `ErrTokenNotValidYet`, `ErrTokenInvalidIssuer`) instead of generic `ErrInvalidToken`
- Issuer validation now rejects tokens missing `iss` when processor has a configured issuer
- `normalizeConfig` applies blacklist defaults per-field instead of all-or-nothing
- Error wrapping changed from `%v` to `%w` throughout — `errors.Is()`/`errors.As()` now match root causes
- Documentation: fixed accuracy across API.md, BEST_PRACTICES.md, CONCURRENCY.md, PERFORMANCE.md, TROUBLESHOOTING.md

### Fixed

- Data race in `GenerateTokenID` — pooled buffer shared backing array across concurrent goroutines
- Data race in HMAC `Sign`/`Verify` — pooled buffer aliasing; replaced with standard alloc/dealloc
- `copyClaims` shallow copy shared `Extra` map, `Permissions`, `Scopes`, `Audience` backing arrays with pooled claims
- `extractAlgFromJSON` matched "alg" inside JSON string values; rewritten with direct byte comparison
- `ValidateTokenFor`/`RefreshTokenFor` double-wrapped errors with `ErrInvalidClaims` — now returns raw validation errors
- `BlacklistTokenString` used untrusted `exp` directly — now caps TTL and uses `max(tokenExp, now+DefaultBlacklistTTL)`
- HMAC hasher pool stored reference to Processor's secret key — now stores a copy; `drainPool` zeros key material on `Close()`
- RSA/ECDSA `Sign`/`Verify` accepted typed nil keys (`(*rsa.PrivateKey)(nil)`) — now rejected at config time
- `containsWeakPattern` created unzeroable heap copies of secret key via `strings.ToLower(string(key))` — rewritten with `[]byte` + `clear()`
- Token signature length validation added to HMAC/RSA/ECDSA `Verify()` — prevents panic on oversized signatures
- `memoryStore` now uses injected `nowFunc` instead of hardcoded `time.Now()`
- `RateLimiter` now uses injectable clock, consistent with `memoryStore` and `Processor.ClockProvider`
- Stale rate limiter buckets batch-evicted when at capacity, preventing unbounded accumulation
- Audience validation returned generic `ErrInvalidToken` — now returns `ErrTokenInvalidAudience`

### Removed

- ~500 lines of redundant tests consolidated into table-driven tests
- Dead code: `signedString` (internal), `isStandardHeader`, `GetCore()`, `Signer` interface, `CurveBits` field
- Deprecated backward-compatibility methods: `CreateFor`, `ValidateFor`, `CreateRefreshFor`, `RefreshFor`
- Deprecated package-level functions: `CreateTokenWithClaims`, `ValidateTokenWithClaims`, `CreateRefreshTokenWithClaims`
- TokenError type removed from docs, tests, and code (dead code — never returned by any public method)

---

## v1.1.0 - API Redesign & Major Refactoring (2026-03-07)

### Breaking Changes

- **Unified Constructor**: `New(cfg)` replaces `New(secretKey)`, `NewWithBlacklist()`, `NewWithRSA()`, `NewWithECDSA()`, `NewWithAsymmetricKey()`, and `NewWithAsymmetricKeyAndBlacklist()`
- **Removed Global Functions**: `CreateToken()`, `ValidateToken()`, `RevokeToken()`, `GetCacheStats()`, `ClearCache()` - use `API` type methods instead
- **Simplified Rate Limiting**: Direct `Config.RateLimitRate` and `Config.RateLimitWindow` fields replace `RateLimitConfig` struct
- **Config Pattern**: All configurations must use `DefaultConfig()` as base (zero-value Config is invalid)

### Added

- **Asymmetric Cryptography**: Full RSA (RS256/384/512) and ECDSA (ES256/384/512) signing support with `Config.SigningKey` and `Config.VerificationKey`
- **Custom Claims API**: `Processor.CreateTokenWith()`, `ValidateTokenWith()`, `CreateRefreshTokenWith()` for type-safe custom claims
- **Extensibility Interfaces**: `TokenManager`, `RateLimitProvider`, `ClockProvider`, `BlacklistStore` for dependency injection and testing
- **API Type**: Explicit lifecycle management with `NewAPI()` replacing global convenience functions
- **Enhanced Security**: Signature length validation, extended XSS pattern detection, error message sanitization

### Changed

- **Unified Config**: Single `Config` struct with embedded `Blacklist`, `SigningKey`, and rate limit fields
- **API Type Renamed**: `ConvenienceAPI` → `API`, `ConvenienceConfig` → `APIConfig`
- **Documentation**: Comprehensive docs suite (API.md, PERFORMANCE.md, CONCURRENCY.md, BEST_PRACTICES.md, TROUBLESHOOTING.md, EXAMPLES.md)
- **Examples**: Restructured from 9 to 7 focused files with clear learning progression

### Fixed

- **Critical**: Claims pool race condition with map/slice reallocation in `Claims.reset()`
- **Critical**: Memory store `maxSize` violation and TOCTOU race in `Contains()`
- **Security**: HMAC/RSA/ECDSA signature length validation before cryptographic comparison
- **Security**: Information leakage in error messages (key size disclosure)
- **Concurrency**: Race conditions in `cleanupAsync()`, `evictOldest()`, and rate limiter
- **Memory**: Processor creation reduced from ~620ms to ~3.8ms with lazy store initialization

### Performance

| Metric | Improvement |
|--------|-------------|
| Token Creation | 25.5% faster, 22.1% less memory |
| Token Validation | 24.9% less memory, 9.8% fewer allocations |
| Processor Creation | 99.4% faster (620ms → 3.8ms) |
| Pattern Matching | 70% faster with O(n+m) algorithm |
| Test Coverage | 90.7% (up from 88.2%) |

### Migration Guide

```go
// Before (v1.0.x)
processor, _ := jwt.New(secretKey)
token, _ := jwt.CreateToken(secretKey, claims)

// After (v1.1.x)
cfg := jwt.DefaultConfig()
cfg.SecretKey = secretKey
processor, _ := jwt.New(cfg)
defer processor.Close()

token, _ := processor.CreateToken(claims)
```

---

## v1.0.2 - Code Quality & Documentation Overhaul (2026-01-10)

### Changed
- **Documentation**: Comprehensive documentation improvement across all files
  - Removed marketing language, unverifiable claims, and redundant examples
  - Improved accuracy to match actual codebase implementation
  - Fixed rate limiting documentation to reflect actual API
  - Removed external dependency examples (Vault, AWS Secrets Manager)
  - Simplified framework integration examples (Gin, Echo, net/http)
- **Examples**: Consolidated 6 example files into 3 focused files (67% reduction)
  - New structure: `quickstart.go`, `web_server.go`, `advanced.go`
  - Eliminated redundant code and improved learning progression
  - Production-ready patterns with proper error handling
- **README**: Enhanced accuracy and neutrality
  - Fixed missing imports in code examples
  - Added `IsTokenRevoked()` method documentation
  - Replaced unsubstantiated performance claims with factual descriptions
  - Expanded security features with specific implementation details

### Fixed
- **Security**: Cache cleanup concurrency issue in `convenience.go`
  - Fixed race condition in cleanup without lock
  - Changed to async goroutine with proper synchronization
- **Security**: Cache key storage vulnerability
  - Implemented SHA-256 hashing for cache keys
  - Prevents secret key exposure in memory dumps
- **Validation**: Rate limiter negative value handling
  - Added explicit check for negative request counts
  - Prevents potential rate limiting bypass

### Performance
- **Rate Limiting**: Eliminated floating-point arithmetic (15-20% faster)
  - Changed from float64 to int64 operations in hot path
- **Pattern Matching**: Optimized algorithm (70% faster)
  - Reduced complexity from O(n*m*p) to O(n+m)
  - Single map scan with `strings.ToLower()` + `strings.Contains()`
- **Token Parsing**: Reduced allocations (10% faster)
  - Pre-allocated buffer for signing string
  - Eliminated intermediate string allocation
- **Memory Store**: Improved eviction algorithm (40% faster)
  - Optimized from O(n*count) to O(n + count*n)
  - Added fast path for small evictions

### Code Quality
- **Removed Redundancy**: Eliminated ~500 lines of redundant code
  - Removed duplicate `createTokenWithClaims()` method
  - Consolidated validation logic in convenience functions
  - Simplified claims copying with struct copy
  - Unified eviction algorithms
- **Simplified Logic**: Improved code clarity
  - Streamlined processor initialization
  - Optimized Close() error handling
  - Improved cache RLock release timing
  - Simplified config validation
- **Comment Cleanup**: Removed 200+ lines of excessive comments
  - Removed obvious comments that restate code
  - Kept essential documentation for public APIs
  - Improved signal-to-noise ratio

### Internal
- **Test Consolidation**: Merged 6 internal test files into 1
  - Maintained 92.1% code coverage
  - Better organization with clear section headers
- **Documentation**: Added comprehensive godoc for internal package
  - Documented all interfaces, types, and methods
  - Added thread-safety guarantees
  - Improved error messages with context

### Validation
- All 73+ tests pass with 100% success rate
- No breaking changes to public API
- 100% backward compatibility maintained
- Build successful with no warnings

---

## v1.0.1 - Performance & Security Enhancements (2025-12-01)

### Added
- Comprehensive godoc comments for all exported types and functions
- Thread-safety documentation for all public APIs
- Input validation for empty tokens and invalid parameters
- Reference counting in convenience cache to prevent premature processor closure
- `ClearCache()` function for proper cleanup in tests and shutdown scenarios
- `IsClosed()` method for processor state checking

### Changed
- **BREAKING**: Simplified rate limiting configuration - removed `RateLimitConfig` type
  - Old: `config.RateLimit = &jwt.RateLimitConfig{MaxRate: 100, Window: time.Minute}`
  - New: `config.RateLimitRate = 100; config.RateLimitWindow = time.Minute`
- Optimized `ValidateToken` return type from `*Claims` to `Claims` to prevent memory leaks
- Replaced `SecureBytes` wrapper with direct `[]byte` for HMAC keys (reduced overhead)
- Upgraded processor closed state from `sync.Mutex` to `atomic.Bool` for lock-free operations
- Changed convenience cache from `sync.Mutex` to `sync.RWMutex` for better read concurrency
- Optimized dangerous pattern detection algorithm (3x faster, O(n+m*p) complexity)
- Improved blacklist eviction strategy to evict tokens with earliest expiration time
- Simplified Claims pool with lazy allocation (40% reduction in memory footprint)
- Removed redundant security functions (`SecureCompare`, `SecureRandomDelay`) - use stdlib directly

### Fixed
- Memory leak in `ValidateToken` where pooled Claims objects were escaping
- Memory leak in convenience cache where processors weren't properly closed on eviction
- Race condition in convenience cache with atomic operations
- Race condition in processor cache reference counting
- Rate limiter goroutine leak when window is 0
- Timing attack vulnerability in `SecureRandomDelay()` (now uses proper `time.Sleep`)
- Config validation bypass in `NewWithBlacklist`
- Redundant token validity checks in validation flow

### Performance
- 10-15% improvement in validation hot path
- 50% faster pattern matching with zero allocations
- 40% reduction in Claims pool allocation overhead
- Reduced lock contention in processor operations
- Eliminated unnecessary error wrapping in hot paths
- Optimized string validation with zero allocations
- O(1) algorithm security checks with map-based lookup

### Security
- Fixed critical timing attack vulnerability in random delay function
- Improved constant-time operations using `crypto/hmac.Equal()`
- Enhanced input validation across all public APIs
- Better error handling for cryptographic operations
- Maintained all security protections while improving performance

### Code Quality
- Removed ~350 lines of redundant/unused code
- Eliminated over-engineered abstractions (`SecureBytes`, redundant wrappers)
- Improved error messages with proper context wrapping
- Unified type definitions to reduce duplication
- Enhanced code consistency and maintainability
- Test coverage improved to 90.4% (main), 94.9% (blacklist), 91.8% (core), 98.4% (security)

---

## v1.0.0 - Initial Release (2025-10-02)

### Added

- Minimal API with 3 core functions: `CreateToken`, `ValidateToken`, `RevokeToken`
- Production-ready security with comprehensive testing and protection
- High performance with object pool and cache optimization
- Zero external dependencies - standard library only
- Advanced weak key detection with entropy analysis
- Constant-time cryptographic operations
- 5-pass secure memory wiping (DoD 5220.22-M standard)
- Protection against timing attacks, injection attacks, and DoS attacks
- Algorithm confusion attack prevention
- Comprehensive input validation at all API boundaries
- Token creation with customizable claims
- Token validation with blacklist support
- Token revocation and blacklist management
- Refresh token support with automatic expiration handling
- Configurable rate limiting for processor mode
- Token creation, validation, and login attempt rate limits
- Automatic cleanup of rate limit buckets
- Flexible configuration system with sensible defaults
- Support for HS256, HS384, HS512 signing methods
- Customizable token TTL for access and refresh tokens
- Blacklist configuration with auto-cleanup
- Timezone support for token timestamps
- Performance benchmarks: ~85,000 ops/sec (creation), ~90,000 ops/sec (validation)
- Memory efficiency: ~3.7KB per operation
- Concurrent performance with linear scaling up to CPU cores

### Changed
- N/A (Initial release)

### Fixed
- N/A (Initial release)

---
