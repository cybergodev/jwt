package jwt

import (
	"fmt"
	"testing"
	"time"
)

// Processor benchmarks. RateLimiter benchmarks live in ratelimit_test.go.
// TokenCreation/BenchmarkTokenValidation cover the two halves separately;
// the former combined Create+Validate benchmark was removed as their sum.

// newBenchProcessor builds a benchmark processor with rate limiting disabled
// so token-budget counters cannot gate the loop. Mutate is applied to
// DefaultConfig before construction; the processor closes at benchmark end.
func newBenchProcessor(b *testing.B, mutate func(*Config)) *Processor {
	b.Helper()
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.AccessTokenTTL = 15 * time.Minute
	cfg.RefreshTokenTTL = 24 * time.Hour
	cfg.Issuer = "test-service"
	cfg.Blacklist = DefaultBlacklistConfig()
	if mutate != nil {
		mutate(&cfg)
	}
	processor, err := New(cfg)
	if err != nil {
		b.Fatalf("Failed to create processor: %v", err)
	}
	processor.rateLimiter = nil
	b.Cleanup(func() { _ = processor.Close() })
	return processor
}

func BenchmarkTokenCreation(b *testing.B) {
	processor := newBenchProcessor(b, nil)
	claims := Claims{
		UserID:   "user123",
		Username: "testuser",
		Role:     "admin",
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := processor.Create(&claims); err != nil {
			b.Fatalf("Failed to create token: %v", err)
		}
	}
}

func BenchmarkTokenValidation(b *testing.B) {
	processor := newBenchProcessor(b, nil)
	claims := Claims{
		UserID:   "user123",
		Username: "testuser",
		Role:     "admin",
	}

	token, err := processor.Create(&claims)
	if err != nil {
		b.Fatalf("Failed to create token: %v", err)
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := processor.Parse(token); err != nil {
			b.Fatalf("Failed to validate token: %v", err)
		}
	}
}

func BenchmarkBlacklistOperations(b *testing.B) {
	processor := newBenchProcessor(b, nil)
	claims := Claims{
		UserID:   "user123",
		Username: "testuser",
		Role:     "admin",
	}

	// Pre-create tokens for revocation benchmark
	tokens := make([]string, b.N)
	for i := 0; i < b.N; i++ {
		token, err := processor.Create(&claims)
		if err != nil {
			b.Fatalf("Failed to create token %d: %v", i, err)
		}
		tokens[i] = token
	}

	// Exclude the setup creates from the metric: without this, ns/op and
	// B/op roughly double (the setup performs one Create per measured Revoke).
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := processor.Revoke(tokens[i]); err != nil {
			b.Fatalf("Failed to revoke token: %v", err)
		}
	}
}

func BenchmarkBlacklistValidation(b *testing.B) {
	processor := newBenchProcessor(b, nil)
	claims := Claims{
		UserID:   "user123",
		Username: "testuser",
		Role:     "admin",
	}

	// Create and revoke some tokens
	const numRevokedTokens = 1000
	for i := 0; i < numRevokedTokens; i++ {
		token, err := processor.Create(&claims)
		if err != nil {
			b.Fatalf("Failed to create token %d: %v", i, err)
		}
		if err := processor.Revoke(token); err != nil {
			b.Fatalf("Failed to revoke token %d: %v", i, err)
		}
	}

	// Create a valid token for benchmarking
	validToken, err := processor.Create(&claims)
	if err != nil {
		b.Fatalf("Failed to create valid token: %v", err)
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := processor.Parse(validToken); err != nil {
			b.Fatalf("Failed to validate token: %v", err)
		}
	}
}

func BenchmarkConcurrentTokenCreation(b *testing.B) {
	processor := newBenchProcessor(b, nil)
	claims := Claims{
		UserID:   "user123",
		Username: "testuser",
		Role:     "admin",
	}

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := processor.Create(&claims); err != nil {
				b.Fatalf("Failed to create token: %v", err)
			}
		}
	})
}

func BenchmarkConcurrentTokenValidation(b *testing.B) {
	processor := newBenchProcessor(b, nil)
	claims := Claims{
		UserID:   "user123",
		Username: "testuser",
		Role:     "admin",
	}

	token, err := processor.Create(&claims)
	if err != nil {
		b.Fatalf("Failed to create token: %v", err)
	}

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := processor.Parse(token); err != nil {
				b.Fatalf("Failed to validate token: %v", err)
			}
		}
	})
}

func BenchmarkDifferentSigningMethods(b *testing.B) {
	claims := Claims{
		UserID:   "user123",
		Username: "testuser",
		Role:     "admin",
	}

	for _, method := range []SigningMethod{SigningMethodHS256, SigningMethodHS384, SigningMethodHS512} {
		b.Run(string(method), func(b *testing.B) {
			processor := newBenchProcessor(b, func(c *Config) { c.SigningMethod = method })

			b.ReportAllocs()
			for b.Loop() {
				token, err := processor.Create(&claims)
				if err != nil {
					b.Fatalf("Failed to create token: %v", err)
				}
				if _, err := processor.Parse(token); err != nil {
					b.Fatalf("Failed to validate token: %v", err)
				}
			}
		})
	}
}

// BenchmarkAsymmetricSignVerify covers Create+Parse for the asymmetric
// families (RSA PKCS#1 v1.5, RSA-PSS, ECDSA P-256) in the same combined shape
// as BenchmarkDifferentSigningMethods, which covers the HMAC family only.
// docs/PERFORMANCE.md's algorithm table quotes RS256/ES256 figures; before
// this benchmark existed they came from out-of-repo runs. RSA signing
// dominates its iteration; keys come from the cached testdata fixtures via
// asymKeyFor (testing.TB), so no keygen sits in the timed loop.
func BenchmarkAsymmetricSignVerify(b *testing.B) {
	claims := Claims{
		UserID:   "user123",
		Username: "testuser",
		Role:     "admin",
	}

	for _, method := range []SigningMethod{SigningMethodRS256, SigningMethodPS256, SigningMethodES256} {
		b.Run(string(method), func(b *testing.B) {
			signKey, verKey := asymKeyFor(b, method)
			processor := newBenchProcessor(b, func(c *Config) {
				c.SigningKey = signKey
				c.VerificationKey = verKey
				c.SigningMethod = method
			})

			// Round-trip once before the timer starts: it exercises the full
			// sign/verify path so a shape the benchmark would reject on every
			// iteration fails loudly here, not as N identical Fatalf calls.
			token, err := processor.Create(&claims)
			if err != nil {
				b.Fatalf("Failed to create token: %v", err)
			}
			if _, err := processor.Parse(token); err != nil {
				b.Fatalf("Failed to validate token: %v", err)
			}

			b.ResetTimer()
			b.ReportAllocs()
			for b.Loop() {
				token, err := processor.Create(&claims)
				if err != nil {
					b.Fatalf("Failed to create token: %v", err)
				}
				if _, err := processor.Parse(token); err != nil {
					b.Fatalf("Failed to validate token: %v", err)
				}
			}
		})
	}
}

// BenchmarkLargeClaimsToken measures the Create+Validate cycle at a large
// claims size (20 permissions, 10 extra fields), isolating claims-scaling cost.
func BenchmarkLargeClaimsToken(b *testing.B) {
	processor := newBenchProcessor(b, nil)

	permissions := make([]string, 20)
	for i := range permissions {
		permissions[i] = fmt.Sprintf("permission_%d", i)
	}
	extraData := make(map[string]any)
	for i := 0; i < 10; i++ {
		extraData[fmt.Sprintf("field_%d", i)] = fmt.Sprintf("value_%d", i)
	}

	claims := Claims{
		UserID:      "user123",
		Username:    "testuser",
		Role:        "admin",
		Permissions: permissions,
		Extra:       extraData,
	}

	b.ReportAllocs()
	for b.Loop() {
		token, err := processor.Create(&claims)
		if err != nil {
			b.Fatalf("Failed to create token: %v", err)
		}
		if _, err := processor.Parse(token); err != nil {
			b.Fatalf("Failed to validate token: %v", err)
		}
	}
}

func BenchmarkProcessorCreation(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		processor, err := newTestProcessor(testSecretKey)
		if err != nil {
			b.Fatalf("Failed to create processor: %v", err)
		}
		_ = processor.Close() // benchmark cleanup
	}
}

// BenchmarkHighConcurrencyMixed exercises Create/Validate/Revoke interleaved
// across parallel workers — the mixed-workload shape, including blacklist
// interplay, rather than any single operation.
func BenchmarkHighConcurrencyMixed(b *testing.B) {
	processor := newBenchProcessor(b, nil)
	claims := Claims{
		UserID:   "user123",
		Username: "testuser",
		Role:     "admin",
	}

	// Pre-create some tokens
	const numPreTokens = 100
	preTokens := make([]string, numPreTokens)
	for i := 0; i < numPreTokens; i++ {
		token, err := processor.Create(&claims)
		if err != nil {
			b.Fatalf("Failed to create pre-token %d: %v", i, err)
		}
		preTokens[i] = token
	}

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			switch i % 4 {
			case 0: // Create token
				if _, err := processor.Create(&claims); err != nil {
					b.Fatalf("Failed to create token: %v", err)
				}
			case 1: // Validate token
				if _, err := processor.Parse(preTokens[i%numPreTokens]); err != nil {
					b.Fatalf("Failed to validate token: %v", err)
				}
			case 2: // Revoke token (occasionally)
				if i%10 == 0 {
					_ = processor.Revoke(preTokens[i%numPreTokens]) // benchmark: error not actionable
				}
			case 3: // Create and validate
				token, err := processor.Create(&claims)
				if err != nil {
					b.Fatalf("Failed to create token: %v", err)
				}
				if _, err := processor.Parse(token); err != nil {
					b.Fatalf("Failed to validate token: %v", err)
				}
			}
			i++
		}
	})
}
