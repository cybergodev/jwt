// Package main demonstrates extensibility features not shown in the other
// examples:
//   - Issuer/audience validation (Config.Issuer, ExpectedAudience)
//   - Clock injection (FixedClock) and clock-skew tolerance, for
//     deterministic, sleep-free testing of nbf/expiry behavior
//   - Custom BlacklistStore backend (e.g. Redis)
//   - Consumer-side narrow interfaces for dependency injection
//   - Custom RateLimitProvider injection (Config.RateLimiter)
//
// Run with: go run ./examples/extensibility
package main

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/cybergodev/jwt"
)

func main() {
	fmt.Println("JWT Library - Extensibility")
	fmt.Println("===========================")

	const secretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~jK2#bN5$cM8@xZ7&vB4!"

	// Example 1: Issuer and audience validation
	issuerAudienceExample(secretKey)

	fmt.Println()

	// Example 2: Clock injection, nbf, and ClockSkew
	clockExample(secretKey)

	fmt.Println()

	// Example 3: Custom blacklist store
	customStoreExample(secretKey)

	fmt.Println()

	// Example 4: Consumer-side interfaces
	narrowInterfaceExample(secretKey)

	fmt.Println()

	// Example 5: Custom rate limiter
	customRateLimiterExample(secretKey)

	fmt.Println("\nExtensibility example complete!")
}

// issuerAudienceExample shows issuer (iss) and audience (aud) enforcement.
// Parse rejects a token whose iss differs from Config.Issuer, or whose aud
// claim does not contain Config.ExpectedAudience.
func issuerAudienceExample(secretKey string) {
	fmt.Println("Example 1: Issuer and Audience Validation")
	fmt.Println("-----------------------------------------")

	cfg := jwt.DefaultConfig()
	cfg.SecretKey = secretKey
	cfg.Issuer = "auth-service"          // reject tokens from other issuers
	cfg.ExpectedAudience = "billing-api" // reject tokens without this audience
	p, err := jwt.New(cfg)
	if err != nil {
		log.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	// iss/aud are registered claims; set them via the embedded
	// RegisteredClaims. (Promoted fields cannot be named directly in a
	// composite literal.)
	claimsFor := func(issuer, audience string) *jwt.Claims {
		return &jwt.Claims{
			UserID: "user-billing",
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:   issuer,
				Audience: jwt.StringOrSlice{audience},
			},
		}
	}

	token, err := p.Create(claimsFor("auth-service", "billing-api"))
	if err != nil {
		log.Fatalf("Failed to create token: %v", err)
	}
	_, err = p.Parse(token)
	fmt.Printf("Matching iss and aud:        valid=%v\n", err == nil)

	wrongIssuer, err := p.Create(claimsFor("other-service", "billing-api"))
	if err != nil {
		log.Fatalf("Failed to create token: %v", err)
	}
	_, err = p.Parse(wrongIssuer)
	fmt.Printf("Wrong issuer:                valid=%v (issuer mismatch=%v)\n",
		err == nil, errors.Is(err, jwt.ErrTokenInvalidIssuer))

	wrongAudience, err := p.Create(claimsFor("auth-service", "admin-api"))
	if err != nil {
		log.Fatalf("Failed to create token: %v", err)
	}
	_, err = p.Parse(wrongAudience)
	fmt.Printf("Wrong audience:              valid=%v (audience mismatch=%v)\n",
		err == nil, errors.Is(err, jwt.ErrTokenInvalidAudience))
}

// clockExample shows FixedClock-based time injection. By pointing the issuer
// and validator at different fixed instants with the same key, the nbf gate
// and token expiry can be exercised deterministically without time.Sleep —
// then ClockSkew shows how a validator tolerates that drift.
func clockExample(secretKey string) {
	fmt.Println("Example 2: Clock Injection and ClockSkew")
	fmt.Println("----------------------------------------")

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Issuer's clock is "now"; token expires after 1 minute.
	issuerCfg := jwt.DefaultConfig()
	issuerCfg.SecretKey = secretKey
	issuerCfg.Clock = jwt.FixedClock{T: now}
	issuerCfg.AccessTokenTTL = time.Minute
	issuer, err := jwt.New(issuerCfg)
	if err != nil {
		log.Fatalf("Failed to create issuer: %v", err)
	}
	defer func() { _ = issuer.Close() }() // best-effort cleanup

	// NotBefore activates the token 30 seconds after issue. Create fills
	// only iat/exp/iss/jti when zero; a caller-set nbf is preserved.
	claims := jwt.Claims{UserID: "clock-user"}
	claims.NotBefore = jwt.NewNumericDate(now.Add(30 * time.Second))
	token, err := issuer.Create(&claims)
	if err != nil {
		log.Fatalf("Failed to create token: %v", err)
	}

	// Same key, validator clock at issue time — before the token's nbf —
	// so the token is rejected with ErrTokenNotValidYet.
	earlyCfg := jwt.DefaultConfig()
	earlyCfg.SecretKey = secretKey
	earlyCfg.Clock = jwt.FixedClock{T: now}
	early, err := jwt.New(earlyCfg)
	if err != nil {
		log.Fatalf("Failed to create early validator: %v", err)
	}
	defer func() { _ = early.Close() }() // best-effort cleanup

	_, err = early.Parse(token)
	fmt.Printf("Clock at issue time: valid=%v (not-yet-valid=%v)\n",
		err == nil, errors.Is(err, jwt.ErrTokenNotValidYet))

	// Same key, but the validator's clock is 2 minutes later -> token expired.
	strictCfg := jwt.DefaultConfig()
	strictCfg.SecretKey = secretKey
	strictCfg.Clock = jwt.FixedClock{T: now.Add(2 * time.Minute)}
	strictCfg.AccessTokenTTL = time.Minute
	strict, err := jwt.New(strictCfg)
	if err != nil {
		log.Fatalf("Failed to create strict validator: %v", err)
	}
	defer func() { _ = strict.Close() }() // best-effort cleanup

	_, err = strict.Parse(token)
	fmt.Printf("Strict clock 2 min past issue: valid=%v (expired=%v)\n",
		err == nil, errors.Is(err, jwt.ErrTokenExpired))

	// ClockSkew applies leeway to exp/nbf so the validator accepts tokens
	// issued by clocks running ahead — here 2 minutes of tolerance absorbs
	// the 2-minute drift.
	skewCfg := jwt.DefaultConfig()
	skewCfg.SecretKey = secretKey
	skewCfg.Clock = jwt.FixedClock{T: now.Add(2 * time.Minute)}
	skewCfg.AccessTokenTTL = time.Minute
	skewCfg.ClockSkew = 2 * time.Minute
	tolerant, err := jwt.New(skewCfg)
	if err != nil {
		log.Fatalf("Failed to create tolerant validator: %v", err)
	}
	defer func() { _ = tolerant.Close() }() // best-effort cleanup

	_, err = tolerant.Parse(token)
	fmt.Printf("ClockSkew=2m on same validator: valid=%v\n", err == nil)
}

// memoryBlacklistStore is a minimal BlacklistStore backed by a map.
// Implementations for production use Redis, a database, etc. — the interface
// is the same. It must be safe for concurrent use.
type memoryBlacklistStore struct {
	mu    sync.Mutex
	items map[string]time.Time // tokenID -> expiry
	now   func() time.Time
}

func newMemoryBlacklistStore() *memoryBlacklistStore {
	return &memoryBlacklistStore{
		items: make(map[string]time.Time),
		now:   time.Now,
	}
}

// Add records a token ID with its expiry time.
func (s *memoryBlacklistStore) Add(tokenID string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[tokenID] = expiresAt
	return nil
}

// Contains reports whether the token ID is present and not expired.
func (s *memoryBlacklistStore) Contains(tokenID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.items[tokenID]
	if !ok {
		return false, nil
	}
	if s.now().After(exp) {
		delete(s.items, tokenID) // lazy expiry
		return false, nil
	}
	return true, nil
}

// Close releases resources (none for this in-memory implementation).
func (s *memoryBlacklistStore) Close() error { return nil }

// customStoreExample wires a custom BlacklistStore into the processor.
// Revoke/IsRevoked/Parse then consult the custom backend transparently.
func customStoreExample(secretKey string) {
	fmt.Println("Example 3: Custom Blacklist Store")
	fmt.Println("---------------------------------")

	store := newMemoryBlacklistStore()

	cfg := jwt.DefaultConfig()
	cfg.SecretKey = secretKey
	// Providing Store makes the processor use it for all blacklist operations;
	// MaxSize/CleanupInterval/EnableAutoCleanup are ignored with a custom store.
	// Ownership note: Processor.Close also closes the store.
	cfg.Blacklist = jwt.BlacklistConfig{Store: store}
	p, err := jwt.New(cfg)
	if err != nil {
		log.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	token, err := p.Create(&jwt.Claims{UserID: "store-user", Username: "store-user"})
	if err != nil {
		log.Fatalf("Failed to create token: %v", err)
	}

	revokedBefore, _ := p.IsRevoked(token)
	if err := p.Revoke(token); err != nil {
		log.Fatalf("Failed to revoke token: %v", err)
	}
	revokedAfter, _ := p.IsRevoked(token)
	_, err = p.Parse(token)
	fmt.Printf("Custom store revocation: before=%v, after=%v, validate rejected=%v\n",
		revokedBefore, revokedAfter, err != nil)
}

// tokenIssuer is a consumer-side interface: only the methods this example
// actually calls. Define interfaces where they are consumed, not in the
// library — *jwt.Processor satisfies them automatically, which keeps
// production code and test doubles interchangeable.
type tokenIssuer interface {
	Create(claims jwt.CustomClaims) (string, error)
	Parse(tokenString string) (jwt.Claims, error)
}

// narrowInterfaceExample shows dependency injection through a narrow
// consumer-side interface instead of the wide jwt.TokenManager facade.
func narrowInterfaceExample(secretKey string) {
	fmt.Println("Example 4: Consumer-Side Interfaces")
	fmt.Println("-----------------------------------")

	cfg := jwt.DefaultConfig()
	cfg.SecretKey = secretKey
	processor, err := jwt.New(cfg)
	if err != nil {
		log.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	// *jwt.Processor is passed as the narrow interface
	var issuer tokenIssuer = processor
	issueAndEcho(issuer, "di-user")
}

// issueAndEcho depends on the two-method interface, not on *jwt.Processor —
// a test can supply any implementation.
func issueAndEcho(issuer tokenIssuer, userID string) {
	token, err := issuer.Create(&jwt.Claims{UserID: userID, Username: userID})
	if err != nil {
		log.Fatalf("Failed to create token: %v", err)
	}
	claims, err := issuer.Parse(token)
	if err != nil {
		log.Fatalf("Failed to parse token: %v", err)
	}
	fmt.Printf("Issued and verified through narrow interface - User: %s\n", claims.UserID)
}

// tokenLimiter is a minimal RateLimitProvider: a fixed budget of maxRequests
// token creations per key, with no refill window. Production implementations
// would typically back this with Redis or a database; for a ready-made token
// bucket, inject jwt.NewRateLimiter(rate, window) instead. It must be safe
// for concurrent use.
type tokenLimiter struct {
	mu          sync.Mutex
	counts      map[string]int // limit key -> creations used
	maxRequests int
}

// Allow consumes one unit of the key's budget.
func (l *tokenLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts[key] >= l.maxRequests {
		return false
	}
	l.counts[key]++
	return true
}

// Reset restores the full budget for one key.
func (l *tokenLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.counts, key)
}

// Close releases resources. Processor.Close calls it, so do not share one
// limiter instance across processors that may outlive each other.
func (l *tokenLimiter) Close() {}

// customRateLimiterExample injects a custom RateLimitProvider via
// Config.RateLimiter. An injected limiter takes effect without
// EnableRateLimit. The limit key is the token's Subject, falling back to
// *jwt.Claims.UserID, then *jwt.Claims.Username, or the RateLimitKeyer
// interface for custom claims types (see examples/custom-claims).
func customRateLimiterExample(secretKey string) {
	fmt.Println("Example 5: Custom Rate Limiter")
	fmt.Println("------------------------------")

	cfg := jwt.DefaultConfig()
	cfg.SecretKey = secretKey
	cfg.RateLimiter = &tokenLimiter{counts: make(map[string]int), maxRequests: 2}
	p, err := jwt.New(cfg)
	if err != nil {
		log.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	for i := 1; i <= 3; i++ {
		_, err := p.Create(&jwt.Claims{UserID: "limited-user", Username: "limited"})
		fmt.Printf("Create #%d: allowed=%v (rate limited=%v)\n",
			i, err == nil, errors.Is(err, jwt.ErrRateLimitExceeded))
	}

	// Reset restores the budget for one key.
	cfg.RateLimiter.Reset("limited-user")
	_, err = p.Create(&jwt.Claims{UserID: "limited-user", Username: "limited"})
	fmt.Printf("Create after Reset: allowed=%v\n", err == nil)
}
