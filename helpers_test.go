package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"testing"
	"time"
)

// Shared test fixtures for the jwt package tests. Helper placement:
// per-domain fixtures stay in their domain files;
// everything referenced from more than one file lives here.

// testSecretKey is the shared strong HMAC key used by most tests.
const testSecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~jK2#bN5$cM8@xZ7&vB4!"

// foreignSecretKey is a second strong HMAC key used to sign tokens that must fail signature verification against a processor keyed with testSecretKey.
const foreignSecretKey = "zA7*pQ4@wE9#rT2&uY5!iO8^bN1$cM6%xZ3+vK0-jH7~gD4$fS6%hJ3#kL9!"

// newTestProcessor builds a processor from DefaultConfig with only the secret key set.
// The caller owns Close.
func newTestProcessor(secretKey string) (*Processor, error) {
	cfg := DefaultConfig()
	cfg.SecretKey = secretKey
	return New(cfg)
}

// newTestProcessorWithConfig builds a processor from DefaultConfig with the shared test key and an optional mutation applied.
// It fails the test on construction error; the caller owns Close.
func newTestProcessorWithConfig(t *testing.T, mutate func(*Config)) *Processor {
	t.Helper()
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return p
}

// testClock is a mutable ClockProvider for tests that advance time against a fixed reference (expiry,
// cleanup cycles). Mutex-guarded:
// the processor and its background goroutines read it concurrently.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Advance moves the clock forward by d.
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// TestCustomClaims is the shared CustomClaims implementation used across the behavior,
// concurrency and rotation tests.
type TestCustomClaims struct {
	UserID  string `json:"user_id"`
	Email   string `json:"email"`
	IsAdmin bool   `json:"is_admin"`
	TeamID  string `json:"team_id,omitempty"`
	RegisteredClaims
}

func (c *TestCustomClaims) GetRegisteredClaims() *RegisteredClaims {
	return &c.RegisteredClaims
}

func (c *TestCustomClaims) Validate() error {
	if c.UserID == "" || c.Email == "" {
		return ErrInvalidClaims
	}
	return nil
}

// testMockStore is a mock BlacklistStore for testing.
// Mutex-guarded because the BlacklistStore contract requires implementations to be safe for concurrent use —
// an unsynchronized mock would model the contract wrongly and trip the race detector the moment a test reused it concurrently.
type testMockStore struct {
	mu     sync.Mutex
	tokens map[string]time.Time
}

func newTestMockStore() *testMockStore {
	return &testMockStore{tokens: make(map[string]time.Time)}
}

func (m *testMockStore) Add(tokenID string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[tokenID] = expiresAt
	return nil
}

func (m *testMockStore) Contains(tokenID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, exists := m.tokens[tokenID]
	if !exists {
		return false, nil
	}
	return time.Now().Before(exp), nil
}

func (m *testMockStore) Close() error {
	return nil
}

// signTestToken builds header.payload.signature with HMAC-SHA256 over the exact signing string —
// for headers the library itself would never produce.
// signTestToken builds header.payload.signature with HMAC-SHA256 over the exact signing string —
// for headers the library itself would never produce.
func signTestToken(t *testing.T, headerJSON, payloadJSON, key string) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	header := b64([]byte(headerJSON))
	signing := header + "." + b64([]byte(payloadJSON))
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(signing))
	return signing + "." + b64(mac.Sum(nil))
}

// Both fixture payloads carry the full default-posture claim set (exp + jti),
// so Parse under DefaultConfig's hardened flags reaches the subject under test instead of an unrelated exp/jti gate.
const hardeningPayload = `{"user_id":"u1","iss":"jwt-service","exp":9999999999,"jti":"hardening-jti"}`

// strongTestKey derives deterministic high-entropy key material of exactly n bytes (LCG over the full byte range),
// so per-length key tests are not rejected by IsWeakKey for repetition/entropy reasons.
func strongTestKey(n int) string {
	b := make([]byte, 0, n)
	state := uint32(0x9e3779b9)
	for i := 0; i < n; i++ {
		state = state*1664525 + 1013904223
		b = append(b, byte(state>>24))
	}
	return string(b)
}
