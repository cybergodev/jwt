package internal

import (
	"testing"
	"time"
)

// Shared test fixtures for the internal package tests. Helper placement:
// per-domain fixtures stay in their domain files;
// everything referenced from more than one file lives here.

// testHMACKey is the shared HMAC test key (32 bytes, clears IsWeakKey tiering).
var testHMACKey = []byte("test-secret-key-with-sufficient-length-32bytes")

// newTestStore builds a memoryStore from the plain constructor arguments and registers best-effort Close as test cleanup.
// Close is idempotent, so tests that also Close explicitly stay correct.
func newTestStore(t testing.TB, maxSize int, cleanupInterval time.Duration, enableAutoCleanup bool) *memoryStore {
	t.Helper()
	store := NewMemoryStore(maxSize, cleanupInterval, enableAutoCleanup, nil, nil)
	t.Cleanup(func() { _ = store.Close() }) // best-effort cleanup
	return store
}

// mustInternalMethod resolves alg from the signing-method registry,
// failing the test on error or nil.
// Replaces the resolve-and-Fatalf boilerplate that previously opened every method-level test.
func mustInternalMethod(t testing.TB, alg string) Method {
	t.Helper()
	method, err := GetInternalSigningMethod(alg)
	if err != nil {
		t.Fatalf("GetInternalSigningMethod(%q) failed: %v", alg, err)
	}
	if method == nil {
		t.Fatalf("GetInternalSigningMethod(%q) returned nil", alg)
	}
	return method
}
