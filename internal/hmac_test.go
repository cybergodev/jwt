package internal

import (
	"crypto"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// HMAC signing method tests: sign/verify round trips, invalid key types,
// SignTo buffer boundaries, registry algorithm metadata, and cache and
// hasher-pool clearing under concurrency.

// methodHash extracts Hash() from a Method for tests. Hash is not part of the
// Method contract (no pipeline path reads it), so it is reached through a
// narrowing assertion.
func methodHash(m Method) crypto.Hash {
	return m.(interface{ Hash() crypto.Hash }).Hash()
}

func TestHMACSignAndVerify(t *testing.T) {
	key := []byte("test-secret-key-with-sufficient-length")
	signingString := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0"

	tests := []struct {
		alg string
	}{
		{"HS256"},
		{"HS384"},
		{"HS512"},
	}

	for _, tt := range tests {
		t.Run(tt.alg, func(t *testing.T) {
			method, err := GetInternalSigningMethod(tt.alg)
			if err != nil {
				t.Fatalf("GetInternalSigningMethod(%q) failed: %v", tt.alg, err)
			}
			if method == nil {
				t.Fatalf("GetInternalSigningMethod(%q) returned nil", tt.alg)
			}

			if hash := methodHash(method); !hash.Available() {
				t.Skipf("Hash function %v not available on this platform", hash)
			}

			// Sign
			signature, err := method.Sign(signingString, key)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}
			if signature == "" {
				t.Error("Sign returned empty signature")
			}

			// Verify with correct signature
			err = method.Verify(signingString, signature, key)
			if err != nil {
				t.Errorf("Verify failed: %v", err)
			}

			// Verify with wrong signature
			wrongSignature := "invalid-signature"
			err = method.Verify(signingString, wrongSignature, key)
			if err == nil {
				t.Error("Expected error for invalid signature, got nil")
			}

			// Verify with wrong key
			wrongKey := []byte("wrong-key-different-from-original")
			err = method.Verify(signingString, signature, wrongKey)
			if err == nil {
				t.Error("Expected error for wrong key, got nil")
			}
		})
	}
}

func TestHMACInvalidKey(t *testing.T) {
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	signingString := "test.data"

	// Test Sign with non-[]byte key
	_, err = method.Sign(signingString, "string-key")
	if err == nil {
		t.Error("Expected error for non-[]byte key in Sign, got nil")
	}
	if !strings.Contains(err.Error(), "invalid key type") {
		t.Errorf("Expected 'invalid key type' in error, got: %v", err)
	}

	// Test Verify with non-[]byte key
	err = method.Verify(signingString, "signature", "string-key")
	if err == nil {
		t.Error("Expected error for non-[]byte key in Verify, got nil")
	}
	if !strings.Contains(err.Error(), "invalid key type") {
		t.Errorf("Expected 'invalid key type' in error, got: %v", err)
	}

	// Test Verify with invalid base64 signature
	key := []byte("test-secret-key")
	err = method.Verify(signingString, "!!!invalid-base64!!!", key)
	if err == nil {
		t.Error("Expected error for invalid base64 signature, got nil")
	}
}

func TestSigningMethodHash(t *testing.T) {
	// Hash() is no longer part of the Method interface — no pipeline path
	// reads it — but every concrete implementation still exposes it.
	// Enumerate them directly to keep the coverage.
	methods := []interface {
		Alg() string
		Hash() crypto.Hash
	}{
		hmacHS256, hmacHS384, hmacHS512,
		rsaRS256, rsaRS384, rsaRS512,
		rsaPS256, rsaPS384, rsaPS512,
		ecdsaES256, ecdsaES384, ecdsaES512,
	}

	for _, m := range methods {
		if !m.Hash().Available() {
			t.Errorf("Hash() for %s should be available", m.Alg())
		}
	}
}

func TestClearHMACCaches(t *testing.T) {
	key := []byte("test-secret-key-with-sufficient-length-32bytes")
	signingString := "test.data"

	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}

	_, err = method.Sign(signingString, key)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	ClearHMACCaches()

	// Verify signing still works after clear
	_, err = method.Sign(signingString, key)
	if err != nil {
		t.Fatalf("Sign after clear failed: %v", err)
	}

	ClearHMACCaches()
	ClearHMACCaches()
}

func TestHMACSignTo(t *testing.T) {
	key := []byte("test-secret-key-with-sufficient-length-32bytes")
	signingString := "test.data"

	for _, alg := range []string{"HS256", "HS384", "HS512"} {
		t.Run(alg, func(t *testing.T) {
			method, err := GetInternalSigningMethod(alg)
			if err != nil {
				t.Fatalf("GetInternalSigningMethod(%q) failed: %v", alg, err)
			}

			dst := make([]byte, 128)
			n, err := method.SignTo(dst, signingString, key)
			if err != nil {
				t.Fatalf("SignTo failed: %v", err)
			}
			if n == 0 {
				t.Error("SignTo wrote 0 bytes")
			}

			sig := string(dst[:n])
			err = method.Verify(signingString, sig, key)
			if err != nil {
				t.Errorf("Verify failed for SignTo output: %v", err)
			}

			smallBuf := make([]byte, 1)
			_, err = method.SignTo(smallBuf, signingString, key)
			if err == nil {
				t.Error("Expected error for small buffer")
			}
		})
	}
}

// TestHMACSigningMethodAlg covers hmacSigningMethod.Alg(), which is otherwise
// 0% — the typed SignTo/Verify paths never route through the Method interface's
// Alg() for HMAC, unlike the RSA/ECDSA/PSS methods.
func TestHMACSigningMethodAlg(t *testing.T) {
	for _, alg := range []string{"HS256", "HS384", "HS512"} {
		t.Run(alg, func(t *testing.T) {
			method, err := GetInternalSigningMethod(alg)
			if err != nil {
				t.Fatalf("GetInternalSigningMethod(%q) failed: %v", alg, err)
			}
			hm, ok := method.(*hmacSigningMethod)
			if !ok {
				t.Fatalf("expected *hmacSigningMethod, got %T", method)
			}
			if hm.Alg() != alg {
				t.Errorf("Alg() = %q, want %q", hm.Alg(), alg)
			}
		})
	}
}

// TestHMACPoolDrainConcurrent covers the multi-processor Close scenario:
// Processor.Close drains the package-global HMAC pools while other processors
// sign and verify through the same pools. Get/Put/drain must interleave safely
// (a Get removes the entry, so a drained entry is never concurrently in use),
// and entries rebuilt after a drain must still verify. Two distinct keys force
// the key-mismatch rebuild path in getHasher to run against the drainer.
func TestHMACPoolDrainConcurrent(t *testing.T) {
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}

	keyA := []byte("concurrent-key-A-with-sufficient-length")
	keyB := []byte("concurrent-key-B-with-sufficient-length")
	signingString := "test.data"

	const ops = 300
	var wg sync.WaitGroup
	wg.Add(3)

	sign := func(key []byte, label string) {
		defer wg.Done()
		for range ops {
			sig, err := method.Sign(signingString, key)
			if err != nil {
				t.Errorf("%s: Sign failed under concurrent drain: %v", label, err)
				return
			}
			if err := method.Verify(signingString, sig, key); err != nil {
				t.Errorf("%s: Verify failed after concurrent drain: %v", label, err)
				return
			}
		}
	}
	go sign(keyA, "keyA")
	go sign(keyB, "keyB")

	go func() {
		defer wg.Done()
		for range ops {
			ClearHMACCaches()
			runtime.Gosched() // yield so signers interleave with the drain
		}
	}()

	wg.Wait()
}

// TestHMACVerifyOversizedSignature covers verify's 64-byte decode-buffer
// bound: any signature decoding past the largest HMAC output is rejected
// before hashing.
func TestHMACVerifyOversizedSignature(t *testing.T) {
	hm, err := GetInternalSigningMethod("HS512")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")
	if err := hm.Verify("a.b", strings.Repeat("_", 200), key); err == nil {
		t.Error("Expected error for oversized HMAC signature, got nil")
	}
}
