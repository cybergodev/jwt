package internal

import (
	"crypto"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// HMAC signing method tests: sign/verify round trips through both Sign and SignTo,
// invalid key types and signatures, registry algorithm metadata,
// and hasher-pool clearing under concurrency.

// TestHMACSignAndVerify exercises the sign→verify contract for every HMAC algorithm through both entry points:
// Sign (self-sized buffer) and SignTo (caller buffer, including the undersized-buffer error).
// Each entry also checks rejection of a corrupted signature and a wrong key.
func TestHMACSignAndVerify(t *testing.T) {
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
			method := mustInternalMethod(t, tt.alg)
			hm := method.(*hmacSigningMethod)
			if !hm.HashFunc.Available() {
				t.Skipf("Hash function %v not available on this platform", hm.HashFunc)
			}
			if hm.Alg() != tt.alg {
				t.Errorf("Alg() = %q, want %q", hm.Alg(), tt.alg)
			}

			t.Run("Sign", func(t *testing.T) {
				signature, err := method.Sign(signingString, testHMACKey)
				if err != nil {
					t.Fatalf("Sign failed: %v", err)
				}
				if signature == "" {
					t.Fatal("Sign returned empty signature")
				}
				if err := method.Verify(signingString, signature, testHMACKey); err != nil {
					t.Errorf("Verify failed: %v", err)
				}
				if err := method.Verify(signingString, "invalid-signature", testHMACKey); err == nil {
					t.Error("Expected error for invalid signature, got nil")
				}
				wrongKey := []byte("wrong-key-different-from-original")
				if err := method.Verify(signingString, signature, wrongKey); err == nil {
					t.Error("Expected error for wrong key, got nil")
				}
			})

			t.Run("SignTo", func(t *testing.T) {
				dst := make([]byte, 128)
				n, err := method.SignTo(dst, signingString, testHMACKey)
				if err != nil {
					t.Fatalf("SignTo failed: %v", err)
				}
				if n == 0 {
					t.Fatal("SignTo wrote 0 bytes")
				}
				if err := method.Verify(signingString, string(dst[:n]), testHMACKey); err != nil {
					t.Errorf("Verify failed for SignTo output: %v", err)
				}
				if _, err := method.SignTo(make([]byte, 1), signingString, testHMACKey); err == nil {
					t.Error("Expected error for undersized SignTo buffer, got nil")
				}
			})
		})
	}
}

func TestHMACInvalidKey(t *testing.T) {
	method := mustInternalMethod(t, "HS256")
	signingString := "test.data"

	// Sign and Verify with a non-[]byte key
	_, err := method.Sign(signingString, "string-key")
	if err == nil {
		t.Error("Expected error for non-[]byte key in Sign, got nil")
	}
	if !strings.Contains(err.Error(), "invalid key type") {
		t.Errorf("Expected 'invalid key type' in error, got: %v", err)
	}
	err = method.Verify(signingString, "signature", "string-key")
	if err == nil {
		t.Error("Expected error for non-[]byte key in Verify, got nil")
	}
	if !strings.Contains(err.Error(), "invalid key type") {
		t.Errorf("Expected 'invalid key type' in error, got: %v", err)
	}

	// Verify with an invalid base64 signature
	if err := method.Verify(signingString, "!!!invalid-base64!!!", testHMACKey); err == nil {
		t.Error("Expected error for invalid base64 signature, got nil")
	}
}

func TestSigningMethodRegistry(t *testing.T) {
	// Every concrete method must carry an available hash and report its JOSE name via Alg().
	// Hash() was removed as dead weight — no pipeline path reads it —
	// so same-package tests read the unexported HashFunc fields directly.
	methods := []struct {
		alg  string
		hash crypto.Hash
	}{
		{"HS256", hmacHS256.HashFunc},
		{"HS384", hmacHS384.HashFunc},
		{"HS512", hmacHS512.HashFunc},
		{"RS256", rsaRS256.HashFunc},
		{"RS384", rsaRS384.HashFunc},
		{"RS512", rsaRS512.HashFunc},
		{"PS256", rsaPS256.HashFunc},
		{"PS384", rsaPS384.HashFunc},
		{"PS512", rsaPS512.HashFunc},
		{"ES256", ecdsaES256.HashFunc},
		{"ES384", ecdsaES384.HashFunc},
		{"ES512", ecdsaES512.HashFunc},
	}

	for _, m := range methods {
		if !m.hash.Available() {
			t.Errorf("hash for %s should be available", m.alg)
		}
		if got := mustInternalMethod(t, m.alg).Alg(); got != m.alg {
			t.Errorf("Alg() = %q, want %q", got, m.alg)
		}
	}
}

// TestHMACPoolDrainConcurrent covers the multi-processor Close scenario:
// Processor.Close drains the package-global HMAC pools (ClearHMACCaches) while other processors sign and verify through the same pools.
// Get/Put/drain must interleave safely (a Get removes the entry,
// so a drained entry is never concurrently in use),
// and entries rebuilt after a drain must still verify.
// Two distinct keys force the key-mismatch rebuild path in getHasher to run against the drainer.
func TestHMACPoolDrainConcurrent(t *testing.T) {
	method := mustInternalMethod(t, "HS256")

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

	// Sequential post-drain sanity: pools rebuild cleanly after the storm.
	sig, err := method.Sign(signingString, testHMACKey)
	if err != nil {
		t.Fatalf("Sign after final drain failed: %v", err)
	}
	if err := method.Verify(signingString, sig, testHMACKey); err != nil {
		t.Errorf("Verify after final drain failed: %v", err)
	}
}

// TestHMACVerifyOversizedSignature covers verify's 64-byte decode-buffer bound:
// any signature decoding past the largest HMAC output is rejected before hashing.
func TestHMACVerifyOversizedSignature(t *testing.T) {
	hm := mustInternalMethod(t, "HS512")
	if err := hm.Verify("a.b", strings.Repeat("_", 200), testHMACKey); err == nil {
		t.Error("Expected error for oversized HMAC signature, got nil")
	}
}
