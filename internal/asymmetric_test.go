package internal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"testing"
)

// Asymmetric signing tests: RSA (PKCS#1 v1.5) and RSA-PSS and ECDSA sign
// and verify round trips, invalid key types, and signature length
// boundaries.

// TestRSASignAndVerify covers both RSA families (PKCS#1 v1.5 and PSS) in one
// table: the former TestPSSSignAndVerify duplicated this body verbatim, and
// TestPSSSignTo/TestECDSASignTo's success rows are folded in as SignTo checks.
func TestRSASignAndVerify(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate wrong key: %v", err)
	}

	signingString := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0"

	tests := []struct {
		alg string
	}{
		{"RS256"},
		{"RS384"},
		{"RS512"},
		{"PS256"},
		{"PS384"},
		{"PS512"},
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

			// Test algorithm name
			if method.Alg() != tt.alg {
				t.Errorf("Alg() = %q, want %q", method.Alg(), tt.alg)
			}

			// Sign with private key
			signature, err := method.Sign(signingString, privateKey)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}
			if signature == "" {
				t.Error("Sign returned empty signature")
			}

			// Verify with public key (from private key)
			err = method.Verify(signingString, signature, privateKey)
			if err != nil {
				t.Errorf("Verify with private key failed: %v", err)
			}

			// Verify with public key
			err = method.Verify(signingString, signature, &privateKey.PublicKey)
			if err != nil {
				t.Errorf("Verify with public key failed: %v", err)
			}

			// Verify with wrong key
			err = method.Verify(signingString, signature, wrongKey)
			if err == nil {
				t.Error("Expected error for wrong key, got nil")
			}

			// Verify with invalid signature
			err = method.Verify(signingString, "invalid-signature", privateKey)
			if err == nil {
				t.Error("Expected error for invalid signature, got nil")
			}

			// Valid base64 whose decoded length mismatches the modulus.
			err = method.Verify(signingString, "YWJj", privateKey)
			if err == nil {
				t.Error("Expected error for wrong-length signature, got nil")
			}

			// Signature beyond the modulus-size bound (size + 2).
			err = method.Verify(signingString, strings.Repeat("A", 2048), privateKey)
			if err == nil {
				t.Error("Expected error for oversized signature, got nil")
			}

			// Typed-nil private key as verify key (resolveRSAVerifyKey's nil guard).
			err = method.Verify(signingString, signature, (*rsa.PrivateKey)(nil))
			if err == nil {
				t.Error("Expected error for nil private key in Verify, got nil")
			}

			// SignTo success: the encoded signature verifies, and a
			// too-small destination errors.
			dst := make([]byte, 1024)
			n, err := method.SignTo(dst, signingString, privateKey)
			if err != nil {
				t.Fatalf("SignTo failed: %v", err)
			}
			if n == 0 {
				t.Error("SignTo wrote 0 bytes")
			}
			if err := method.Verify(signingString, string(dst[:n]), &privateKey.PublicKey); err != nil {
				t.Errorf("Verify failed for SignTo output: %v", err)
			}
			if _, err := method.SignTo(make([]byte, 1), signingString, privateKey); err == nil {
				t.Error("Expected error for small SignTo buffer, got nil")
			}
		})
	}
}

// TestRSAInvalidKeyType covers the key-validation rejections for BOTH RSA
// families (the former RS256-only and PSS-only tests had near-identical
// bodies).
func TestRSAInvalidKeyType(t *testing.T) {
	signingString := "test.data"

	for _, alg := range []string{"RS256", "PS256"} {
		t.Run(alg, func(t *testing.T) {
			method, err := GetInternalSigningMethod(alg)
			if err != nil {
				t.Fatalf("GetInternalSigningMethod failed: %v", err)
			}

			_, err = method.Sign(signingString, "string-key")
			if err == nil {
				t.Error("Expected error for non-RSA key in Sign, got nil")
			}
			if !strings.Contains(err.Error(), "invalid key type") {
				t.Errorf("Expected 'invalid key type' in error, got: %v", err)
			}

			if _, err := method.Sign(signingString, (*rsa.PrivateKey)(nil)); err == nil {
				t.Error("Expected error for nil key in Sign, got nil")
			}

			err = method.Verify(signingString, "signature", "string-key")
			if err == nil {
				t.Error("Expected error for non-RSA key in Verify, got nil")
			}
			if !strings.Contains(err.Error(), "invalid key type") {
				t.Errorf("Expected 'invalid key type' in error, got: %v", err)
			}

			// Typed-nil keys (resolveRSAVerifyKey's nil guards).
			if err := method.Verify(signingString, "signature", (*rsa.PublicKey)(nil)); err == nil {
				t.Error("Expected error for nil public key in Verify, got nil")
			}
			if err := method.Verify(signingString, "signature", (*rsa.PrivateKey)(nil)); err == nil {
				t.Error("Expected error for nil private key in Verify, got nil")
			}

			err = method.Verify(signingString, "!!!invalid-base64!!!", &rsa.PublicKey{})
			if err == nil {
				t.Error("Expected error for invalid base64 signature, got nil")
			}

			// A type-correct but empty signing key has a nil modulus; reject
			// before Size()/BitLen() would dereference nil.
			_, err = method.Sign(signingString, &rsa.PrivateKey{})
			if err == nil {
				t.Error("Expected error for nil-modulus signing key, got nil")
			}
		})
	}
}

func TestECDSASignAndVerify(t *testing.T) {
	signingString := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0"

	tests := []struct {
		alg   string
		curve elliptic.Curve
	}{
		{"ES256", elliptic.P256()},
		{"ES384", elliptic.P384()},
		{"ES512", elliptic.P521()},
	}

	for _, tt := range tests {
		t.Run(tt.alg, func(t *testing.T) {
			privateKey, err := ecdsa.GenerateKey(tt.curve, rand.Reader)
			if err != nil {
				t.Fatalf("Failed to generate ECDSA key: %v", err)
			}

			method, err := GetInternalSigningMethod(tt.alg)
			if err != nil {
				t.Fatalf("GetInternalSigningMethod(%q) failed: %v", tt.alg, err)
			}
			if method == nil {
				t.Fatalf("GetInternalSigningMethod(%q) returned nil", tt.alg)
			}

			// Test algorithm name
			if method.Alg() != tt.alg {
				t.Errorf("Alg() = %q, want %q", method.Alg(), tt.alg)
			}

			// Sign with private key
			signature, err := method.Sign(signingString, privateKey)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}
			if signature == "" {
				t.Error("Sign returned empty signature")
			}

			// Verify with private key (extracts public key)
			err = method.Verify(signingString, signature, privateKey)
			if err != nil {
				t.Errorf("Verify with private key failed: %v", err)
			}

			// Verify with public key
			err = method.Verify(signingString, signature, &privateKey.PublicKey)
			if err != nil {
				t.Errorf("Verify with public key failed: %v", err)
			}

			// Verify with wrong key
			wrongKey, _ := ecdsa.GenerateKey(tt.curve, rand.Reader)
			err = method.Verify(signingString, signature, wrongKey)
			if err == nil {
				t.Error("Expected error for wrong key, got nil")
			}

			// SignTo success: the encoded signature verifies, and a too-small
			// destination errors (former TestECDSASignTo, folded in).
			dst := make([]byte, 256)
			n, err := method.SignTo(dst, signingString, privateKey)
			if err != nil {
				t.Fatalf("SignTo failed: %v", err)
			}
			if n == 0 {
				t.Error("SignTo wrote 0 bytes")
			}
			if err := method.Verify(signingString, string(dst[:n]), &privateKey.PublicKey); err != nil {
				t.Errorf("Verify failed for SignTo output: %v", err)
			}
			if _, err := method.SignTo(make([]byte, 1), signingString, privateKey); err == nil {
				t.Error("Expected error for small buffer")
			}

			// Verify with invalid signature length
			err = method.Verify(signingString, "YWJj", privateKey) // "abc" in base64
			if err == nil {
				t.Error("Expected error for invalid signature length, got nil")
			}
		})
	}
}

func TestECDSAInvalidKeyType(t *testing.T) {
	method, err := GetInternalSigningMethod("ES256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}

	signingString := "test.data"

	// Test Sign with non-ECDSA key
	_, err = method.Sign(signingString, "string-key")
	if err == nil {
		t.Error("Expected error for non-ECDSA key in Sign, got nil")
	}
	if !strings.Contains(err.Error(), "invalid key type") {
		t.Errorf("Expected 'invalid key type' in error, got: %v", err)
	}

	// Test Verify with non-ECDSA key
	err = method.Verify(signingString, "signature", "string-key")
	if err == nil {
		t.Error("Expected error for non-ECDSA key in Verify, got nil")
	}
	if !strings.Contains(err.Error(), "invalid key type") {
		t.Errorf("Expected 'invalid key type' in error, got: %v", err)
	}

	// Test Verify with invalid base64 signature
	err = method.Verify(signingString, "!!!invalid-base64!!!", &ecdsa.PublicKey{})
	if err == nil {
		t.Error("Expected error for invalid base64 signature, got nil")
	}

	// Degenerate keys must be rejected, not panic: an empty key struct has a
	// nil curve that would otherwise dereference nil inside crypto/ecdsa —
	// immediately when signing, and during Verify once a correctly-sized,
	// non-zero signature passes the length check ("_"×86 is raw-base64 for
	// 64×0xFF bytes).
	_, err = method.Sign(signingString, &ecdsa.PrivateKey{})
	if err == nil {
		t.Error("Expected error for empty ECDSA signing key, got nil")
	}
	err = method.Verify(signingString, strings.Repeat("_", 86), &ecdsa.PublicKey{})
	if err == nil {
		t.Error("Expected error for empty ECDSA public key, got nil")
	}

	// Typed-nil keys.
	_, err = method.Sign(signingString, (*ecdsa.PrivateKey)(nil))
	if err == nil {
		t.Error("Expected error for typed-nil ECDSA signing key, got nil")
	}
	err = method.Verify(signingString, "c2ln", (*ecdsa.PrivateKey)(nil))
	if err == nil {
		t.Error("Expected error for typed-nil ECDSA private key in Verify, got nil")
	}
	err = method.Verify(signingString, "c2ln", (*ecdsa.PublicKey)(nil))
	if err == nil {
		t.Error("Expected error for typed-nil ECDSA public key in Verify, got nil")
	}

	// Signature beyond the 132-byte decode buffer bound; a valid-curve key
	// lets the guard sequence reach the size check.
	err = method.Verify(signingString, strings.Repeat("A", 200), &ecdsa.PublicKey{Curve: elliptic.P256()})
	if err == nil {
		t.Error("Expected error for oversized ECDSA signature, got nil")
	}
}

func TestECDSASignatureLength(t *testing.T) {
	method, err := GetInternalSigningMethod("ES256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate ECDSA key: %v", err)
	}

	// Create a valid signature first
	signingString := "test.data"
	validSig, err := method.Sign(signingString, privateKey)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// Create a signature with wrong length (decode, truncate, re-encode)
	sigBytes, _ := base64.RawURLEncoding.DecodeString(validSig)
	wrongLenSig := base64.RawURLEncoding.EncodeToString(sigBytes[:10]) // Too short

	err = method.Verify(signingString, wrongLenSig, privateKey)
	if err == nil {
		t.Error("Expected error for wrong signature length, got nil")
	}
}
