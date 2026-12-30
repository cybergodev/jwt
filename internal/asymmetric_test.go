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

// Asymmetric signing tests: RSA (PKCS#1 v1.5),
// RSA-PSS and ECDSA sign and verify round trips (Sign plus SignTo and buffer boundaries),
// and the shared invalid-key-type rejection skeleton with each family's boundary cases.

// TestRSASignAndVerify covers both RSA families (PKCS#1 v1.5 and PSS) in one table;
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

	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		t.Run(alg, func(t *testing.T) {
			method := mustInternalMethod(t, alg)
			if method.Alg() != alg {
				t.Errorf("Alg() = %q, want %q", method.Alg(), alg)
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

			// SignTo success: the encoded signature verifies, and a too-small destination errors.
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

			method := mustInternalMethod(t, tt.alg)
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

			// SignTo success: the encoded signature verifies,
			// and a too-small destination errors.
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

			// Signature-length boundaries: a valid base64 of the wrong length ("abc"),
			// and a truncated re-encode of a real signature (both fail the r/s length check).
			err = method.Verify(signingString, "YWJj", privateKey)
			if err == nil {
				t.Error("Expected error for invalid signature length, got nil")
			}
			sigBytes, err := base64.RawURLEncoding.DecodeString(signature)
			if err != nil {
				t.Fatalf("DecodeString(signature): %v", err)
			}
			truncated := base64.RawURLEncoding.EncodeToString(sigBytes[:10])
			if err := method.Verify(signingString, truncated, privateKey); err == nil {
				t.Error("Expected error for truncated signature, got nil")
			}
		})
	}
}

// TestAsymmetricInvalidKeys covers the shared invalid-key skeleton —
// Sign and Verify with a non-family key ("invalid key type"), invalid base64 signatures,
// typed-nil keys — plus each family's boundary rejections: RSA's nil-modulus key,
// ECDSA's nil-curve key (which would dereference nil inside crypto/ecdsa) and its oversized-signature decode bound.
func TestAsymmetricInvalidKeys(t *testing.T) {
	signingString := "test.data"

	// Shared skeleton:
	// wrong key types and invalid base64 must be rejected with the family-agnostic message.
	for _, alg := range []string{"RS256", "PS256", "ES256"} {
		t.Run(alg, func(t *testing.T) {
			method := mustInternalMethod(t, alg)

			_, err := method.Sign(signingString, "string-key")
			if err == nil {
				t.Error("Expected error for non-family key in Sign, got nil")
			}
			if !strings.Contains(err.Error(), "invalid key type") {
				t.Errorf("Expected 'invalid key type' in error, got: %v", err)
			}

			err = method.Verify(signingString, "signature", "string-key")
			if err == nil {
				t.Error("Expected error for non-family key in Verify, got nil")
			}
			if !strings.Contains(err.Error(), "invalid key type") {
				t.Errorf("Expected 'invalid key type' in error, got: %v", err)
			}

			err = method.Verify(signingString, "!!!invalid-base64!!!", "string-key")
			if err == nil {
				t.Error("Expected error for invalid base64 signature, got nil")
			}
		})
	}

	t.Run("RSA boundary keys", func(t *testing.T) {
		method := mustInternalMethod(t, "RS256")

		// Typed-nil keys (resolveRSAVerifyKey's nil guards).
		if err := method.Verify(signingString, "signature", (*rsa.PublicKey)(nil)); err == nil {
			t.Error("Expected error for nil public key in Verify, got nil")
		}
		if err := method.Verify(signingString, "signature", (*rsa.PrivateKey)(nil)); err == nil {
			t.Error("Expected error for nil private key in Verify, got nil")
		}

		// A type-correct but empty signing key has a nil modulus;
		// reject before Size()/BitLen() would dereference nil.
		if _, err := method.Sign(signingString, &rsa.PrivateKey{}); err == nil {
			t.Error("Expected error for nil-modulus signing key, got nil")
		}
	})

	t.Run("ECDSA boundary keys", func(t *testing.T) {
		method := mustInternalMethod(t, "ES256")

		// Degenerate keys must be rejected, not panic:
		// an empty key struct has a nil curve that would otherwise dereference nil inside crypto/ecdsa —
		// immediately when signing, and during Verify once a correctly-sized,
		// non-zero signature passes the length check ("_"×86 is raw-base64 for 64×0xFF bytes).
		if _, err := method.Sign(signingString, &ecdsa.PrivateKey{}); err == nil {
			t.Error("Expected error for empty ECDSA signing key, got nil")
		}
		if err := method.Verify(signingString, strings.Repeat("_", 86), &ecdsa.PublicKey{}); err == nil {
			t.Error("Expected error for empty ECDSA public key, got nil")
		}

		// Typed-nil keys.
		if _, err := method.Sign(signingString, (*ecdsa.PrivateKey)(nil)); err == nil {
			t.Error("Expected error for typed-nil ECDSA signing key, got nil")
		}
		if err := method.Verify(signingString, "c2ln", (*ecdsa.PrivateKey)(nil)); err == nil {
			t.Error("Expected error for typed-nil ECDSA private key in Verify, got nil")
		}
		if err := method.Verify(signingString, "c2ln", (*ecdsa.PublicKey)(nil)); err == nil {
			t.Error("Expected error for typed-nil ECDSA public key in Verify, got nil")
		}

		// Signature beyond the 132-byte decode buffer bound;
		// a valid-curve key lets the guard sequence reach the size check.
		err := method.Verify(signingString, strings.Repeat("A", 200), &ecdsa.PublicKey{Curve: elliptic.P256()})
		if err == nil {
			t.Error("Expected error for oversized ECDSA signature, got nil")
		}
	})
}
