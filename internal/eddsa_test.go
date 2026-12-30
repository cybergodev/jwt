package internal

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// EdDSA (Ed25519) signing method tests: sign/verify round trips (public- and private-key
// verification), wrong-key and malformed-signature rejection, and the boundary keys —
// typed nils and wrong-length key slices (ed25519.PrivateKey/PublicKey are []byte aliases,
// so a wrong-length value passes the type check but must never reach the stdlib).

func TestEdDSASignAndVerify(t *testing.T) {
	signingString := "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0"

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key: %v", err)
	}
	wrongPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("Failed to generate wrong Ed25519 key: %v", err)
	}

	method := mustInternalMethod(t, "EdDSA")
	if method.Alg() != "EdDSA" {
		t.Errorf("Alg() = %q, want EdDSA", method.Alg())
	}

	signature, err := method.Sign(signingString, &priv)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if len(signature) != 86 { // 64-byte Ed25519 signature → 86 base64url chars
		t.Errorf("signature length = %d, want 86", len(signature))
	}

	// Verify with the public key and with the private key (public half extracted).
	if err := method.Verify(signingString, signature, &pub); err != nil {
		t.Errorf("Verify with public key failed: %v", err)
	}
	if err := method.Verify(signingString, signature, &priv); err != nil {
		t.Errorf("Verify with private key failed: %v", err)
	}

	// Deterministic signing: Ed25519 pure is deterministic, so re-signing reproduces the signature.
	repeated, err := method.Sign(signingString, &priv)
	if err != nil {
		t.Fatalf("repeated Sign failed: %v", err)
	}
	if repeated != signature {
		t.Error("Ed25519 signing must be deterministic")
	}

	// Wrong key, tampered signing string, invalid base64, wrong-length and oversized signatures.
	if err := method.Verify(signingString, signature, &wrongPub); err == nil {
		t.Error("Expected error for wrong key, got nil")
	}
	if err := method.Verify(signingString+"x", signature, &pub); err == nil {
		t.Error("Expected error for tampered signing string, got nil")
	}
	if err := method.Verify(signingString, "!!!invalid-base64!!!", &pub); err == nil {
		t.Error("Expected error for invalid base64 signature, got nil")
	}
	if err := method.Verify(signingString, "YWJj", &pub); err == nil {
		t.Error("Expected error for wrong-length signature, got nil")
	}
	if err := method.Verify(signingString, strings.Repeat("_", 86), &pub); err == nil {
		t.Error("Expected error for wrong-value 64-byte signature, got nil")
	}
	if err := method.Verify(signingString, strings.Repeat("A", 200), &pub); err == nil {
		t.Error("Expected error for oversized signature, got nil")
	}

	// SignTo success and too-small destination.
	dst := make([]byte, 128)
	n, err := method.SignTo(dst, signingString, &priv)
	if err != nil {
		t.Fatalf("SignTo failed: %v", err)
	}
	if n != 86 {
		t.Errorf("SignTo wrote %d bytes, want 86", n)
	}
	if err := method.Verify(signingString, string(dst[:n]), &pub); err != nil {
		t.Errorf("Verify failed for SignTo output: %v", err)
	}
	if _, err := method.SignTo(make([]byte, 1), signingString, &priv); err == nil {
		t.Error("Expected error for small SignTo buffer, got nil")
	}
}

// TestEdDSAInvalidKeys covers the non-family key message and the boundary keys:
// typed nils, and type-correct but wrong-length key slices (which would panic inside
// the stdlib rather than return an error if passed through).
func TestEdDSAInvalidKeys(t *testing.T) {
	signingString := "test.data"
	method := mustInternalMethod(t, "EdDSA")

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

	// Typed-nil keys.
	if _, err := method.Sign(signingString, (*ed25519.PrivateKey)(nil)); err == nil {
		t.Error("Expected error for typed-nil signing key, got nil")
	}
	if err := method.Verify(signingString, "c2ln", (*ed25519.PrivateKey)(nil)); err == nil {
		t.Error("Expected error for typed-nil private key in Verify, got nil")
	}
	if err := method.Verify(signingString, "c2ln", (*ed25519.PublicKey)(nil)); err == nil {
		t.Error("Expected error for typed-nil public key in Verify, got nil")
	}

	// Type-correct but wrong-length keys: ed25519.PrivateKey is a []byte alias,
	// so these pass the type check and must be rejected before stdlib crypto runs.
	if _, err := method.Sign(signingString, &ed25519.PrivateKey{}); err == nil {
		t.Error("Expected error for zero-length private key, got nil")
	}
	short := ed25519.PrivateKey(make([]byte, 32))
	if _, err := method.Sign(signingString, &short); err == nil {
		t.Error("Expected error for 32-byte private key, got nil")
	}
	shortPub := ed25519.PublicKey(make([]byte, 16))
	if err := method.Verify(signingString, "c2ln", &shortPub); err == nil {
		t.Error("Expected error for 16-byte public key, got nil")
	}
	zeroPub := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	if err := method.Verify(signingString, "c2ln", &zeroPub); err == nil {
		t.Error("Expected error for zeroed public key, got nil")
	}
}
