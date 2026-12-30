package internal

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
)

// eddsaSigningMethod implements EdDSA (Ed25519) per RFC 8032 pure signing —
// the only variant the JOSE "EdDSA" alg identifier is defined for (RFC 8037 §3.1).
// Unlike the digest-based families, Ed25519 consumes the raw signing string (no pre-hashing)
// and signs deterministically, so no randomness and no hasher pooling are involved.
type eddsaSigningMethod struct {
	Name string
}

// eddsaSigSize is the fixed Ed25519 signature length (RFC 8032: 64 bytes → 86 base64url chars).
const eddsaSigSize = 64

// eddsaMethod is the single registered EdDSA method (alg "EdDSA").
var eddsaMethod = &eddsaSigningMethod{"EdDSA"}

// Alg returns the JOSE alg identifier ("EdDSA").
func (e *eddsaSigningMethod) Alg() string {
	return e.Name
}

// ed25519PrivateKey validates key as a usable *ed25519.PrivateKey:
// correct pointer type, non-nil, and the fixed 64-byte encoding ed25519 operations assume
// (ed25519.PrivateKey is a []byte alias, so a caller can construct a wrong-length one;
// the stdlib's Sign panics on it, so it is rejected here before any crypto runs).
func ed25519PrivateKey(key any) (*ed25519.PrivateKey, error) {
	priv, ok := key.(*ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("invalid key type: EdDSA signing requires *ed25519.PrivateKey, got %T", key)
	}
	if priv == nil {
		return nil, fmt.Errorf("EdDSA key cannot be nil")
	}
	if len(*priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("EdDSA private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(*priv))
	}
	return priv, nil
}

// ed25519PublicKey validates key as a usable verification key:
// *ed25519.PublicKey (32 bytes) or *ed25519.PrivateKey (whose public half is used,
// mirroring the ECDSA verifier's acceptance of a private key).
func ed25519PublicKey(key any) (ed25519.PublicKey, error) {
	if pub, ok := key.(*ed25519.PublicKey); ok {
		if pub == nil {
			return nil, fmt.Errorf("EdDSA key cannot be nil")
		}
		if len(*pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("EdDSA public key must be %d bytes, got %d", ed25519.PublicKeySize, len(*pub))
		}
		return *pub, nil
	}
	if _, isPriv := key.(*ed25519.PrivateKey); !isPriv {
		return nil, fmt.Errorf("invalid key type: EdDSA verification requires *ed25519.PublicKey or *ed25519.PrivateKey, got %T", key)
	}
	priv, err := ed25519PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return priv.Public().(ed25519.PublicKey), nil
}

// SignTo signs signingString (deterministically) and writes the fixed-width base64url signature into dst.
func (e *eddsaSigningMethod) SignTo(dst []byte, signingString string, key any) (int, error) {
	priv, err := ed25519PrivateKey(key)
	if err != nil {
		return 0, err
	}
	// Hash(0) argument (implicit zero value): RFC 8037 §3.1 pure Ed25519 — the message is not pre-hashed.
	sig := ed25519.Sign(*priv, stringToBytes(signingString))
	return encodeSignature(dst, sig)
}

// Sign is SignTo with a stack-allocated buffer sized for the fixed Ed25519 signature.
func (e *eddsaSigningMethod) Sign(signingString string, key any) (string, error) {
	var buf [86]byte // 64 bytes → 86 base64url chars
	n, err := e.SignTo(buf[:], signingString, key)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// Verify checks an Ed25519 base64url signature.
func (e *eddsaSigningMethod) Verify(signingString string, signature string, key any) error {
	pub, err := ed25519PublicKey(key)
	if err != nil {
		return err
	}

	// Stack-allocated decode buffer: the signature length is fixed at 64 bytes.
	var sigBuf [eddsaSigSize]byte
	decodedLen := base64.RawURLEncoding.DecodedLen(len(signature))
	if decodedLen > len(sigBuf) {
		return errors.New("signature verification failed")
	}
	sigBytes := sigBuf[:decodedLen]
	n, err := base64.RawURLEncoding.Decode(sigBytes, stringToBytes(signature))
	if err != nil {
		return fmt.Errorf("failed to decode signature: %w", err)
	}
	sigBytes = sigBytes[:n]

	if len(sigBytes) != eddsaSigSize {
		return errors.New("signature verification failed")
	}
	if !ed25519.Verify(pub, stringToBytes(signingString), sigBytes) {
		return errors.New("signature verification failed")
	}
	return nil
}

// Compile-time interface check.
var _ Method = (*eddsaSigningMethod)(nil)
