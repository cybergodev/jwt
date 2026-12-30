package internal

import (
	"crypto"
	"crypto/hmac"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"sync"
)

type hmacSigningMethod struct {
	Name     string
	HashFunc crypto.Hash
	pool     sync.Pool
}

// dotBytes is the signing string separator, written as its own one-byte hash.Write.
var dotBytes = []byte{'.'}

// hashOutputSize is the largest hash digest produced by any supported algorithm (SHA-512 = 64 bytes,
// used by HS512/RS512/PS512/ES512).
// It sizes the reusable Sum output buffer stored on each pooled hasher.
const hashOutputSize = 64

// hasherBuf wraps a plain hash.Hash (used by the RSA/ECDSA paths) with a reusable Sum output buffer.
// Co-locating sum with the pooled hasher avoids the per-call [64]byte stack escape that hasher.Sum would otherwise incur —
// Sum is an interface method, so the compiler conservatively escapes its append argument;
// a heap-resident buffer (the pooled entry) is not re-allocated.
type hasherBuf struct {
	hash.Hash
	sum [hashOutputSize]byte
}

// beginHash borrows a pooled hasher, feeds it signingString,
// and returns the hasher together with the digest. The digest aliases the pooled sum buffer,
// so the caller MUST keep the hasher out of the pool (typically via `defer pool.Put(hb)`) until it is done reading the digest —
// returning it earlier would let another goroutine mutate the aliased bytes.
// Shared by the RSA (PKCS#1 v1.5 / PSS) and ECDSA method families so the pooled-hash sequence cannot drift between them.
func beginHash(pool *sync.Pool, signingString string) (*hasherBuf, []byte) {
	hb := pool.Get().(*hasherBuf)
	hb.Reset()
	// hash.Hash.Write never returns an error (stdlib contract); the bare call is deliberate.
	hb.Write(stringToBytes(signingString))
	return hb, hb.Sum(hb.sum[:0])
}

// hasherEntry wraps a pooled HMAC hasher with its associated key (for identity verification on retrieval) and a reusable Sum output buffer.
//
// sum is heap-resident because the entry is pooled.
// Passing sum[:0] to hasher.Sum therefore avoids the per-call [64]byte stack escape that a local `var buf [64]byte` incurs —
// Sum is an interface method, so the compiler conservatively escapes its append argument.
// Co-locating the scratch buffer with the pooled hasher removes one allocation from every sign and verify.
type hasherEntry struct {
	key    []byte
	hasher hash.Hash
	sum    [hashOutputSize]byte
}

// getHasher returns a pooled hasherEntry keyed by key. On a key match the entry is reused as-is;
// on a mismatch or pool miss the entry is (re)built in place,
// so the returned entry always carries hasher/key consistent with key.
// Callers must return the entry via putHasher.
func (h *hmacSigningMethod) getHasher(key []byte) *hasherEntry {
	if v := h.pool.Get(); v != nil {
		entry := v.(*hasherEntry)
		if len(entry.key) == len(key) && subtle.ConstantTimeCompare(entry.key, key) == 1 {
			return entry
		}
		// Key changed: reuse the entry struct for the new hasher + key copy.
		// The old hasher is simply dropped unreferenced;
		// ZeroBytes scrubs only the retained key copy (the hmac key pads live inside the discarded hasher and are released with it).
		ZeroBytes(entry.key)
		keyCopy := make([]byte, len(key))
		copy(keyCopy, key)
		entry.key = keyCopy
		entry.hasher = hmac.New(h.HashFunc.New, key)
		return entry
	}
	// Pool miss (cold): allocate the entry once; it is reused on every subsequent call.
	entry := &hasherEntry{}
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	entry.key = keyCopy
	entry.hasher = hmac.New(h.HashFunc.New, key)
	return entry
}

// putHasher returns a hasher entry to the pool.
// getHasher keeps the entry's hasher/key fields in sync, so there is nothing to repair here.
func (h *hmacSigningMethod) putHasher(entry *hasherEntry) {
	h.pool.Put(entry)
}

// Verify checks an HMAC base64url signature against the key.
// The parse pipeline verifies via verifyParts (multi-part writes, no pooled signing-string copy);
// this single-string form serves the Method interface's generic callers.
func (h *hmacSigningMethod) Verify(signingString string, signature string, key any) error {
	keyBytes, ok := key.([]byte)
	if !ok {
		return errors.New("invalid key type: HMAC requires []byte key")
	}

	if !h.HashFunc.Available() {
		return fmt.Errorf("hash function %v not available", h.HashFunc)
	}

	// Stack-allocated decode buffer for signature (max HMAC sig: 64 bytes for SHA512)
	var sigBuf [64]byte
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

	if len(sigBytes) != h.HashFunc.Size() {
		return errors.New("signature verification failed")
	}

	e := h.getHasher(keyBytes)
	defer h.putHasher(e)
	e.hasher.Reset()
	e.hasher.Write(stringToBytes(signingString))

	// e.sum is heap-resident (pooled entry), so Sum does not escape a stack buffer.
	if !hmac.Equal(sigBytes, e.hasher.Sum(e.sum[:0])) {
		return errors.New("signature verification failed")
	}

	return nil
}

// verifyParts is the multi-part variant of verify for the parse pipeline:
// the signing string "part1.part2" is fed to the hasher as three Writes instead of being
// copied into a pooled contiguous buffer first (HMAC over concatenation equals HMAC over
// sequential writes, and sha256 buffers partial blocks internally, so the digest is
// bit-identical). The parse path never needs the signing string as a contiguous string —
// only the token's OUTPUT does — so the copy and the pool round-trip are pure overhead here.
func (h *hmacSigningMethod) verifyParts(part1, part2, signature string, key []byte) error {
	if !h.HashFunc.Available() {
		return fmt.Errorf("hash function %v not available", h.HashFunc)
	}

	// Stack-allocated decode buffer for signature (max HMAC sig: 64 bytes for SHA512);
	// duplicated from verify deliberately — passing the buffer to a shared helper would
	// defeat escape analysis and heap-allocate it on every verification.
	var sigBuf [64]byte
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

	if len(sigBytes) != h.HashFunc.Size() {
		return errors.New("signature verification failed")
	}

	e := h.getHasher(key)
	defer h.putHasher(e)
	e.hasher.Reset()
	e.hasher.Write(stringToBytes(part1))
	e.hasher.Write(dotBytes)
	e.hasher.Write(stringToBytes(part2))

	if !hmac.Equal(sigBytes, e.hasher.Sum(e.sum[:0])) {
		return errors.New("signature verification failed")
	}

	return nil
}

// Sign is SignTo with a stack-allocated buffer sized for the largest digest (SHA-512).
func (h *hmacSigningMethod) Sign(signingString string, key any) (string, error) {
	var buf [86]byte // max HS512: 64 bytes → 86 base64 chars
	n, err := h.SignTo(buf[:], signingString, key)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// Alg returns the JOSE alg identifier (e.g. "HS256").
func (h *hmacSigningMethod) Alg() string {
	return h.Name
}

// SignTo signs signingString and writes the base64url MAC into dst.
func (h *hmacSigningMethod) SignTo(dst []byte, signingString string, key any) (int, error) {
	keyBytes, ok := key.([]byte)
	if !ok {
		return 0, errors.New("invalid key type: HMAC requires []byte key")
	}
	return h.signTo(dst, signingString, keyBytes)
}

// SignToHMAC is a type-specialized variant of SignTo that accepts []byte directly,
// avoiding the interface boxing overhead that causes key escape.
func (h *hmacSigningMethod) SignToHMAC(dst []byte, signingString string, key []byte) (int, error) {
	return h.signTo(dst, signingString, key)
}

// signTo holds the shared signing body (see verify for the []byte-key rationale).
func (h *hmacSigningMethod) signTo(dst []byte, signingString string, key []byte) (int, error) {
	if !h.HashFunc.Available() {
		return 0, fmt.Errorf("hash function %v not available", h.HashFunc)
	}

	e := h.getHasher(key)
	defer h.putHasher(e)
	e.hasher.Reset()
	e.hasher.Write(stringToBytes(signingString))

	hashed := e.hasher.Sum(e.sum[:0])

	return encodeSignature(dst, hashed)
}

var (
	hmacHS256 = &hmacSigningMethod{"HS256", crypto.SHA256, sync.Pool{}}
	hmacHS384 = &hmacSigningMethod{"HS384", crypto.SHA384, sync.Pool{}}
	hmacHS512 = &hmacSigningMethod{"HS512", crypto.SHA512, sync.Pool{}}
)

// ClearHMACCaches drains all HMAC hasher pools,
// allowing GC to reclaim hasher objects that may retain secret key material in their internal state.
func ClearHMACCaches() {
	hmacHS256.drainPool()
	hmacHS384.drainPool()
	hmacHS512.drainPool()
}

// drainPool removes all entries from the pool,
// zeroing each retained key copy and resetting hashers before GC reclaims them.
// Reset does not wipe the key pads inside the hmac state; dropping the entry releases that memory.
func (h *hmacSigningMethod) drainPool() {
	for {
		v := h.pool.Get()
		if v == nil {
			return
		}
		entry := v.(*hasherEntry)
		ZeroBytes(entry.key)
		entry.hasher.Reset()
	}
}
