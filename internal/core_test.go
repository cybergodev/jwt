package internal

import (
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
)

// Core signing-pipeline tests: the method registry, SignToken and
// SignTokenHMAC round trips plus error branches, token ID generation,
// signature reserve arithmetic, and key-strength analysis via IsWeakKey.

func TestGetInternalSigningMethod(t *testing.T) {
	tests := []struct {
		alg     string
		wantErr bool
	}{
		// HMAC methods
		{"HS256", false},
		{"HS384", false},
		{"HS512", false},
		// RSA methods
		{"RS256", false},
		{"RS384", false},
		{"RS512", false},
		// ECDSA methods
		{"ES256", false},
		{"ES384", false},
		{"ES512", false},
		// RSA-PSS methods
		{"PS256", false},
		{"PS384", false},
		{"PS512", false},
		// Invalid/unsupported methods
		{"", true},
		{"none", true},
		{"invalid", true},
	}

	for _, tt := range tests {
		t.Run(tt.alg, func(t *testing.T) {
			method, err := GetInternalSigningMethod(tt.alg)
			if (err != nil) != tt.wantErr {
				t.Errorf("GetInternalSigningMethod(%q) error = %v, wantErr %v", tt.alg, err, tt.wantErr)
			}
			if !tt.wantErr && method == nil {
				t.Error("Expected method, got nil")
			}
			if tt.wantErr && method != nil {
				t.Error("Expected nil method for error case")
			}
		})
	}
}

// TestSignTokenRoundTrip signs via SignToken and parses the result back with
// ParseWithClaimsHMAC, verifying the payload survives the pooled-buffer
// encode/sign/decode round trip (not just the three-part shape).
func TestSignTokenRoundTrip(t *testing.T) {
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	claims := map[string]any{
		"sub": "user123",
		"exp": 1234567890,
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	tokenString, err := SignToken("HS256", claims, method, key)
	if err != nil {
		t.Fatalf("SignToken failed: %v", err)
	}
	if tokenString == "" {
		t.Error("SignToken returned empty string")
	}
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		t.Errorf("Expected 3 parts, got %d", len(parts))
	}

	// Round trip: the signed token must parse, verify, and carry the payload.
	var decoded map[string]any
	core, err := ParseWithClaimsHMAC(tokenString, &decoded, key, "HS256")
	if err != nil {
		t.Fatalf("ParseWithClaimsHMAC failed: %v", err)
	}
	defer ReleaseCore(core)
	if !core.Valid {
		t.Error("Parsed token should be valid")
	}
	if decoded["sub"] != "user123" {
		t.Errorf("sub = %v, want user123", decoded["sub"])
	}
	if n, ok := decoded["exp"].(float64); !ok || int64(n) != 1234567890 {
		t.Errorf("exp = %v, want 1234567890", decoded["exp"])
	}
}

// TestSignTokenHMACRoundTrip covers the type-specialized HMAC entry point
// SignTokenHMAC, which the SignToken tests never reach: it must produce a
// token that parses and verifies, and must reject a non-HMAC method.
func TestSignTokenHMACRoundTrip(t *testing.T) {
	hm, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	claims := map[string]any{"sub": "hmac-user", "exp": 1234567890}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	tokenString, err := SignTokenHMAC("HS256", claims, hm, key)
	if err != nil {
		t.Fatalf("SignTokenHMAC failed: %v", err)
	}

	var decoded map[string]any
	core, err := ParseWithClaimsHMAC(tokenString, &decoded, key, "HS256")
	if err != nil {
		t.Fatalf("ParseWithClaimsHMAC failed: %v", err)
	}
	defer ReleaseCore(core)
	if !core.Valid {
		t.Error("SignTokenHMAC output should verify")
	}
	if decoded["sub"] != "hmac-user" {
		t.Errorf("sub = %v, want hmac-user", decoded["sub"])
	}

	// The non-HMAC-method guard: passing an RSA method must error, not panic
	// or mis-sign.
	rsaMethod, err := GetInternalSigningMethod("RS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod(RS256) failed: %v", err)
	}
	if _, err := SignTokenHMAC("HS256", claims, rsaMethod, key); err == nil {
		t.Error("SignTokenHMAC with non-HMAC method should fail")
	}
}

// brokenAppender implements JSONAppender with an always-failing AppendJSON,
// driving beginSigning's fast-path marshal-error branch.
type brokenAppender struct{}

func (brokenAppender) AppendJSON([]byte) ([]byte, error) {
	return nil, errors.New("appender failure")
}

// TestSignTokenErrors covers the error branches of beginSigning shared by
// SignToken and SignTokenHMAC: unknown algorithm, unencodable claims (slow
// Encode path), and a failing JSONAppender (fast path).
func TestSignTokenErrors(t *testing.T) {
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	tests := []struct {
		name   string
		alg    string
		claims any
	}{
		{"unknown algorithm", "XYZ999", map[string]any{"sub": "u"}},
		{"unencodable claims (channel)", "HS256", map[string]any{"bad": make(chan int)}},
		{"failing JSONAppender", "HS256", brokenAppender{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := SignToken(tt.alg, tt.claims, method, key); err == nil {
				t.Error("SignToken should fail")
			}
			if _, err := SignTokenHMAC(tt.alg, tt.claims, method, key); err == nil {
				t.Error("SignTokenHMAC should fail")
			}
		})
	}

	// The SignTo failure path: valid header, encodable claims, but a key the
	// method rejects — the error must be wrapped ("failed to sign token").
	rsaMethod, err := GetInternalSigningMethod("RS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod(RS256) failed: %v", err)
	}
	if _, err := SignToken("RS256", map[string]any{"sub": "u"}, rsaMethod, "string-key"); err == nil {
		t.Error("SignToken with a rejected signing key should fail")
	}
}

// TestReleaseEncoderBufDropsOversized pins the encoder-path pool guard
// (putEncoderBuf): a payload that grows the pooled bytes.Buffer past 4096
// bytes must be dropped rather than pooled, so one large custom-claims token
// cannot pin its size in every pooled slot until GC. The small-payload
// positive control proves the pool still recycles normal buffers.
func TestReleaseEncoderBufDropsOversized(t *testing.T) {
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	sign := func(field string) {
		// map claims take the slow Encode path (no JSONAppender), which is the
		// only consumer of encoderBufPool.
		claims := map[string]any{field: strings.Repeat("x", 8192)}
		if _, err := SignToken("HS256", claims, method, key); err != nil {
			t.Fatalf("SignToken: %v", err)
		}
	}

	// Positive control: a small payload's buffer stays in the pool at its
	// original capacity.
	if _, err := SignToken("HS256", map[string]any{"sub": "u"}, method, key); err != nil {
		t.Fatalf("SignToken (small): %v", err)
	}
	eb := encoderBufPool.Get().(*encoderBuf)
	if got := eb.buf.Cap(); got > 4096 {
		t.Fatalf("small payload: pooled encoder buffer cap = %d, want <= 4096", got)
	}
	putEncoderBuf(eb) // hand back for the next stage to reuse

	// An oversized payload must not re-enter the pool: the next Get serves a
	// fresh New-sized buffer, not the grown one.
	sign("big")
	eb = encoderBufPool.Get().(*encoderBuf)
	if got := eb.buf.Cap(); got > 4096 {
		t.Fatalf("oversized payload: pooled encoder buffer cap = %d, want <= 4096 (buffer was not dropped)", got)
	}
	putEncoderBuf(eb)
}

// TestBeginSigningErrorDropsEncoderBuf covers the putEncoderBuf guard on the
// beginSigning error path: the unencodable claims error must not leave a
// grown buffer in the pool (a partial Encode could have expanded it).
func TestBeginSigningErrorDropsEncoderBuf(t *testing.T) {
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	claims := map[string]any{
		"big":  strings.Repeat("x", 8192),
		"chan": make(chan int), // unencodable: forces the Encode error branch
	}
	if _, err := SignToken("HS256", claims, method, key); err == nil {
		t.Fatal("SignToken with unencodable claims should fail")
	}

	eb := encoderBufPool.Get().(*encoderBuf)
	if got := eb.buf.Cap(); got > 4096 {
		t.Fatalf("error path: pooled encoder buffer cap = %d, want <= 4096", got)
	}
	putEncoderBuf(eb)
}

// fastAppenderClaims mimics the root Claims fast path: AppendJSON writes the
// claims JSON directly into dst, exercising beginSigning's JSONAppender branch.
type fastAppenderClaims struct{}

func (fastAppenderClaims) AppendJSON(dst []byte) ([]byte, error) {
	return append(dst, `{"user_id":"fast-path-user","exp":1750000000}`...), nil
}

// TestSignTokenJSONAppenderRoundTrip covers beginSigning's JSONAppender fast
// path and release's putClaimsBuf branch — the path the real signing pipeline
// uses, which the map-based round-trip tests never reach.
func TestSignTokenJSONAppenderRoundTrip(t *testing.T) {
	hm, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	tokenString, err := SignToken("HS256", fastAppenderClaims{}, hm, key)
	if err != nil {
		t.Fatalf("SignToken(fast path) failed: %v", err)
	}

	var decoded map[string]any
	core, err := ParseWithClaimsHMAC(tokenString, &decoded, key, "HS256")
	if err != nil {
		t.Fatalf("ParseWithClaimsHMAC failed: %v", err)
	}
	defer ReleaseCore(core)
	if !core.Valid {
		t.Error("fast-path token should verify")
	}
	if decoded["user_id"] != "fast-path-user" {
		t.Errorf("user_id = %v, want fast-path-user", decoded["user_id"])
	}
}

// (TestGenerateTokenID removed: a strict subset of token_test.go's
// TestGenerateTokenIDFormatAndUniqueness — same format/prefix contract at
// 40k samples vs 102, under the race detector.)

// TestPrecomputedHeadersDecode pins every precomputed header entry: each must
// be the exact base64url of {"alg":"<alg>","typ":"JWT"}. A corrupted entry
// would make every token of that algorithm unverifiable; only HS256 was
// exercised through SignToken before.
func TestPrecomputedHeadersDecode(t *testing.T) {
	for alg, encoded := range precomputedHeaders {
		t.Run(alg, func(t *testing.T) {
			raw, err := base64.RawURLEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatalf("precomputed header for %s is not valid base64url: %v", alg, err)
			}
			want := `{"alg":"` + alg + `","typ":"JWT"}`
			if string(raw) != want {
				t.Errorf("precomputed header for %s = %q, want %q", alg, raw, want)
			}
		})
	}
}

// bigAppenderClaims is a JSONAppender whose payload outgrows claimsBufPool's
// 4096-byte drop guard, mirroring TestReleaseEncoderBufDropsOversized for the
// JSONAppender fast path.
type bigAppenderClaims struct{}

func (bigAppenderClaims) AppendJSON(dst []byte) ([]byte, error) {
	dst = append(dst, `{"pad":"`...)
	dst = append(dst, strings.Repeat("x", 8192)...)
	return append(dst, `","sub":"big"}`...), nil
}

// TestPutClaimsBufDropsOversized pins the claims-path pool guard: a payload
// that grows the pooled slice past 4096 bytes must be dropped rather than
// pooled, so one large token cannot pin its size in every pooled slot.
func TestPutClaimsBufDropsOversized(t *testing.T) {
	hm, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	// Positive control: a small AppendJSON payload stays pooled small.
	if _, err := SignToken("HS256", fastAppenderClaims{}, hm, key); err != nil {
		t.Fatalf("SignToken(small): %v", err)
	}
	cb := claimsBufPool.Get().(*[]byte)
	if got := cap(*cb); got > 4096 {
		t.Fatalf("small payload: pooled claims buffer cap = %d, want <= 4096", got)
	}
	putClaimsBuf(cb)

	// The oversized payload must not re-enter the pool.
	if _, err := SignToken("HS256", bigAppenderClaims{}, hm, key); err != nil {
		t.Fatalf("SignToken(big): %v", err)
	}
	cb = claimsBufPool.Get().(*[]byte)
	if got := cap(*cb); got > 4096 {
		t.Fatalf("oversized payload: pooled claims buffer cap = %d, want <= 4096 (buffer was not dropped)", got)
	}
	putClaimsBuf(cb)
}

func TestIsWeakKey(t *testing.T) {
	weakKeys := [][]byte{
		[]byte("password123456789012345678901234"),
		[]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		[]byte("12345678901234567890123456789012"),
		[]byte("qwertyuiopasdfghjklzxcvbnm123456"),
		{}, // empty key
		[]byte("abcdefghijklmnopqrstuvwxyz123456"),   // sequential
		[]byte("ababababababababababababababababab"), // low entropy
		// Two character classes and no weak substring: only the sliding-window
		// sequential check catches the descending run.
		[]byte("ZYXWVUTSRQPONM1"),
		// High enough entropy to pass every earlier gate: only the immediate
		// repetition check catches it.
		[]byte("abc123abc123"),
	}

	for i, key := range weakKeys {
		t.Run(string(rune('A'+i)), func(t *testing.T) {
			if !IsWeakKey(key) {
				t.Errorf("Key should be detected as weak: %s", string(key))
			}
		})
	}

	strongKeys := [][]byte{
		[]byte("Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~jK2#bN5$cM8@xZ7&vB4!"),
		[]byte("aB3$fG7*kL9#pQ2&vX5!zC8@mN4%rT6^wY1+eH0-iJ3~oU7$bD9#gK2&sF5*nM8@"),
		// Boundary: entropy ratio above the threshold (4 unique bytes in 9)
		// with three character classes, no repetition or sequential window —
		// accepted, not weak.
		[]byte("AzAzAz!@#"),
	}

	for i, key := range strongKeys {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			if IsWeakKey(key) {
				t.Errorf("Key should not be detected as weak: %s", string(key))
			}
		})
	}
}

func TestZeroBytes(t *testing.T) {
	data := []byte("sensitive-data-to-zero")

	ZeroBytes(data)

	// Check that data has been zeroed
	allZero := true
	for _, b := range data {
		if b != 0 {
			allZero = false
			break
		}
	}

	if !allZero {
		t.Error("ZeroBytes should zero all bytes")
	}
}

func TestKeyAnalysisEdgeCases(t *testing.T) {
	t.Run("ShortKey", func(t *testing.T) {
		if !hasLowEntropy([]byte("abc")) {
			t.Error("Short keys should be low entropy")
		}
	})

	t.Run("OnlyOneClass", func(t *testing.T) {
		// Only lowercase letters - should be weak (only 1 class)
		if !hasLowEntropy([]byte("abcdefghijklmnopqrstuvwx")) {
			t.Error("Single-class keys should be detected as low entropy")
		}
	})

	t.Run("SequentialWindow", func(t *testing.T) {
		// Key with sequential pattern in a window
		key := []byte("abcdefghRANDOMSTUFF")
		if !hasSequentialPattern(key, 8) {
			t.Error("Should detect sequential pattern in window")
		}
	})

	t.Run("NonSequentialWindow", func(t *testing.T) {
		key := []byte("a1b2c3d4e5f6g7h8")
		if hasSequentialPattern(key, 8) {
			t.Error("Should not detect sequential pattern in random key")
		}
	})

	t.Run("RepeatingPattern", func(t *testing.T) {
		if !hasRepeatingPattern([]byte("abcabcabc"), 3) {
			t.Error("Should detect 'abcabcabc' as repeating")
		}
	})

	t.Run("NonRepeatingPattern", func(t *testing.T) {
		if hasRepeatingPattern([]byte("aB3$fG7*k"), 3) {
			t.Error("Should not detect random string as repeating")
		}
	})

	t.Run("TooShortForRepeating", func(t *testing.T) {
		if hasRepeatingPattern([]byte("abc"), 3) {
			t.Error("Should not detect pattern when key is too short")
		}
	})

	t.Run("IsSequential", func(t *testing.T) {
		if !isSequential([]byte("abcdef")) {
			t.Error("abcdef should be sequential")
		}
		if !isSequential([]byte("fedcba")) {
			t.Error("fedcba should be sequential (descending)")
		}
		if isSequential([]byte("aB3$fG")) {
			t.Error("aB3$fG should not be sequential")
		}
		if isSequential([]byte("a")) {
			t.Error("Single byte should not be sequential")
		}
		// First pair is sequential, then the step diverges — the inner-loop
		// mismatch return.
		if isSequential([]byte("abcx")) {
			t.Error("abcx should not be sequential")
		}
	})

	t.Run("ShorterThanSequentialWindow", func(t *testing.T) {
		if hasSequentialPattern([]byte("abc"), 8) {
			t.Error("Key shorter than the window has no window to check")
		}
	})

	t.Run("IsAllSameCharEmpty", func(t *testing.T) {
		if isAllSameChar(nil) {
			t.Error("Empty key is not 'all same char'")
		}
	})
}

// --- Signature reserve (core.go prepareSigning) ---

// TestSignatureReserveByRSAKeySize guards the boundary fix: RSA signature
// reserves must scale with the modulus, not assume 4096 bits. An 8192-bit
// key needs a 1366-char base64 signature, which exceeds the old fixed 1024
// reserve and made the first Create fail with "signature buffer too small"
// (later calls could succeed or fail depending on pooled buffer history).
func TestSignatureReserveByRSAKeySize(t *testing.T) {
	if got := signatureReserve(nil); got != defaultSigReserve {
		t.Fatalf("signatureReserve(nil) = %d, want %d", got, defaultSigReserve)
	}

	// Synthetic key: only N's bit length matters for Size()/reserve math.
	n := new(big.Int).Lsh(big.NewInt(1), 8191) // 8192-bit modulus
	k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: 65537}}
	got := signatureReserve(k)
	want := base64.RawURLEncoding.EncodedLen(1024) + 16
	if got != want {
		t.Fatalf("signatureReserve(8192-bit RSA) = %d, want %d", got, want)
	}
	if got <= 1024 {
		t.Fatal("8192-bit reserve must exceed the old fixed 1024")
	}
}

// TestPrepareSigningReservesSignatureSpace verifies the pooled buffer is
// grown for the requested reserve so SignTo's destination never comes up
// short on the first (fresh-buffer) call.
func TestPrepareSigningReservesSignatureSpace(t *testing.T) {
	const reserve = 1382 // 8192-bit RSA worst case
	buf := make([]byte, 0, 64)
	bufPtr := &buf

	signingString, sigDst, sigOffset := prepareSigning("h", []byte("c"), bufPtr, reserve)

	if len(sigDst) < reserve {
		t.Fatalf("sigDst len = %d, want >= %d", len(sigDst), reserve)
	}
	if len(signingString) == 0 {
		t.Fatal("signingString must be non-empty")
	}

	// Simulate SignTo writing a full-size signature, then build the token
	// slice exactly as the SignToken entry points do.
	for i := range sigDst[:reserve] {
		sigDst[i] = 'A'
	}
	token := string((*bufPtr)[:sigOffset+reserve])
	if len(token) == 0 {
		t.Fatal("token slice must be non-empty")
	}
}
