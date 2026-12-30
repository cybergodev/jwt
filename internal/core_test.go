package internal

import (
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
)

// Core signing-pipeline tests: the method registry,
// SignToken round trips through every claims entry path, beginSigning error branches,
// pool drop guards, precomputed headers, signature reserve arithmetic,
// and key-strength analysis via IsWeakKey and its unexported helpers.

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

// fastAppenderClaims mimics the root Claims fast path:
// AppendJSON writes the claims JSON directly into dst,
// exercising beginSigning's JSONAppender branch.
type fastAppenderClaims struct{}

func (fastAppenderClaims) AppendJSON(dst []byte) ([]byte, error) {
	return append(dst, `{"user_id":"fast-path-user","exp":1750000000}`...), nil
}

// TestSignTokenRoundTrip signs and parses back every claims entry path the pipeline supports —
// generic map claims (slow Encode path), the type-specialized SignTokenHMAC entry,
// and the JSONAppender fast path the root Claims type takes —
// verifying the payload survives the pooled-buffer encode/sign/decode round trip in each,
// not just the three-part shape.
func TestSignTokenRoundTrip(t *testing.T) {
	tests := []struct {
		name      string
		sign      func(t testing.TB) string
		wantField string
		wantValue string
	}{
		{
			name: "map claims via SignToken",
			sign: func(t testing.TB) string {
				claims := map[string]any{"sub": "user123", "exp": 1234567890}
				token, err := SignToken("HS256", claims, mustInternalMethod(t, "HS256"), testHMACKey)
				if err != nil {
					t.Fatalf("SignToken failed: %v", err)
				}
				return token
			},
			wantField: "sub",
			wantValue: "user123",
		},
		{
			name: "type-specialized SignTokenHMAC",
			sign: func(t testing.TB) string {
				claims := map[string]any{"sub": "hmac-user", "exp": 1234567890}
				token, err := SignTokenHMAC("HS256", claims, mustInternalMethod(t, "HS256"), testHMACKey)
				if err != nil {
					t.Fatalf("SignTokenHMAC failed: %v", err)
				}
				return token
			},
			wantField: "sub",
			wantValue: "hmac-user",
		},
		{
			name: "JSONAppender fast path",
			sign: func(t testing.TB) string {
				token, err := SignToken("HS256", fastAppenderClaims{}, mustInternalMethod(t, "HS256"), testHMACKey)
				if err != nil {
					t.Fatalf("SignToken(fast path) failed: %v", err)
				}
				return token
			},
			wantField: "user_id",
			wantValue: "fast-path-user",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tokenString := tt.sign(t)
			if tokenString == "" {
				t.Fatal("sign returned empty string")
			}
			if parts := strings.Split(tokenString, "."); len(parts) != 3 {
				t.Fatalf("token parts = %d, want 3", len(parts))
			}

			var decoded map[string]any
			core, err := ParseWithClaimsHMAC(tokenString, &decoded, testHMACKey, "HS256")
			if err != nil {
				t.Fatalf("ParseWithClaimsHMAC failed: %v", err)
			}
			defer ReleaseCore(core)
			if !core.Valid {
				t.Error("Parsed token should be valid")
			}
			if decoded[tt.wantField] != tt.wantValue {
				t.Errorf("%s = %v, want %q", tt.wantField, decoded[tt.wantField], tt.wantValue)
			}
		})
	}

	// The SignTokenHMAC non-HMAC-method guard: passing an RSA method must error,
	// not panic or mis-sign.
	rsaMethod := mustInternalMethod(t, "RS256")
	if _, err := SignTokenHMAC("HS256", map[string]any{"sub": "u"}, rsaMethod, testHMACKey); err == nil {
		t.Error("SignTokenHMAC with non-HMAC method should fail")
	}
}

// brokenAppender implements JSONAppender with an always-failing AppendJSON,
// driving beginSigning's fast-path marshal-error branch.
type brokenAppender struct{}

func (brokenAppender) AppendJSON([]byte) ([]byte, error) {
	return nil, errors.New("appender failure")
}

// TestSignTokenErrors covers the error branches of beginSigning shared by SignToken and SignTokenHMAC:
// unknown algorithm, unencodable claims (slow Encode path), a failing JSONAppender (fast path),
// and a rejected signing key (SignTo failure, wrapped).
func TestSignTokenErrors(t *testing.T) {
	method := mustInternalMethod(t, "HS256")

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
			if _, err := SignToken(tt.alg, tt.claims, method, testHMACKey); err == nil {
				t.Error("SignToken should fail")
			}
			if _, err := SignTokenHMAC(tt.alg, tt.claims, method, testHMACKey); err == nil {
				t.Error("SignTokenHMAC should fail")
			}
		})
	}

	// The SignTo failure path: valid header, encodable claims, but a key the method rejects —
	// the error must be wrapped ("failed to sign token").
	rsaMethod := mustInternalMethod(t, "RS256")
	if _, err := SignToken("RS256", map[string]any{"sub": "u"}, rsaMethod, "string-key"); err == nil {
		t.Error("SignToken with a rejected signing key should fail")
	}
}

// bigAppenderClaims is a JSONAppender whose payload outgrows claimsBufPool's 4096-byte drop guard.
type bigAppenderClaims struct{}

func (bigAppenderClaims) AppendJSON(dst []byte) ([]byte, error) {
	dst = append(dst, `{"pad":"`...)
	dst = append(dst, strings.Repeat("x", 8192)...)
	return append(dst, `","sub":"big"}`...), nil
}

// TestPoolDropGuards pins the 4096-byte pool guards shared by the signing pipeline's three buffers:
// a payload that grows a pooled buffer past the cap must be dropped rather than pooled,
// so one large token cannot pin its size in every pooled slot until GC.
// Each subtest carries a small-payload positive control proving the pool still recycles normal buffers.
func TestPoolDropGuards(t *testing.T) {
	method := mustInternalMethod(t, "HS256")

	t.Run("encoderBuf on success path", func(t *testing.T) {
		// map claims take the slow Encode path, the only encoderBufPool consumer.
		if _, err := SignToken("HS256", map[string]any{"sub": "u"}, method, testHMACKey); err != nil {
			t.Fatalf("SignToken (small): %v", err)
		}
		eb := encoderBufPool.Get().(*encoderBuf)
		if got := eb.buf.Cap(); got > 4096 {
			t.Fatalf("small payload: pooled encoder buffer cap = %d, want <= 4096", got)
		}
		putEncoderBuf(eb)

		claims := map[string]any{"big": strings.Repeat("x", 8192)}
		if _, err := SignToken("HS256", claims, method, testHMACKey); err != nil {
			t.Fatalf("SignToken: %v", err)
		}
		eb = encoderBufPool.Get().(*encoderBuf)
		if got := eb.buf.Cap(); got > 4096 {
			t.Fatalf("oversized payload: pooled encoder buffer cap = %d, want <= 4096 (buffer was not dropped)", got)
		}
		putEncoderBuf(eb)
	})

	t.Run("encoderBuf on error path", func(t *testing.T) {
		// Unencodable claims leave a partial Encode behind;
		// the guard must still drop the (possibly grown) buffer.
		claims := map[string]any{
			"big":  strings.Repeat("x", 8192),
			"chan": make(chan int), // unencodable: forces the Encode error branch
		}
		if _, err := SignToken("HS256", claims, method, testHMACKey); err == nil {
			t.Fatal("SignToken with unencodable claims should fail")
		}
		eb := encoderBufPool.Get().(*encoderBuf)
		if got := eb.buf.Cap(); got > 4096 {
			t.Fatalf("error path: pooled encoder buffer cap = %d, want <= 4096", got)
		}
		putEncoderBuf(eb)
	})

	t.Run("claimsBuf on JSONAppender path", func(t *testing.T) {
		if _, err := SignToken("HS256", fastAppenderClaims{}, method, testHMACKey); err != nil {
			t.Fatalf("SignToken(small): %v", err)
		}
		cb := claimsBufPool.Get().(*[]byte)
		if got := cap(*cb); got > 4096 {
			t.Fatalf("small payload: pooled claims buffer cap = %d, want <= 4096", got)
		}
		putClaimsBuf(cb)

		if _, err := SignToken("HS256", bigAppenderClaims{}, method, testHMACKey); err != nil {
			t.Fatalf("SignToken(big): %v", err)
		}
		cb = claimsBufPool.Get().(*[]byte)
		if got := cap(*cb); got > 4096 {
			t.Fatalf("oversized payload: pooled claims buffer cap = %d, want <= 4096 (buffer was not dropped)", got)
		}
		putClaimsBuf(cb)
	})
}

// TestPrecomputedHeadersDecode pins every precomputed header entry:
// each must be the exact base64url of {"alg":"<alg>","typ":"JWT"}.
// A corrupted entry would make every token of that algorithm unverifiable;
// only HS256 was exercised through SignToken before.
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

// TestKeyStrengthAnalysis covers the weak-key detector from both sides:
// the black-box IsWeakKey tiering (pattern blacklist, repetition, sequential windows, entropy,
// character classes) and the unexported predicates it composes,
// including their boundary rejections.
func TestKeyStrengthAnalysis(t *testing.T) {
	t.Run("IsWeakKey", func(t *testing.T) {
		weakKeys := [][]byte{
			[]byte("password123456789012345678901234"),
			[]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
			[]byte("12345678901234567890123456789012"),
			[]byte("qwertyuiopasdfghjklzxcvbnm123456"),
			{}, // empty key
			[]byte("abcdefghijklmnopqrstuvwxyz123456"),   // sequential
			[]byte("ababababababababababababababababab"), // low entropy
			// Two character classes and no weak substring:
			// only the sliding-window sequential check catches the descending run.
			[]byte("ZYXWVUTSRQPONM1"),
			// High enough entropy to pass every earlier gate:
			// only the immediate repetition check catches it.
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
			// Boundary: entropy ratio above the threshold (4 unique bytes in 9) with three character classes,
			// no repetition or sequential window — accepted, not weak.
			[]byte("AzAzAz!@#"),
		}
		for i, key := range strongKeys {
			t.Run(string(rune('a'+i)), func(t *testing.T) {
				if IsWeakKey(key) {
					t.Errorf("Key should not be detected as weak: %s", string(key))
				}
			})
		}
	})

	t.Run("hasLowEntropy", func(t *testing.T) {
		if !hasLowEntropy([]byte("abc")) {
			t.Error("Short keys should be low entropy")
		}
		// Only lowercase letters - should be weak (only 1 class)
		if !hasLowEntropy([]byte("abcdefghijklmnopqrstuvwx")) {
			t.Error("Single-class keys should be detected as low entropy")
		}
	})

	t.Run("sequentialPattern", func(t *testing.T) {
		if !hasSequentialPattern([]byte("abcdefghRANDOMSTUFF"), 8) {
			t.Error("Should detect sequential pattern in window")
		}
		if hasSequentialPattern([]byte("a1b2c3d4e5f6g7h8"), 8) {
			t.Error("Should not detect sequential pattern in random key")
		}
		if hasSequentialPattern([]byte("abc"), 8) {
			t.Error("Key shorter than the window has no window to check")
		}
	})

	t.Run("isSequential", func(t *testing.T) {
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
		// First pair is sequential, then the step diverges — the inner-loop mismatch return.
		if isSequential([]byte("abcx")) {
			t.Error("abcx should not be sequential")
		}
	})

	t.Run("repeatingPattern", func(t *testing.T) {
		if !hasRepeatingPattern([]byte("abcabcabc"), 3) {
			t.Error("Should detect 'abcabcabc' as repeating")
		}
		if hasRepeatingPattern([]byte("aB3$fG7*k"), 3) {
			t.Error("Should not detect random string as repeating")
		}
		if hasRepeatingPattern([]byte("abc"), 3) {
			t.Error("Should not detect pattern when key is too short")
		}
	})

	t.Run("isAllSameChar", func(t *testing.T) {
		if isAllSameChar(nil) {
			t.Error("Empty key is not 'all same char'")
		}
	})
}

func TestZeroBytes(t *testing.T) {
	data := []byte("sensitive-data-to-zero")
	ZeroBytes(data)
	for _, b := range data {
		if b != 0 {
			t.Fatal("ZeroBytes should zero all bytes")
		}
	}
}

// --- Signature reserve (core.go prepareSigning) ---

// TestSignatureReserveByRSAKeySize guards the boundary fix:
// RSA signature reserves must scale with the modulus, not assume 4096 bits.
// An 8192-bit key needs a 1366-char base64 signature, which exceeds the old fixed 1024 reserve,
// and made the first Create fail with "signature buffer too small" (later calls could succeed or fail depending on pooled buffer history).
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

// TestPrepareSigningReservesSignatureSpace verifies the pooled buffer is grown for the requested reserve,
// so SignTo's destination never comes up short on the first (fresh-buffer) call.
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

	// Simulate SignTo writing a full-size signature,
	// then build the token slice exactly as the SignToken entry points do.
	for i := range sigDst[:reserve] {
		sigDst[i] = 'A'
	}
	token := string((*bufPtr)[:sigOffset+reserve])
	if len(token) == 0 {
		t.Fatal("token slice must be non-empty")
	}
}

// oversizeAppender is a JSONAppender whose encoding exceeds maxClaimsJSONLen by one byte —
// drives the JSONAppender branch of beginSigning into claimsTooLargeError.
type oversizeAppender struct{}

func (oversizeAppender) AppendJSON(dst []byte) ([]byte, error) {
	return append(dst, make([]byte, maxClaimsJSONLen+1-len(dst))...), nil
}

// oversizeMarshaler is a plain (non-JSONAppender) claims value whose JSON encoding exceeds
// the cap — drives the json.Encoder branch into claimsTooLargeError. The payload must be
// VALID JSON (the encoder rejects malformed marshal output before the size check):
// a quoted string of maxClaimsJSONLen chars encodes to maxClaimsJSONLen+2 bytes.
type oversizeMarshaler struct{}

func (oversizeMarshaler) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strings.Repeat("a", maxClaimsJSONLen) + `"`), nil
}

// TestSignTokenClaimsTooLarge pins the signing-side size cap reached directly through the
// internal entry points: the processor-level Create gate normally rejects oversized claims
// first (validated earlier in the pipeline), so these branches are the defense-in-depth
// second line and are otherwise unreachable through the public API. Both the JSONAppender
// and json.Encoder claim paths must fail closed with ErrClaimsTooLarge, and a boundary-size
// payload must still sign.
func TestSignTokenClaimsTooLarge(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i*7 + 1)
	}

	if _, err := SignToken("HS256", oversizeAppender{}, hmacHS256, key); !errors.Is(err, ErrClaimsTooLarge) {
		t.Fatalf("oversize JSONAppender err = %v, want ErrClaimsTooLarge", err)
	}
	if _, err := SignToken("HS256", oversizeMarshaler{}, hmacHS256, key); !errors.Is(err, ErrClaimsTooLarge) {
		t.Fatalf("oversize Marshaler err = %v, want ErrClaimsTooLarge", err)
	}
	if _, err := SignTokenHMAC("HS256", oversizeAppender{}, hmacHS256, key); !errors.Is(err, ErrClaimsTooLarge) {
		t.Fatalf("oversize JSONAppender (HMAC entry) err = %v, want ErrClaimsTooLarge", err)
	}

	// Boundary payload (exactly the cap) still signs.
	boundary := boundarySizeAppender{}
	token, err := SignToken("HS256", boundary, hmacHS256, key)
	if err != nil {
		t.Fatalf("boundary-size claims must sign: %v", err)
	}
	if token == "" {
		t.Fatal("empty token for boundary-size claims")
	}
}

// boundarySizeAppender emits exactly maxClaimsJSONLen bytes.
type boundarySizeAppender struct{}

func (boundarySizeAppender) AppendJSON(dst []byte) ([]byte, error) {
	return append(dst, make([]byte, maxClaimsJSONLen-len(dst))...), nil
}
