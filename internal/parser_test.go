package internal

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// Parser tests: fastSplit3, insecure-algorithm classification,
// the ParseWithClaims and ParseUnverified error matrices,
// escaped-key headers the structure-aware fast path reads,
// the genuine slow-path variants (headers the fast walker cannot verify,
// e.g. nesting beyond maxHeaderWalkDepth) for both the general and HMAC pipelines,
// and token-size boundary arithmetic.

func TestFastSplit3(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		sep    byte
		wantP1 string
		wantP2 string
		wantP3 string
		wantOk bool
	}{
		{
			name:   "valid JWT format",
			input:  "header.payload.signature",
			sep:    '.',
			wantP1: "header",
			wantP2: "payload",
			wantP3: "signature",
			wantOk: true,
		},
		{
			name:   "only one separator",
			input:  "header.payload",
			sep:    '.',
			wantOk: false,
		},
		{
			name:   "no separator",
			input:  "headerPayloadSignature",
			sep:    '.',
			wantOk: false,
		},
		{
			name:   "empty string",
			input:  "",
			sep:    '.',
			wantOk: false,
		},
		{
			name:   "extra separators",
			input:  "a.b.c.d",
			sep:    '.',
			wantP1: "a",
			wantP2: "b",
			wantP3: "c.d",
			wantOk: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p1, p2, p3, ok := fastSplit3(tt.input, tt.sep)
			if ok != tt.wantOk {
				t.Errorf("fastSplit3() ok = %v, want %v", ok, tt.wantOk)
			}
			if ok && (p1 != tt.wantP1 || p2 != tt.wantP2 || p3 != tt.wantP3) {
				t.Errorf("fastSplit3() = (%q, %q, %q), want (%q, %q, %q)",
					p1, p2, p3, tt.wantP1, tt.wantP2, tt.wantP3)
			}
		})
	}
}

func TestIsInsecureAlgorithm(t *testing.T) {
	tests := []struct {
		alg          string
		wantInsecure bool
	}{
		{"", true},
		{"none", true},
		{"NONE", true},
		{"None", true},
		{"HS1", true},
		{"RS1", true},
		{"ES1", true},
		{"HS224", true},
		{"RS224", true},
		{"ES224", true},
		{"NULL", true},
		{"null", true},
		{"PLAIN", true},
		{"plain", true},
		{"HS256", false},
		{"HS384", false},
		{"HS512", false},
		{"  none  ", true},
		{"  HS256  ", false},
		{"  NONE  ", true},
		{"  null  ", true},
		{"  PLAIN  ", true},
	}

	for _, tt := range tests {
		t.Run(tt.alg, func(t *testing.T) {
			if got := isInsecureAlgorithm(tt.alg); got != tt.wantInsecure {
				t.Errorf("isInsecureAlgorithm(%q) = %v, want %v", tt.alg, got, tt.wantInsecure)
			}
		})
	}
}

func TestParseWithClaimsErrors(t *testing.T) {
	tests := []struct {
		name        string
		tokenString string
		wantErr     string
	}{
		{
			name:        "empty token",
			tokenString: "",
			wantErr:     "empty token",
		},
		{
			name:        "token too large",
			tokenString: strings.Repeat("a", maxTokenLength+1),
			wantErr:     "token too large",
		},
		{
			name:        "invalid format - no dots",
			tokenString: "invalidtoken",
			wantErr:     "invalid token format",
		},
		{
			name:        "invalid format - one dot",
			tokenString: "header.payload",
			wantErr:     "invalid token format",
		},
		{
			name:        "part too large",
			tokenString: strings.Repeat("a", maxSegmentLength+1) + "." + "b" + "." + "c",
			wantErr:     "segment too large",
		},
		{
			name:        "invalid header encoding",
			tokenString: "!!!invalid!!!.eyJ1c2VyX2lkIjoidGVzdCJ9.signature",
			wantErr:     "failed to decode header",
		},
		{
			name:        "missing algorithm",
			tokenString: "eyJ0eXAiOiJKV1QifQ.eyJ1c2VyX2lkIjoidGVzdCJ9.signature",
			wantErr:     "algorithm",
		},
		{
			name:        "empty algorithm",
			tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiIifQ.eyJ1c2VyX2lkIjoidGVzdCJ9.signature",
			wantErr:     "algorithm",
		},
		{
			name:        "insecure algorithm - NONE",
			tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJOT05FIn0.eyJ1c2VyX2lkIjoidGVzdCJ9.signature",
			wantErr:     "insecure algorithm",
		},
		{
			name:        "insecure algorithm - NULL",
			tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJOVUxMIn0.eyJ1c2VyX2lkIjoidGVzdCJ9.signature",
			wantErr:     "insecure algorithm",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := make(map[string]any)
			keyFunc := func(*Core) (any, error) {
				return []byte("test-secret-key"), nil
			}

			_, err := ParseWithClaims(tt.tokenString, claims, keyFunc, "")
			if err == nil {
				t.Error("Expected error, got nil")
			} else if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

type testError struct {
	msg string
}

func (e *testError) Error() string {
	return e.msg
}

func TestParseWithClaimsKeyFuncError(t *testing.T) {
	tokenString, err := SignToken("HS256", map[string]any{"user_id": "test"},
		mustInternalMethod(t, "HS256"), testHMACKey)
	if err != nil {
		t.Fatalf("Failed to create token: %v", err)
	}

	keyFunc := func(token *Core) (any, error) {
		return nil, &testError{msg: "test key function error"}
	}

	_, err = ParseWithClaims(tokenString, &map[string]any{}, keyFunc, "")
	if err == nil {
		t.Fatal("Expected error from key function")
	}
	if !strings.Contains(err.Error(), "failed to get key") {
		t.Errorf("Expected 'failed to get key' error, got %v", err)
	}
}

// TestParseWithClaimsInvalidSignature verifies a wrong-key or tampered signature marks the token invalid (Valid=false) on both pipelines —
// the generic keyFunc entry and the HMAC entry — rather than erroring.
func TestParseWithClaimsInvalidSignature(t *testing.T) {
	tokenString, err := SignToken("HS256", map[string]any{"user_id": "test"},
		mustInternalMethod(t, "HS256"), testHMACKey)
	if err != nil {
		t.Fatalf("Failed to create token: %v", err)
	}

	t.Run("generic wrong key", func(t *testing.T) {
		wrongKey := []byte("wrong-secret-key-with-sufficient-length-32bytes")
		keyFunc := func(token *Core) (any, error) {
			return wrongKey, nil
		}

		parsedClaims := make(map[string]any)
		parsedToken, err := ParseWithClaims(tokenString, &parsedClaims, keyFunc, "")
		if err != nil {
			t.Fatalf("Parse should not return error, got %v", err)
		}
		if parsedToken.Valid {
			t.Error("Token should not be valid with wrong key")
		}
	})

	t.Run("HMAC tampered signature", func(t *testing.T) {
		header := escapedAlgHeaderBytes("HS256")
		headerB64 := base64.RawURLEncoding.EncodeToString(header)
		payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"test"}`))
		tampered := headerB64 + "." + payloadB64 + ".aW52YWxpZHNpZ25hdHVyZQ"

		core, err := ParseWithClaimsHMAC(tampered, &map[string]any{}, testHMACKey, "HS256")
		if err != nil {
			t.Fatalf("ParseWithClaimsHMAC failed: %v", err)
		}
		defer ReleaseCore(core)
		if core.Valid {
			t.Error("Expected invalid token due to tampered signature")
		}
	})
}

func TestParseUnverifiedErrors(t *testing.T) {
	tests := []struct {
		name        string
		tokenString string
		wantErr     string
	}{
		{
			name:        "empty token",
			tokenString: "",
			wantErr:     "empty token",
		},
		{
			name:        "token too large",
			tokenString: strings.Repeat("a", maxTokenLength+1),
			wantErr:     "token too large",
		},
		{
			name:        "invalid format",
			tokenString: "invalid",
			wantErr:     "invalid token format",
		},
		{
			name:        "invalid header",
			tokenString: "!!!invalid!!!.eyJ1c2VyX2lkIjoidGVzdCJ9.signature",
			wantErr:     "failed to decode header",
		},
		{
			name:        "insecure algorithm in header",
			tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJOT05FIn0.eyJ1c2VyX2lkIjoidGVzdCJ9.signature",
			wantErr:     "insecure algorithm detected",
		},
		{
			name:        "invalid claims",
			tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.!!!invalid!!!.signature",
			wantErr:     "failed to decode claims",
		},
		{
			// Structural parity with the verified paths:
			// a token with an empty signature segment is not a JWT (RFC 7519 requires three parts),
			// so inspection is rejected where verification would reject it.
			name:        "empty signature segment",
			tokenString: "eyJhbGciOiJIUzI1NiJ9.e30.",
			wantErr:     "empty signature",
		},
		{
			// ParseUnverified runs the duplicate-alg rejection too (it shares the header policy with the verified paths).
			name:        "duplicate alg header",
			tokenString: "eyJhbGciOiJIUzI1NiIsImFsZyI6IkhTMzg0In0.e30.c2ln",
			wantErr:     "duplicate alg",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ParseUnverified(tt.tokenString, &map[string]any{})
			if err == nil {
				t.Error("Expected error, got nil")
			} else if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

// --- Escaped-key headers (fast path) and unverifiable headers (slow path) ---

// TestParseNestedAlgHeaderFallsBack guards the header-walk fallback:
// a legal header whose nested object holds an "alg" key before the real one must not confuse the structure-aware fast scan,
// which skips values as units, and the token still parses — on both pipelines.
func TestParseNestedAlgHeaderFallsBack(t *testing.T) {
	header := `{"info":{"alg":"FAKE"},"alg":"HS256"}` // legal JSON, real alg last
	headerSeg := base64.RawURLEncoding.EncodeToString([]byte(header))
	claimsSeg := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"nested-alg-user"}`))
	signingString := headerSeg + "." + claimsSeg

	key := []byte("fallback-test-key-0123456789abcdef")

	var sig [64]byte
	n, err := hmacHS256.SignToHMAC(sig[:], signingString, key)
	if err != nil {
		t.Fatalf("signing failed: %v", err)
	}
	// SignToHMAC writes the base64-encoded signature; n is its length.
	token := signingString + "." + string(sig[:n])

	t.Run("generic", func(t *testing.T) {
		got := map[string]any{}
		core, err := ParseWithClaims(token, &got, func(*Core) (any, error) {
			return key, nil
		}, "HS256")
		if err != nil {
			t.Fatalf("ParseWithClaims should fall back and succeed, got %v", err)
		}
		defer ReleaseCore(core)
		if !core.Valid {
			t.Fatal("generic path: token should be valid after fallback")
		}
		if got["sub"] != "nested-alg-user" {
			t.Fatalf("claims not decoded, got %v", got)
		}
	})

	t.Run("HMAC", func(t *testing.T) {
		got := map[string]any{}
		core, err := ParseWithClaimsHMAC(token, &got, key, "HS256")
		if err != nil {
			t.Fatalf("ParseWithClaimsHMAC should fall back and succeed, got %v", err)
		}
		defer ReleaseCore(core)
		if !core.Valid {
			t.Fatal("token should be valid after slow-path fallback")
		}
		if got["sub"] != "nested-alg-user" {
			t.Fatalf("claims not decoded, got %v", got)
		}
	})
}

// TestFastCanonicalHeader pins the canonical-header fast path:
// the exact precomputed header bytes this package issues must resolve to the same header facts DecodeHeaderAlg's strict walk derives,
// and any other header segment (canonical for another algorithm, empty expectedAlg,
// foreign JSON) must defer to the walk.
func TestFastCanonicalHeader(t *testing.T) {
	algs := []string{
		"HS256", "HS384", "HS512",
		"RS256", "RS384", "RS512",
		"PS256", "PS384", "PS512",
		"ES256", "ES384", "ES512",
	}
	for _, alg := range algs {
		canonical := precomputedHeaders[alg]
		gotAlg, typ, typPresent, critPresent, _, fastSafe, ok := fastCanonicalHeader(canonical, alg)
		if !ok {
			t.Fatalf("%s: canonical header must take the fast path", alg)
		}
		if gotAlg != alg || typ != "JWT" || !typPresent || critPresent || !fastSafe {
			t.Fatalf("%s: fast facts mismatch: alg=%q typ=%q typPresent=%v crit=%v fastSafe=%v",
				alg, gotAlg, typ, typPresent, critPresent, fastSafe)
		}
		// The walk must agree with the shortcut on the same bytes.
		walg, wtyp, wtypPresent, wcritPresent, _, wfastSafe := DecodeHeaderAlg(canonical)
		if walg != gotAlg || wtyp != typ || wtypPresent != typPresent || wcritPresent != critPresent || wfastSafe != fastSafe {
			t.Fatalf("%s: walk disagrees with canonical shortcut: walk alg=%q typ=%q typPresent=%v crit=%v fastSafe=%v",
				alg, walg, wtyp, wtypPresent, wcritPresent, wfastSafe)
		}
	}

	for _, tc := range []struct{ part1, expectedAlg string }{
		{precomputedHeaders["HS384"], "HS256"}, // canonical for another algorithm
		{precomputedHeaders["HS256"], ""},      // empty expectedAlg: no canonical form applies
		{"", "HS256"},                          // empty segment
		{"", "CUSTOM"},                         // empty segment + unregistered alg: the map miss must not match an empty part1
		{"e30", "CUSTOM"},                      // "{}" with unregistered alg: no canonical form exists
		{"e30", "HS256"},                       // "{}" — legal JSON, not canonical
	} {
		if _, _, _, _, _, _, ok := fastCanonicalHeader(tc.part1, tc.expectedAlg); ok {
			t.Fatalf("fastCanonicalHeader(%q, %q) must defer to the walk", tc.part1, tc.expectedAlg)
		}
	}
}

// buildTokenWithHeader constructs a JWT with an arbitrary header JSON string.
func buildTokenWithHeader(t *testing.T, headerJSON, payload, signature string) string {
	t.Helper()
	headerB64 := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return headerB64 + "." + payloadB64 + "." + signature
}

// escapedAlgHeaderBytes returns a JSON header where the "alg" KEY is unicode-escaped (the value stays plain).
// The structure-aware fast path unescapes keys, so these tokens parse on the FAST path —
// the tests below pin that key-unescaping contract.
func escapedAlgHeaderBytes(alg string) []byte {
	prefix := []byte("{\"" +
		string([]byte{0x5c, 0x75, 0x30, 0x30, 0x36, 0x31}) +
		string([]byte{0x5c, 0x75, 0x30, 0x30, 0x36, 0x63}) +
		string([]byte{0x5c, 0x75, 0x30, 0x30, 0x36, 0x37}) +
		"\":\"" + alg + "\",\"typ\":\"JWT\"}")
	return prefix
}

// deepNestedHeaderJSON builds a header whose "nest" value carries a chain of depth object levels
// (the walk measures that chain's scalars at maxDepth == depth). Formerly the slow-path vehicle
// (depths beyond the walk's old 100-level bound fell to the slow path's map decode); under the
// depth policy it drives TestParseDeepNestedHeader's fast-path success cases (depth within the
// walk/json agreement bound) and its pre-materialization rejection case (beyond it).
func deepNestedHeaderJSON(depth int) string {
	deep := strings.Repeat(`{"n":`, depth) + "1" + strings.Repeat("}", depth)
	return `{"nest":` + deep + `,"alg":"HS256","typ":"JWT"}`
}

// TestParseFastPathEscapedKeys pins the fast-path key-unescaping contract on both pipelines:
// a unicode-escaped "alg" key parses like encoding/json would,
// with and without extra header fields,
// and the header map stays undecoded (Core.Alg carries the cached algorithm by design).
// A kid-bearing header is the documented exception: kidPresent routes it to the slow path
// (whose map decode extracts Core.KID for key selection), so the kid rows assert the
// slow-path reading instead of fast-path map absence.
func TestParseFastPathEscapedKeys(t *testing.T) {
	method := mustInternalMethod(t, "HS256")

	// Append extra fields before the closing brace of the escaped-key header.
	// Two variants: kid-less extras keep the fast path (no header map decode);
	// a kid parameter routes the token to the slow path by design.
	extraHeader := func(kid string) []byte {
		base := escapedAlgHeaderBytes("HS256")
		header := make([]byte, 0, len(base)+40)
		header = append(header, base[:len(base)-1]...)
		if kid != "" {
			header = append(header, []byte(`,"kid":"`+kid+`"`)...)
		}
		return append(header, []byte(`,"x5t":"abc"}`)...)
	}

	tests := []struct {
		name    string
		entry   string // "generic" | "hmac"
		header  []byte
		userID  string
		wantKID string // "" = kid-less header (fast path); non-empty = slow path + cached KID
	}{
		{"generic plain", "generic", escapedAlgHeaderBytes("HS256"), "plain_generic", ""},
		{"HMAC plain", "hmac", escapedAlgHeaderBytes("HS256"), "plain_hmac", ""},
		{"generic with extra fields", "generic", extraHeader(""), "extra_generic", ""},
		{"HMAC with extra fields", "hmac", extraHeader(""), "extra_hmac", ""},
		{"generic with kid", "generic", extraHeader("test-key"), "kid_generic", "test-key"},
		{"HMAC with kid", "hmac", extraHeader("test-key"), "kid_hmac", "test-key"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headerB64 := base64.RawURLEncoding.EncodeToString(tt.header)
			payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"user_id":"` + tt.userID + `","role":"admin"}`))
			signingString := headerB64 + "." + payloadB64
			sig, err := method.Sign(signingString, testHMACKey)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}
			tokenString := signingString + "." + sig

			claims := make(map[string]any)
			var core *Core
			if tt.entry == "generic" {
				core, err = ParseWithClaims(tokenString, &claims, func(*Core) (any, error) { return testHMACKey, nil }, "")
			} else {
				core, err = ParseWithClaimsHMAC(tokenString, &claims, testHMACKey, "HS256")
			}
			if err != nil {
				t.Fatalf("Parse (%s entry) failed: %v", tt.entry, err)
			}
			defer ReleaseCore(core)

			if !core.Valid {
				t.Error("Expected valid token")
			}
			if core.Alg != "HS256" {
				t.Errorf("Expected Alg=HS256, got %q", core.Alg)
			}
			if uid, _ := claims["user_id"].(string); uid != tt.userID {
				t.Errorf("user_id = %v, want %q", claims["user_id"], tt.userID)
			}
			if tt.wantKID == "" {
				// The fast path never decodes the header map —
				// extra fields must not appear even when present in the header JSON.
				if kid, _ := core.Header["kid"].(string); kid != "" {
					t.Errorf("fast path must not decode the header map; got Header[kid]=%v", core.Header["kid"])
				}
			} else {
				// A kid-bearing header takes the slow path, which decodes the header map
				// and caches KID for key selection (Core.KID).
				if core.KID != tt.wantKID {
					t.Errorf("Core.KID = %q, want %q", core.KID, tt.wantKID)
				}
				if kid, _ := core.Header["kid"].(string); kid != tt.wantKID {
					t.Errorf("Header[kid] = %q, want %q", kid, tt.wantKID)
				}
			}
		})
	}
}

// TestParseDeepNestedHeader pins the header depth policy end to end:
// a header nested beyond the walker's FORMER 100-level bound (but within the walk/json limit)
// is fully verified by the walk and takes the fast path — parsed successfully with no header
// map decode — preserving the observable behavior of the pre-policy parser while closing the
// pre-verification map-materialization amplification; a header beyond the walk/json limit
// (10000) is rejected outright by the pre-materialization policy scan (ErrHeaderTooDeep)
// instead of reaching encoding/json's own depth error, which fired only after allocating the
// nested maps. (Formerly this vehicle drove parseSlowPath's success tails — those tails are
// unreachable by construction under the new policy: every header the slow path could
// successfully decode is now fast-path verifiable.)
func TestParseDeepNestedHeader(t *testing.T) {
	buildToken := func(depth int) string {
		headerB64 := base64.RawURLEncoding.EncodeToString([]byte(deepNestedHeaderJSON(depth)))
		payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"deep-nest"}`))
		signingString := headerB64 + "." + payloadB64
		sig, err := mustInternalMethod(t, "HS256").Sign(signingString, testHMACKey)
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		return signingString + "." + sig
	}

	// Beyond the former walk bound (100), within the walk/json limit: parsed via the fast path.
	token := buildToken(150)

	t.Run("generic success", func(t *testing.T) {
		claims := map[string]any{}
		core, err := ParseWithClaims(token, &claims, func(*Core) (any, error) { return testHMACKey, nil }, "")
		if err != nil {
			t.Fatalf("deep-header parse must succeed, err = %v", err)
		}
		defer ReleaseCore(core)
		if !core.Valid || core.Alg != "HS256" {
			t.Fatalf("core Valid=%v Alg=%q, want true/HS256", core.Valid, core.Alg)
		}
		if claims["sub"] != "deep-nest" {
			t.Errorf("sub = %v, want deep-nest", claims["sub"])
		}
		// The fast path never decodes the header map — the depth policy must not have
		// routed the token through a map-materializing decode.
		if len(core.Header) != 0 {
			t.Errorf("deep header must take the fast path (no header map), got %d entries", len(core.Header))
		}
	})

	t.Run("generic keyFunc error tail", func(t *testing.T) {
		_, err := ParseWithClaims(token, &map[string]any{}, func(*Core) (any, error) {
			return nil, errors.New("boom")
		}, "")
		if err == nil || !strings.Contains(err.Error(), "failed to get key") {
			t.Fatalf("keyFunc error must wrap as 'failed to get key', got %v", err)
		}
	})

	t.Run("HMAC success", func(t *testing.T) {
		core, err := ParseWithClaimsHMAC(token, &map[string]any{}, testHMACKey, "HS256")
		if err != nil {
			t.Fatalf("deep-header HMAC parse must succeed, err = %v", err)
		}
		defer ReleaseCore(core)
		if !core.Valid {
			t.Fatal("core must be valid")
		}
	})

	t.Run("beyond walk/json limit rejected pre-materialization", func(t *testing.T) {
		_, err := ParseWithClaimsHMAC(buildToken(maxHeaderWalkDepth+1), &map[string]any{}, testHMACKey, "HS256")
		if !errors.Is(err, ErrHeaderTooDeep) {
			t.Fatalf("header beyond the walk/json limit must reject with ErrHeaderTooDeep, got %v", err)
		}
	})
}

// TestParseSlowPathErrors drives the slow-path error branches on both pipelines:
// missing/empty alg, alg appearing only inside a value,
// insecure and unsupported algorithms delivered via unicode-escaped keys,
// invalid header JSON (generic only — the shared walker cases),
// and the HMAC entry's expected-alg mismatch.
func TestParseSlowPathErrors(t *testing.T) {
	escapedKeyToken := func(alg string) string {
		headerB64 := base64.RawURLEncoding.EncodeToString(escapedAlgHeaderBytes(alg))
		payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"test"}`))
		return headerB64 + "." + payloadB64 + ".fakesig"
	}

	tests := []struct {
		name        string
		entry       string // "generic" | "hmac"
		token       func() string
		expectedAlg string
		wantErr     string
	}{
		{
			name:  "generic missing alg field",
			entry: "generic",
			token: func() string {
				return buildTokenWithHeader(t, `{"typ":"JWT","kid":"abc"}`, `{"sub":"test"}`, "fakesignature")
			},
			wantErr: "missing or invalid algorithm",
		},
		{
			name:  "generic empty header JSON object",
			entry: "generic",
			token: func() string {
				return buildTokenWithHeader(t, `{}`, `{"sub":"test"}`, "fakesignature")
			},
			wantErr: "empty header",
		},
		{
			name:  "generic alg in value but not as key",
			entry: "generic",
			token: func() string {
				return buildTokenWithHeader(t, `{"typ":"JWT","kid":"alg"}`, `{"sub":"test"}`, "fakesignature")
			},
			wantErr: "missing or invalid algorithm",
		},
		{
			name:    "generic insecure algorithm via unicode escape",
			entry:   "generic",
			token:   func() string { return escapedKeyToken("NONE") },
			wantErr: "insecure algorithm",
		},
		{
			name:    "generic unsupported algorithm via unicode escape",
			entry:   "generic",
			token:   func() string { return escapedKeyToken("XYZ999") },
			wantErr: "unsupported signing method",
		},
		{
			name:  "generic invalid JSON in header",
			entry: "generic",
			token: func() string {
				return buildTokenWithHeader(t, `{broken json`, `{"sub":"test"}`, "fakesignature")
			},
			wantErr: "failed to decode header",
		},
		{
			name:        "HMAC algorithm mismatch",
			entry:       "hmac",
			token:       func() string { return escapedKeyToken("HS384") },
			expectedAlg: "HS256",
			wantErr:     "does not match",
		},
		{
			// expectedAlg must equal the alg so the HMAC slow path's mismatch check is bypassed and the insecure-algorithm branch is reached.
			name:        "HMAC insecure algorithm",
			entry:       "hmac",
			token:       func() string { return escapedKeyToken("NONE") },
			expectedAlg: "NONE",
			wantErr:     "insecure algorithm",
		},
		{
			name:        "HMAC unsupported algorithm",
			entry:       "hmac",
			token:       func() string { return escapedKeyToken("XYZ999") },
			expectedAlg: "XYZ999",
			wantErr:     "unsupported signing method",
		},
		{
			name:  "HMAC missing algorithm",
			entry: "hmac",
			token: func() string {
				return buildTokenWithHeader(t, `{"typ":"JWT","kid":"abc"}`, `{"sub":"test"}`, "fakesig")
			},
			expectedAlg: "HS256",
			wantErr:     "missing or invalid algorithm",
		},
		{
			name:  "HMAC empty header",
			entry: "hmac",
			token: func() string {
				return buildTokenWithHeader(t, `{}`, `{"sub":"test"}`, "fakesig")
			},
			expectedAlg: "HS256",
			wantErr:     "empty header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := make(map[string]any)
			var err error
			if tt.entry == "generic" {
				keyFunc := func(*Core) (any, error) { return testHMACKey, nil }
				_, err = ParseWithClaims(tt.token(), &claims, keyFunc, "")
			} else {
				_, err = ParseWithClaimsHMAC(tt.token(), &claims, testHMACKey, tt.expectedAlg)
			}
			if err == nil {
				t.Fatal("Expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

// --- Boundary additions: previously-unreached branches ---

// TestSplitTokenEmptySignature covers splitToken's empty-third-segment branch ("a.b."):
// neither the error tables nor the fuzz seeds reached it.
func TestSplitTokenEmptySignature(t *testing.T) {
	if _, _, _, err := splitToken("a.b."); err != errEmptySignature {
		t.Errorf("splitToken(a.b.) err = %v, want errEmptySignature", err)
	}

	keyFunc := func(*Core) (any, error) { return []byte("k"), nil }
	if _, err := ParseWithClaims("a.b.", &map[string]any{}, keyFunc, ""); err == nil {
		t.Error("ParseWithClaims should reject an empty signature segment")
	}
	if _, err := ParseWithClaimsHMAC("a.b.", &map[string]any{}, []byte("k"), "HS256"); err == nil {
		t.Error("ParseWithClaimsHMAC should reject an empty signature segment")
	}
}

// TestResolveFastClaimsFallbackBranches covers resolveFastClaims' two decline branches (unregistered algorithm,
// undecodable claims segment) plus the enforceAlg=false bypass.
func TestResolveFastClaimsFallbackBranches(t *testing.T) {
	if _, err := resolveFastClaims("HS999", "HS999", true, "e30", &map[string]any{}); err == nil {
		t.Error("unknown algorithm should fail the registry lookup")
	}
	if _, err := resolveFastClaims("HS256", "HS256", true, "!!!not-base64!!!", &map[string]any{}); err == nil {
		t.Error("undecodable claims segment should fail")
	}
	if _, err := resolveFastClaims("HS256", "HS999", false, "e30", &map[string]any{}); err != nil {
		t.Errorf("enforceAlg=false should skip the match check, err = %v", err)
	}
}

// TestParseClaimsSegmentDecodeError drives the claims-decode failure:
// a structurally valid token whose payload segment is not base64.
func TestParseClaimsSegmentDecodeError(t *testing.T) {
	hdr := base64.RawURLEncoding.EncodeToString(escapedAlgHeaderBytes("HS256"))
	token := hdr + ".!!!not-base64!!!." + "c2ln"
	keyFunc := func(*Core) (any, error) { return []byte("k"), nil }
	if _, err := ParseWithClaims(token, &map[string]any{}, keyFunc, ""); err == nil {
		t.Error("expected claims-decode failure on the slow path")
	}
}

// TestParseUnverifiedDecodesClaims covers ParseUnverified's success path:
// the payload is decoded into the caller's claims value without any signature check.
// The function returns only an error — no Core is assembled,
// since the sole production caller discards one.
func TestParseUnverifiedDecodesClaims(t *testing.T) {
	tokenString, err := SignTokenHMAC("HS256", map[string]any{"sub": "pu"},
		mustInternalMethod(t, "HS256"), testHMACKey)
	if err != nil {
		t.Fatalf("SignTokenHMAC failed: %v", err)
	}

	claims := map[string]any{}
	if err := ParseUnverified(tokenString, &claims); err != nil {
		t.Fatalf("ParseUnverified failed: %v", err)
	}
	if claims["sub"] != "pu" {
		t.Errorf("claims[sub] = %v, want pu", claims["sub"])
	}
}

// TestParseUnverifiedEmptyHeader covers the errEmptyHeader branch:
// a token whose header segment decodes to an empty JSON object.
func TestParseUnverifiedEmptyHeader(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString([]byte("{}")) + ".e30.c2ln"
	if err := ParseUnverified(token, &map[string]any{}); err != errEmptyHeader {
		t.Errorf("ParseUnverified(empty header) err = %v, want errEmptyHeader", err)
	}
}

// TestVerifyAndReturnHMACDefensiveBranch covers the non-HMAC-method guard in verifyAndReturnHMAC:
// unreachable via the public paths,
// but the pooled Core must still be released rather than dropped.
func TestVerifyAndReturnHMACDefensiveBranch(t *testing.T) {
	rsaMethod := mustInternalMethod(t, "RS256")
	token := newPooledCore("HS256", &map[string]any{})
	core, err := verifyAndReturnHMAC(token, "a", "b", "c", rsaMethod, []byte("k"))
	if err == nil {
		t.Error("verifyAndReturnHMAC with a non-HMAC method should fail")
	}
	if core != nil {
		ReleaseCore(core)
		t.Error("verifyAndReturnHMAC must return a nil Core on the defensive branch")
	}
}

// TestBuildSigningStringRegrowsPoolBuffer covers buildSigningString's grow branch,
// with the signing string longer than the pooled buffer's 512-byte initial capacity,
// and the aliasing contract: the string views the caller's buffer.
func TestBuildSigningStringRegrowsPoolBuffer(t *testing.T) {
	part1 := strings.Repeat("h", 3000)
	part2 := strings.Repeat("p", 3000)
	buf := make([]byte, 0, 16)
	bufPtr := &buf

	s := buildSigningString(part1, part2, bufPtr)
	if s != part1+"."+part2 {
		t.Errorf("buildSigningString produced %d bytes, want the exact part1.part2 join", len(s))
	}
	if cap(*bufPtr) < len(part1)+1+len(part2) {
		t.Error("buffer must be grown to hold the signing string")
	}
}

// TestTokenSizeCapBoundary pins maxTokenLength's exact edges:
// a VALID token of exactly maxTokenLength chars parses (the guard is a strict greater-than and must not reject legal large tokens),
// junk at exactly maxTokenLength passes the size check and fails on format,
// and maxTokenLength+1 is the smallest size-guard rejection.
// The size is split across header (big kid) and payload (big pad) because a single segment is itself capped at maxSegmentLength;
// the 43-char HS256 signature (not a multiple of 4) lets the loop land on the exact cap.
func TestTokenSizeCapBoundary(t *testing.T) {
	target := maxTokenLength

	// Both raw segments stay under maxDecodedSize (131072);
	// tune the header's kid padding in +3-byte steps (+4 base64 chars) until the total reaches the target exactly.
	// startKid is computed (not walked up from a small header) so the loop needs a handful
	// of iterations instead of tens of thousands of ~250 KB builds at the 192 KiB target;
	// the exact-landing assertion below keeps the arithmetic honest.
	payload := `{"sub":"cap","pad":"` + strings.Repeat("p", 40000) + `"}`
	payloadB64Len := base64.RawURLEncoding.EncodedLen(len(payload))
	startKid := 3*((target-payloadB64Len-45)/4) - 336 // header raw ≈ 3/4 of its base64 (kid sits inside a 36+kid header)
	var token string
	for kid := startKid; ; kid += 3 {
		header := `{"kid":"` + strings.Repeat("k", kid) + `","alg":"HS256","typ":"JWT"}`
		headerB64 := base64.RawURLEncoding.EncodeToString([]byte(header))
		payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
		signingString := headerB64 + "." + payloadB64
		var sig [64]byte
		n, err := hmacHS256.SignToHMAC(sig[:], signingString, testHMACKey)
		if err != nil {
			t.Fatalf("SignToHMAC: %v", err)
		}
		token = signingString + "." + string(sig[:n])
		if len(token) >= target {
			break
		}
	}
	if len(token) != target {
		t.Fatalf("padded token length = %d, want exactly %d (step arithmetic broken)", len(token), target)
	}

	claims := map[string]any{}
	core, err := ParseWithClaimsHMAC(token, &claims, testHMACKey, "HS256")
	if err != nil {
		t.Fatalf("valid token at %d chars must parse, err = %v", target, err)
	}
	ReleaseCore(core)

	// Junk at exactly maxTokenLength passes the size guard and fails on FORMAT.
	if _, err := ParseWithClaimsHMAC(strings.Repeat("a", maxTokenLength), &claims, testHMACKey, "HS256"); err == nil ||
		!strings.Contains(err.Error(), "invalid token format") {
		t.Errorf("junk at exactly maxTokenLength must fail on format, not size, err = %v", err)
	}

	// len == maxTokenLength+1 is the smallest size-guard rejection.
	_, err = ParseWithClaimsHMAC(strings.Repeat("a", maxTokenLength+1), &claims, testHMACKey, "HS256")
	if !errors.Is(err, errTokenTooLarge) {
		t.Errorf("maxTokenLength+1: errors.Is(err, errTokenTooLarge) = false, err = %v", err)
	}
	if err := ParseUnverified(strings.Repeat("a", maxTokenLength+1), &claims); !errors.Is(err, errTokenTooLarge) {
		t.Errorf("ParseUnverified maxTokenLength+1: errors.Is(err, errTokenTooLarge) = false, err = %v", err)
	}
}
