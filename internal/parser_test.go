package internal

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// Parser tests: fastSplit3, insecure-algorithm classification, the
// ParseWithClaims and ParseUnverified error matrices, escaped-key headers
// (the structure-aware fast path reads those), and the genuine slow-path
// variants (headers the fast walker cannot verify, e.g. nesting beyond
// maxHeaderWalkDepth) for both the general and HMAC pipelines.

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
		alg        string
		wantSecure bool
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
			result := isInsecureAlgorithm(tt.alg)
			if result != tt.wantSecure {
				t.Errorf("isInsecureAlgorithm(%q) = %v, want %v", tt.alg, result, tt.wantSecure)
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
			tokenString: strings.Repeat("a", 140000),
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
			tokenString: strings.Repeat("a", 90000) + "." + "b" + "." + "c",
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
	// Create a valid token first
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	claims := map[string]any{
		"user_id": "test",
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")
	tokenString, err := SignToken("HS256", claims, method, key)
	if err != nil {
		t.Fatalf("Failed to create token: %v", err)
	}

	// Parse with key function that returns error
	keyFunc := func(token *Core) (any, error) {
		return nil, &testError{msg: "test key function error"}
	}

	parsedClaims := make(map[string]any)
	_, err = ParseWithClaims(tokenString, &parsedClaims, keyFunc, "")
	if err == nil {
		t.Error("Expected error from key function")
	}
	if !strings.Contains(err.Error(), "failed to get key") {
		t.Errorf("Expected 'failed to get key' error, got %v", err)
	}
}

func TestParseWithClaimsInvalidSignature(t *testing.T) {
	// Create a valid token
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	claims := map[string]any{
		"user_id": "test",
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")
	tokenString, err := SignToken("HS256", claims, method, key)
	if err != nil {
		t.Fatalf("Failed to create token: %v", err)
	}

	// Parse with different key (signature verification should fail)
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
			tokenString: strings.Repeat("a", 140000),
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
			// ParseUnverified runs the duplicate-alg rejection too (it shares
			// the header policy with the verified paths).
			name:        "duplicate alg header",
			tokenString: "eyJhbGciOiJIUzI1NiIsImFsZyI6IkhTMzg0In0.e30.c2ln",
			wantErr:     "duplicate alg",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := make(map[string]any)
			err := ParseUnverified(tt.tokenString, claims)
			if err == nil {
				t.Error("Expected error, got nil")
			} else if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

// --- Escaped-key headers (fast path) and unverifiable headers (slow path) ---

// TestParseNestedAlgHeaderFallsBack guards the header-walk fallback: a legal
// header whose nested object holds an "alg" key before the real one must not
// confuse the structure-aware fast scan (values are skipped as units), and
// the token still parses.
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

	// The generic (keyFunc) entry point must fall back the same way.
	got2 := map[string]any{}
	core2, err := ParseWithClaims(token, &got2, func(*Core) (any, error) {
		return key, nil
	}, "HS256")
	if err != nil {
		t.Fatalf("ParseWithClaims should fall back and succeed, got %v", err)
	}
	defer ReleaseCore(core2)
	if !core2.Valid {
		t.Fatal("generic path: token should be valid after fallback")
	}
}

// buildTokenWithHeader constructs a JWT with an arbitrary header JSON string.
func buildTokenWithHeader(t *testing.T, headerJSON, payload, signature string) string {
	t.Helper()
	headerB64 := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return headerB64 + "." + payloadB64 + "." + signature
}

// escapedAlgHeaderBytes returns a JSON header where the "alg" KEY is
// unicode-escaped (the value stays plain). The structure-aware fast path
// unescapes keys, so these tokens parse on the FAST path — the tests below
// pin that key-unescaping contract.
func escapedAlgHeaderBytes(alg string) []byte {
	prefix := []byte("{\"" +
		string([]byte{0x5c, 0x75, 0x30, 0x30, 0x36, 0x31}) +
		string([]byte{0x5c, 0x75, 0x30, 0x30, 0x36, 0x63}) +
		string([]byte{0x5c, 0x75, 0x30, 0x30, 0x36, 0x37}) +
		"\":\"" + alg + "\",\"typ\":\"JWT\"}")
	return prefix
}

// slowPathHeaderBytes is the historical name for escapedAlgHeaderBytes; the
// slow-path error tables below still build their fixtures with it.
func slowPathHeaderBytes(alg string) []byte {
	return escapedAlgHeaderBytes(alg)
}

func buildSlowPathToken(t *testing.T, method Method, key []byte, payload string) string {
	t.Helper()
	header := escapedAlgHeaderBytes("HS256")
	headerB64 := base64.RawURLEncoding.EncodeToString(header)
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	signingString := headerB64 + "." + payloadB64
	sig, err := method.Sign(signingString, key)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	return signingString + "." + sig
}

// deepNestedHeaderJSON builds a header whose "nest" value is nested one level
// beyond maxHeaderWalkDepth: the fast walker bails (ok=false), while
// encoding/json (depth limit 10000) decodes it fine — the genuine slow-path
// vehicle now that escaped keys are read by the fast path.
func deepNestedHeaderJSON(depth int) string {
	deep := strings.Repeat(`{"n":`, depth) + "1" + strings.Repeat("}", depth)
	return `{"nest":` + deep + `,"alg":"HS256","typ":"JWT"}`
}

// TestParseSlowPathDeepNestedHeader drives parseSlowPath's success and
// keyFunc-error tails, unreachable via escaped-key headers since the fast
// path became key-unescaping: a header nested beyond the walker's depth
// bound falls to the slow path, whose full map decode succeeds.
func TestParseSlowPathDeepNestedHeader(t *testing.T) {
	key := []byte("test-secret-key-with-sufficient-length-32bytes")
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}

	headerB64 := base64.RawURLEncoding.EncodeToString([]byte(deepNestedHeaderJSON(maxHeaderWalkDepth + 1)))
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"deep-nest"}`))
	signingString := headerB64 + "." + payloadB64
	sig, err := method.Sign(signingString, key)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	token := signingString + "." + sig

	t.Run("generic success tail", func(t *testing.T) {
		claims := map[string]any{}
		core, err := ParseWithClaims(token, &claims, func(*Core) (any, error) { return key, nil }, "")
		if err != nil {
			t.Fatalf("slow-path parse must succeed, err = %v", err)
		}
		defer ReleaseCore(core)
		if !core.Valid || core.Alg != "HS256" {
			t.Fatalf("core Valid=%v Alg=%q, want true/HS256", core.Valid, core.Alg)
		}
		if claims["sub"] != "deep-nest" {
			t.Errorf("sub = %v, want deep-nest", claims["sub"])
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

	t.Run("HMAC success tail", func(t *testing.T) {
		claims := map[string]any{}
		core, err := ParseWithClaimsHMAC(token, &claims, key, "HS256")
		if err != nil {
			t.Fatalf("slow-path HMAC parse must succeed, err = %v", err)
		}
		defer ReleaseCore(core)
		if !core.Valid {
			t.Fatal("core must be valid")
		}
	})
}

func TestParseEscapedAlgKey(t *testing.T) {
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	tokenString := buildSlowPathToken(t, method, key, `{"user_id":"slowpath_test"}`)

	claims := make(map[string]any)
	keyFunc := func(token *Core) (any, error) { return key, nil }

	core, err := ParseWithClaims(tokenString, &claims, keyFunc, "")
	if err != nil {
		t.Fatalf("ParseWithClaims (slow path) failed: %v", err)
	}
	defer ReleaseCore(core)

	if !core.Valid {
		t.Error("Expected valid token")
	}
	if core.Alg != "HS256" {
		t.Errorf("Expected Alg=HS256, got %q", core.Alg)
	}
	if uid, _ := claims["user_id"].(string); uid != "slowpath_test" {
		t.Errorf("Expected user_id=slowpath_test, got %v", claims["user_id"])
	}
}

func TestParseSlowPathErrors(t *testing.T) {
	tests := []struct {
		name    string
		token   func() string
		wantErr string
	}{
		{
			name: "header with no alg field",
			token: func() string {
				return buildTokenWithHeader(t,
					`{"typ":"JWT","kid":"abc"}`,
					`{"sub":"test"}`,
					"fakesignature")
			},
			wantErr: "missing or invalid algorithm",
		},
		{
			name: "empty header JSON object",
			token: func() string {
				return buildTokenWithHeader(t,
					`{}`,
					`{"sub":"test"}`,
					"fakesignature")
			},
			wantErr: "empty header",
		},
		{
			name: "header with alg in value but not as key",
			token: func() string {
				return buildTokenWithHeader(t,
					`{"typ":"JWT","kid":"alg"}`,
					`{"sub":"test"}`,
					"fakesignature")
			},
			wantErr: "missing or invalid algorithm",
		},
		{
			name: "header with insecure algorithm via unicode escape",
			token: func() string {
				header := slowPathHeaderBytes("NONE")
				headerB64 := base64.RawURLEncoding.EncodeToString(header)
				payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"test"}`))
				return headerB64 + "." + payloadB64 + ".fakesig"
			},
			wantErr: "insecure algorithm",
		},
		{
			name: "header with unsupported algorithm via unicode escape",
			token: func() string {
				header := slowPathHeaderBytes("XYZ999")
				headerB64 := base64.RawURLEncoding.EncodeToString(header)
				payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"test"}`))
				return headerB64 + "." + payloadB64 + ".fakesig"
			},
			wantErr: "unsupported signing method",
		},
		{
			name: "invalid JSON in header",
			token: func() string {
				return buildTokenWithHeader(t,
					`{broken json`,
					`{"sub":"test"}`,
					"fakesignature")
			},
			wantErr: "failed to decode header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := make(map[string]any)
			keyFunc := func(token *Core) (any, error) {
				return []byte("test-secret-key-with-sufficient-length-32bytes"), nil
			}
			_, err := ParseWithClaims(tt.token(), &claims, keyFunc, "")
			if err == nil {
				t.Error("Expected error, got nil")
			} else if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

func TestParseWithEscapedAlgKeyAndExtraFields(t *testing.T) {
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	// Unicode-escaped alg + extra header fields. The structure-aware fast
	// path unescapes keys and reads alg exactly like encoding/json's map
	// decode, so this token parses on the fast path; the header map stays
	// unparsed by design — Core.Alg carries the cached algorithm.
	baseHeader := slowPathHeaderBytes("HS256")
	// Append extra field before closing brace
	header := make([]byte, 0, len(baseHeader)+30)
	header = append(header, baseHeader[:len(baseHeader)-1]...) // remove closing }
	header = append(header, []byte(`,"kid":"test-key","x5t":"abc"}`)...)
	headerB64 := base64.RawURLEncoding.EncodeToString(header)
	payload := `{"user_id":"extra_fields_test","role":"admin"}`
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))

	signingString := headerB64 + "." + payloadB64
	sig, err := method.Sign(signingString, key)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	tokenString := signingString + "." + sig

	claims := make(map[string]any)
	keyFunc := func(token *Core) (any, error) { return key, nil }

	core, err := ParseWithClaims(tokenString, &claims, keyFunc, "")
	if err != nil {
		t.Fatalf("ParseWithClaims failed: %v", err)
	}
	defer ReleaseCore(core)

	if !core.Valid {
		t.Error("Expected valid token")
	}
	if core.Alg != "HS256" {
		t.Errorf("Expected Alg=HS256, got %q", core.Alg)
	}
	if kid, _ := core.Header["kid"].(string); kid != "" {
		t.Errorf("fast path must not decode the header map; got Header[kid]=%v", core.Header["kid"])
	}
	if uid, _ := claims["user_id"].(string); uid != "extra_fields_test" {
		t.Errorf("Expected user_id=extra_fields_test, got %v", claims["user_id"])
	}
}

// (TestParseSlowPathInvalidSignature and TestParseSlowPathKeyFuncError
// removed: since the fast path unescapes keys, their escaped-key fixtures
// route through the fast path, duplicating TestParseWithClaimsInvalidSignature
// and TestParseWithClaimsKeyFuncError. The genuine slow-path keyFunc tail is
// covered by TestParseSlowPathDeepNestedHeader.)

// TestParseEscapedAlgKeyHMAC routes a unicode-escaped-key header through
// ParseWithClaimsHMAC — the fast path reads it and the token verifies.
func TestParseEscapedAlgKeyHMAC(t *testing.T) {
	method, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	tokenString := buildSlowPathToken(t, method, key, `{"user_id":"hmac_slow"}`)

	claims := make(map[string]any)
	core, err := ParseWithClaimsHMAC(tokenString, &claims, key, "HS256")
	if err != nil {
		t.Fatalf("ParseWithClaimsHMAC failed: %v", err)
	}
	defer ReleaseCore(core)

	if !core.Valid {
		t.Error("Expected valid token")
	}
	if core.Alg != "HS256" {
		t.Errorf("Expected Alg=HS256, got %q", core.Alg)
	}
	if uid, _ := claims["user_id"].(string); uid != "hmac_slow" {
		t.Errorf("Expected user_id=hmac_slow, got %v", claims["user_id"])
	}
}

// TestParseHMACInvalidSignature verifies a tampered signature marks the HMAC
// token invalid (rather than erroring).
func TestParseHMACInvalidSignature(t *testing.T) {
	header := slowPathHeaderBytes("HS256")
	headerB64 := base64.RawURLEncoding.EncodeToString(header)
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"test"}`))
	tokenString := headerB64 + "." + payloadB64 + ".aW52YWxpZHNpZ25hdHVyZQ"

	claims := make(map[string]any)
	core, err := ParseWithClaimsHMAC(tokenString, &claims,
		[]byte("test-secret-key-with-sufficient-length-32bytes"), "HS256")
	if err != nil {
		t.Fatalf("ParseWithClaimsHMAC failed: %v", err)
	}
	defer ReleaseCore(core)

	if core.Valid {
		t.Error("Expected invalid token due to wrong signature")
	}
}

// TestParseSlowPathHMACErrors drives the slow-path error branches that the
// valid-path test does not reach: alg mismatch, insecure alg, unsupported alg,
// missing alg, and empty header.
func TestParseSlowPathHMACErrors(t *testing.T) {
	key := []byte("test-secret-key-with-sufficient-length-32bytes")

	tokenWithAlg := func(alg string) string {
		headerB64 := base64.RawURLEncoding.EncodeToString(slowPathHeaderBytes(alg))
		payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"test"}`))
		return headerB64 + "." + payloadB64 + ".fakesig"
	}

	tests := []struct {
		name        string
		token       func() string
		expectedAlg string
		wantErr     string
	}{
		{
			name:        "algorithm mismatch",
			token:       func() string { return tokenWithAlg("HS384") },
			expectedAlg: "HS256",
			wantErr:     "does not match",
		},
		{
			// expectedAlg must equal the alg so the HMAC slow path's mismatch
			// check is bypassed and the insecure-algorithm branch is reached.
			name:        "insecure algorithm",
			token:       func() string { return tokenWithAlg("NONE") },
			expectedAlg: "NONE",
			wantErr:     "insecure algorithm",
		},
		{
			name:        "unsupported algorithm",
			token:       func() string { return tokenWithAlg("XYZ999") },
			expectedAlg: "XYZ999",
			wantErr:     "unsupported signing method",
		},
		{
			name: "missing algorithm",
			token: func() string {
				return buildTokenWithHeader(t, `{"typ":"JWT","kid":"abc"}`, `{"sub":"test"}`, "fakesig")
			},
			expectedAlg: "HS256",
			wantErr:     "missing or invalid algorithm",
		},
		{
			name: "empty header",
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
			_, err := ParseWithClaimsHMAC(tt.token(), &claims, key, tt.expectedAlg)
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

// TestSplitTokenEmptySignature covers splitToken's empty-third-segment branch
// ("a.b."): neither the error tables nor the fuzz seeds reached it.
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

// TestResolveFastClaimsFallbackBranches covers resolveFastClaims' two
// decline branches (unregistered algorithm, undecodable claims segment) plus
// the enforceAlg=false bypass.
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

// TestParseClaimsSegmentDecodeError drives the claims-decode failure: a
// structurally valid token whose payload segment is not base64.
func TestParseClaimsSegmentDecodeError(t *testing.T) {
	hdr := base64.RawURLEncoding.EncodeToString(slowPathHeaderBytes("HS256"))
	token := hdr + ".!!!not-base64!!!." + "c2ln"
	keyFunc := func(*Core) (any, error) { return []byte("k"), nil }
	if _, err := ParseWithClaims(token, &map[string]any{}, keyFunc, ""); err == nil {
		t.Error("expected claims-decode failure on the slow path")
	}
}

// TestParseUnverifiedDecodesClaims covers ParseUnverified's success path: the
// payload is decoded into the caller's claims value without any signature
// check. The function returns only an error — no Core is assembled, since the
// sole production caller discards one.
func TestParseUnverifiedDecodesClaims(t *testing.T) {
	hm, err := GetInternalSigningMethod("HS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod failed: %v", err)
	}
	key := []byte("test-secret-key-with-sufficient-length-32bytes")
	tokenString, err := SignTokenHMAC("HS256", map[string]any{"sub": "pu"}, hm, key)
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

// TestParseUnverifiedEmptyHeader covers the errEmptyHeader branch: a token
// whose header segment decodes to an empty JSON object.
func TestParseUnverifiedEmptyHeader(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString([]byte("{}")) + ".e30.c2ln"
	if err := ParseUnverified(token, &map[string]any{}); err != errEmptyHeader {
		t.Errorf("ParseUnverified(empty header) err = %v, want errEmptyHeader", err)
	}
}

// TestVerifyAndReturnHMACDefensiveBranch covers the non-HMAC-method guard in
// verifyAndReturnHMAC: unreachable via the public paths, but the pooled Core
// must still be released rather than dropped.
func TestVerifyAndReturnHMACDefensiveBranch(t *testing.T) {
	rsaMethod, err := GetInternalSigningMethod("RS256")
	if err != nil {
		t.Fatalf("GetInternalSigningMethod(RS256) failed: %v", err)
	}
	token := newPooledCore("a.b", "c", "HS256", &map[string]any{})
	core, err := verifyAndReturnHMAC(token, "a", "b", "c", rsaMethod, []byte("k"))
	if err == nil {
		t.Error("verifyAndReturnHMAC with a non-HMAC method should fail")
	}
	if core != nil {
		ReleaseCore(core)
		t.Error("verifyAndReturnHMAC must return a nil Core on the defensive branch")
	}
}

// TestBuildSigningStringRegrowsPoolBuffer covers buildSigningString's grow
// branch (signing string longer than the pooled buffer's 512-byte initial
// capacity) and the aliasing contract: the string views the caller's buffer.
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

// TestTokenSizeCapBoundary pins maxTokenLength's exact edges: a VALID token of
// exactly maxTokenLength chars parses (the guard is a strict greater-than and
// must not reject legal large tokens), junk at exactly maxTokenLength passes
// the size check and fails on format, and maxTokenLength+1 is the smallest
// size-guard rejection. The size is split across header (big kid) and payload
// (big pad) because a single segment is itself capped at maxSegmentLength;
// the 43-char HS256 signature (not a multiple of 4) lets the loop land on the
// exact cap.
func TestTokenSizeCapBoundary(t *testing.T) {
	key := []byte("test-secret-key-with-sufficient-length-32bytes")
	target := maxTokenLength

	// Both raw segments stay under maxDecodedSize (65536); tune the header's
	// kid padding in +3-byte steps (+4 base64 chars) until the total reaches
	// the target exactly.
	payload := `{"sub":"cap","pad":"` + strings.Repeat("p", 40000) + `"}`
	var token string
	for kid := 30000; ; kid += 3 {
		header := `{"kid":"` + strings.Repeat("k", kid) + `","alg":"HS256","typ":"JWT"}`
		headerB64 := base64.RawURLEncoding.EncodeToString([]byte(header))
		payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
		signingString := headerB64 + "." + payloadB64
		var sig [64]byte
		n, err := hmacHS256.SignToHMAC(sig[:], signingString, key)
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
	core, err := ParseWithClaimsHMAC(token, &claims, key, "HS256")
	if err != nil {
		t.Fatalf("valid token at %d chars must parse, err = %v", target, err)
	}
	ReleaseCore(core)

	// Junk at exactly maxTokenLength passes the size guard and fails on FORMAT.
	if _, err := ParseWithClaimsHMAC(strings.Repeat("a", maxTokenLength), &claims, key, "HS256"); err == nil ||
		!strings.Contains(err.Error(), "invalid token format") {
		t.Errorf("junk at exactly maxTokenLength must fail on format, not size, err = %v", err)
	}

	// len == maxTokenLength+1 is the smallest size-guard rejection.
	_, err = ParseWithClaimsHMAC(strings.Repeat("a", maxTokenLength+1), &claims, key, "HS256")
	if !errors.Is(err, errTokenTooLarge) {
		t.Errorf("maxTokenLength+1: errors.Is(err, errTokenTooLarge) = false, err = %v", err)
	}
	if err := ParseUnverified(strings.Repeat("a", maxTokenLength+1), &claims); !errors.Is(err, errTokenTooLarge) {
		t.Errorf("ParseUnverified maxTokenLength+1: errors.Is(err, errTokenTooLarge) = false, err = %v", err)
	}
}
