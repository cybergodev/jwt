package jwt

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// JSON encoding tests for the public claim surface:
// the NumericDate and StringOrSlice wire formats,
// the registered-claims auto-fill on the create path,
// the Claims fast codec (differential suite vs encoding/json, plus its fuzz target),
// and the claims sync.Pool reset contract.

// --- Claim types: NumericDate / StringOrSlice / registered defaults ---

func TestNumericDateMarshalJSON(t *testing.T) {
	tests := []struct {
		name     string
		date     NumericDate
		expected string
	}{
		{"zero time returns null", NumericDate{}, "null"},
		{"valid timestamp", NewNumericDate(time.Unix(1609459200, 0)), "1609459200"},
		{"max valid timestamp", NewNumericDate(time.Unix(253402300799, 0)), "253402300799"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(&tt.date)
			if err != nil {
				t.Fatalf("Failed to marshal: %v", err)
			}
			if string(data) != tt.expected {
				t.Errorf("Marshal() = %s, want %s", string(data), tt.expected)
			}
		})
	}
}

// TestNumericDateMarshalJSONOutOfRange pins the fail-closed contract for non-zero out-of-range dates:
// they are marshal errors, never a silent "null". Null would decode back to the zero time —
// for an exp claim that means a created token would silently never expire.
func TestNumericDateMarshalJSONOutOfRange(t *testing.T) {
	outOfRange := []NumericDate{
		{Time: time.Unix(-100, 0)},                 // pre-1970
		{Time: time.Unix(999999999999, 0)},         // far future
		NewNumericDate(time.Unix(253402300800, 0)), // one second past max
	}
	for _, date := range outOfRange {
		data, err := json.Marshal(&date)
		if err == nil {
			t.Errorf("Marshal(%v) = %s, want an out-of-range error", date, data)
		}
		if data != nil {
			t.Errorf("Marshal(%v) returned bytes %s alongside the error", date, data)
		}
	}
	// The zero time keeps emitting null (absent exp/nbf/iat on the wire).
	data, err := json.Marshal(&NumericDate{})
	if err != nil || string(data) != "null" {
		t.Errorf("Marshal(zero) = (%s, %v), want (null, nil)", data, err)
	}
}

func TestNumericDateUnmarshalJSON(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantUnix  int64
		wantZero  bool
		wantError bool
	}{
		{"valid timestamp", "1609459200", 1609459200, false, false},
		{"zero is valid", "0", 0, false, false},
		{"max valid timestamp", "253402300799", 253402300799, false, false},
		{"one past max valid timestamp", "253402300800", 0, false, true},
		{"null value", "null", 0, true, false},
		{"empty string", `""`, 0, true, false},
		{"quoted timestamp", `"1609459200"`, 1609459200, false, false},
		{"quoted null", `"null"`, 0, true, false},
		{"quoted padded timestamp", `" 1609459200 "`, 0, false, true},
		{"trailing garbage", `"1609459200x"`, 0, false, true},
		{"invalid format", `"not-a-number"`, 0, false, true},
		{"negative timestamp", "-1", 0, false, true},
		{"negative zero", "-0", 0, false, true},
		{"exceeds max timestamp", "999999999999", 0, false, true},
		{"int64 overflow", "9223372036854775808", 0, false, true},
		{"int64 overflow with trailing digits", "99999999999999999999", 0, false, true},
		{"empty bytes", "", 0, false, true},
		{"float string", "1609459200.5", 0, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var nd NumericDate
			err := json.Unmarshal([]byte(tt.input), &nd)

			if tt.wantError {
				if err == nil {
					t.Error("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if tt.wantZero {
				if !nd.IsZero() {
					t.Error("Expected zero time")
				}
			} else {
				if nd.Unix() != tt.wantUnix {
					t.Errorf("Unix() = %d, want %d", nd.Unix(), tt.wantUnix)
				}
			}
		})
	}
}

// (TestNumericDateRoundTrip removed:
// a pure happy-path subset of the MarshalJSON/UnmarshalJSON tables above —
// all three timestamps appear there.)

func TestStringOrSliceUnmarshalJSON(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []string
		wantNil bool
	}{
		{"single string", `"api-v1"`, []string{"api-v1"}, false},
		{"string array", `["api-v1","api-v2"]`, []string{"api-v1", "api-v2"}, false},
		{"escaped string falls back to stdlib", `"a\"b"`, []string{`a"b`}, false},
		{"escaped unicode string", "\"a\\u0041b\"", []string{"aAb"}, false},
		{"non-ASCII string", `"日本語"`, []string{"日本語"}, false},
		{"array with escaped element", `["a\"b","c"]`, []string{`a"b`, "c"}, false},
		{"array with non-ASCII element", `["日","en"]`, []string{"日", "en"}, false},
		{"null value", `null`, nil, true},
		{"empty array", `[]`, []string{}, false},
		{"empty string", `""`, []string{""}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sos StringOrSlice
			if err := json.Unmarshal([]byte(tt.input), &sos); err != nil {
				t.Fatalf("Failed to unmarshal: %v", err)
			}

			if tt.wantNil {
				if sos != nil {
					t.Errorf("Expected nil, got %v", sos)
				}
				return
			}

			if len(sos) != len(tt.want) {
				t.Fatalf("Length: got %d, want %d", len(sos), len(tt.want))
			}
			for i, v := range sos {
				if v != tt.want[i] {
					t.Errorf("Element %d: got %q, want %q", i, v, tt.want[i])
				}
			}
		})
	}
}

func TestStringOrSliceUnmarshalErrors(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"invalid JSON in string", `"unterminated`},
		{"invalid JSON in array", `[1,2,3]`},
		{"number instead of string/array", `123`},
		{"object instead of string/array", `{"key":"value"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sos StringOrSlice
			if err := json.Unmarshal([]byte(tt.input), &sos); err == nil {
				t.Error("Expected error")
			}
		})
	}
}

// TestStringOrSliceUnmarshalEmptyBytes pins the len(b)==0 branch,
// which encoding/json can never trigger (it validates non-empty input first) —
// only a direct call reaches it.
func TestStringOrSliceUnmarshalEmptyBytes(t *testing.T) {
	sos := StringOrSlice{"pre"}
	if err := sos.UnmarshalJSON(nil); err != nil {
		t.Fatalf("UnmarshalJSON(nil) err = %v, want nil", err)
	}
	if sos != nil {
		t.Errorf("UnmarshalJSON(nil) = %v, want nil", sos)
	}
}

func TestStringOrSliceMarshalJSON(t *testing.T) {
	tests := []struct {
		name string
		sos  StringOrSlice
		want string
	}{
		{"nil marshals to null", nil, "null"},
		{"empty marshals to array", StringOrSlice{}, "[]"},
		{"single element marshals to string", StringOrSlice{"api-v1"}, `"api-v1"`},
		{"multiple elements marshals to array", StringOrSlice{"api-v1", "api-v2"}, `["api-v1","api-v2"]`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(tt.sos)
			if err != nil {
				t.Fatalf("Failed to marshal: %v", err)
			}
			if string(data) != tt.want {
				t.Errorf("Marshal() = %s, want %s", string(data), tt.want)
			}
		})
	}
}

func TestRegisteredClaimsFields(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	claims := Claims{UserID: "test_user", Username: "test"}
	token, err := processor.Create(&claims)
	if err != nil {
		t.Fatalf("Failed to create token: %v", err)
	}

	parsedClaims, err := processor.Parse(token)
	if err != nil {
		t.Fatalf("Token parse failed: %v", err)
	}

	if parsedClaims.IssuedAt.IsZero() {
		t.Error("IssuedAt should be set automatically")
	}
	if parsedClaims.ExpiresAt.IsZero() {
		t.Error("ExpiresAt should be set automatically")
	}
	if parsedClaims.ID == "" {
		t.Error("ID (jti) should be set automatically")
	}
}

func TestSigningMethodClassification(t *testing.T) {
	tests := []struct {
		name    string
		method  SigningMethod
		isHMAC  bool
		isAsym  bool
		isValid bool
	}{
		{"HS256", SigningMethodHS256, true, false, true},
		{"HS384", SigningMethodHS384, true, false, true},
		{"HS512", SigningMethodHS512, true, false, true},
		{"RS256", SigningMethodRS256, false, true, true},
		{"RS384", SigningMethodRS384, false, true, true},
		{"RS512", SigningMethodRS512, false, true, true},
		{"ES256", SigningMethodES256, false, true, true},
		{"ES384", SigningMethodES384, false, true, true},
		{"ES512", SigningMethodES512, false, true, true},
		{"EdDSA", SigningMethodEdDSA, false, true, true},
		{"Invalid", SigningMethod("INVALID"), false, false, false},
		{"Empty", SigningMethod(""), false, false, false},
		{"None", SigningMethod("none"), false, false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.method.isHMAC() != tt.isHMAC {
				t.Errorf("isHMAC() = %v, want %v", tt.method.isHMAC(), tt.isHMAC)
			}
			if tt.method.isAsymmetric() != tt.isAsym {
				t.Errorf("isAsymmetric() = %v, want %v", tt.method.isAsymmetric(), tt.isAsym)
			}
			if tt.method.isValid() != tt.isValid {
				t.Errorf("isValid() = %v, want %v", tt.method.isValid(), tt.isValid)
			}
		})
	}
}

// --- Claims fast codec: differential suite vs encoding/json ---

// Differential tests for the Claims JSON fast paths (claims_json.go).
//
// The fast encoder/decoder must be indistinguishable from encoding/json's reflection path:
// same bytes out, same values and errors in.
// Every test below compares the two implementations directly;
// the fuzz target extends the comparison to arbitrary inputs.

// marshalViaReflection encodes claims with encoding/json's reflection path by stripping Claims' own MarshalJSON via a method-less alias.
func marshalViaReflection(c *Claims) ([]byte, error) {
	type claimsAlias Claims
	return json.Marshal((*claimsAlias)(c))
}

// unmarshalViaReflection decodes payload with pure reflection (no Claims.UnmarshalJSON),
// the reference for the fast decoder.
func unmarshalViaReflection(data []byte) (Claims, error) {
	type claimsAlias Claims
	var c claimsAlias
	err := json.Unmarshal(data, &c)
	return Claims(c), err
}

func TestClaimsMarshalDifferential(t *testing.T) {
	now := time.Unix(1750000000, 0).UTC()
	cases := []struct {
		name   string
		claims Claims
	}{
		{"zero", Claims{}},
		{"minimal", Claims{UserID: "user123"}},
		{"built-in fields", Claims{
			UserID: "user123", Username: "alice", Role: "admin",
			SessionID: "sess-1", ClientID: "client-9",
		}},
		{"full", Claims{
			UserID: "u1", Username: "alice", Role: "admin",
			Permissions: []string{"read", "write"},
			Scopes:      []string{"email", "profile"},
			Extra: map[string]any{
				"str":    "v",
				"list":   []string{"a", "b"},
				"num":    42,
				"bignum": int64(1) << 40,
				"flag":   true,
				"null":   nil,
				"flt":    3.5,
			},
			SessionID: "s1", ClientID: "c1",
			RegisteredClaims: RegisteredClaims{
				Issuer: "iss", Subject: "sub",
				Audience:  StringOrSlice{"a1"},
				ExpiresAt: NewNumericDate(now.Add(time.Hour)),
				NotBefore: NewNumericDate(now),
				IssuedAt:  NewNumericDate(now),
				ID:        "tok_abc",
				TokenType: TokenTypeAccess,
			},
		}},
		{"multi audience", Claims{
			RegisteredClaims: RegisteredClaims{Audience: StringOrSlice{"a1", "a2"}},
		}},
		{"multi audience after prior field", Claims{
			UserID:           "u1",
			RegisteredClaims: RegisteredClaims{Audience: StringOrSlice{"a1", "a2"}},
		}},
		{"empty audience slice", Claims{
			RegisteredClaims: RegisteredClaims{Audience: StringOrSlice{}},
		}},
		{"empty slices are omitted", Claims{
			Permissions: []string{},
			Scopes:      nil,
			Extra:       map[string]any{},
		}},
		{"strings needing escapes", Claims{
			UserID:    `quote"backslash\less<greater>amp&`,
			Username:  "tab\tnl\ncr\rctl\x01",
			Role:      "\x7f",      // DEL: not escaped by encoding/json
			SessionID: "日本語emoji🎉", // non-ASCII → stdlib escaping
		}},
		{"u2028", Claims{UserID: "a b"}},
		{"empty strings are omitted", Claims{
			UserID: "", Username: "", Role: "",
		}},
		{"extra nil slice value", Claims{
			Extra: map[string]any{"k": []string(nil)},
		}},
		{"extra empty string slice", Claims{
			Extra: map[string]any{"k": []string{}},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fast, err := json.Marshal(&tc.claims)
			if err != nil {
				t.Fatalf("fast marshal failed: %v", err)
			}
			want, err := marshalViaReflection(&tc.claims)
			if err != nil {
				t.Fatalf("reflection marshal failed: %v", err)
			}
			if string(fast) != string(want) {
				t.Fatalf("marshal mismatch:\n fast: %s\n  ref: %s", fast, want)
			}
		})
	}
}

// TestClaimsMarshalOutOfRangeDateErrors pins the fail-closed date contract at the Claims level:
// a non-zero out-of-range exp/nbf/iat must fail BOTH the fast appender and the reflection path with the range error,
// never emit a silent "null" (which would decode to an absent claim — for exp,
// a token that never expires).
func TestClaimsMarshalOutOfRangeDateErrors(t *testing.T) {
	outOfRange := func() NumericDate {
		return NewNumericDate(time.Unix(maxValidTimestamp+1, 0).UTC())
	}
	for _, tc := range []struct {
		name   string
		claims Claims
	}{
		{"exp", Claims{RegisteredClaims: RegisteredClaims{ExpiresAt: outOfRange()}}},
		{"nbf", Claims{RegisteredClaims: RegisteredClaims{NotBefore: outOfRange()}}},
		{"iat", Claims{RegisteredClaims: RegisteredClaims{IssuedAt: outOfRange()}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := json.Marshal(&tc.claims); err == nil || !strings.Contains(err.Error(), "out of representable range") {
				t.Errorf("AppendJSON path: err = %v, want out-of-range error", err)
			}
			if _, err := marshalViaReflection(&tc.claims); err == nil || !strings.Contains(err.Error(), "out of representable range") {
				t.Errorf("reflection path: err = %v, want out-of-range error", err)
			}
		})
	}
	// And the end-to-end security consequence:
	// Create must reject the claims rather than mint a token with a null exp (a never-expiring credential).
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup
	if _, err := p.Create(&Claims{
		UserID:           "u1",
		RegisteredClaims: RegisteredClaims{ExpiresAt: outOfRange()},
	}); err == nil {
		t.Error("Create with out-of-range ExpiresAt must fail")
	}
}

// TestClaimsMarshalPinsCanonicalOutput pins the exact wire format for one representative claim set,
// so accidental format changes surface even if both implementations drift together.
func TestClaimsMarshalPinsCanonicalOutput(t *testing.T) {
	c := Claims{
		UserID: "u1", Username: "alice", Role: "admin",
		RegisteredClaims: RegisteredClaims{
			Audience:  StringOrSlice{"aud1"},
			ExpiresAt: NewNumericDate(time.Unix(1750000000, 0).UTC()),
			IssuedAt:  NewNumericDate(time.Unix(1750000000, 0).UTC()),
			ID:        "tok_1",
			TokenType: TokenTypeAccess,
		},
	}
	b, err := json.Marshal(&c)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"user_id":"u1","username":"alice","role":"admin","aud":"aud1","exp":1750000000,"nbf":null,"iat":1750000000,"jti":"tok_1","token_type":"access"}`
	if string(b) != want {
		t.Fatalf("canonical output changed:\n got: %s\nwant: %s", b, want)
	}
}

func TestClaimsUnmarshalDifferential(t *testing.T) {
	cases := []string{
		// Structure and whitespace.
		`{}`,
		` { "user_id" : "u1" } `,
		"{\n\t\"user_id\":\t\"u1\"\r\n}",
		`{"user_id":"u1","username":"alice","role":"admin"}`,
		// All built-in fields.
		`{"user_id":"u1","username":"alice","role":"admin","permissions":["read","write"],"scopes":["email"],"extra":{"k":"v","n":1},"session_id":"s","client_id":"c","iss":"i","sub":"sub","aud":"a","exp":1750000000,"nbf":1750000000,"iat":1750000000,"jti":"j","token_type":"access"}`,
		// null handling.
		`null`,
		`{"exp":null,"nbf":null,"iat":null}`,
		`{"user_id":null}`,
		`{"permissions":null,"scopes":null,"extra":null,"aud":null}`,
		// Escapes in values (fast path must decline these to stdlib).
		`{"username":"a\"b"}`,
		`{"username":"a\\b"}`,
		"{\"username\":\"a\\u0041b\"}",
		`{"username":"a\/b"}`,
		`{"username":"日本語"}`,
		`{"username":"del\x7f"}`,
		`{"username":"ctl` + "\x01" + `ctl"}`,
		// Escaped KEY that decodes to a known field name.
		"{\"\\u0075ser_id\":\"x\"}",
		// Numbers.
		`{"exp":0}`,
		`{"exp":123}`,
		`{"exp":-1}`,
		`{"exp":1.5}`,
		`{"exp":1e3}`,
		`{"exp":17500000000000000000}`, // int64 overflow
		`{"exp":99999999999999}`,       // > maxValidTimestamp
		`{"exp":"1750000000"}`,         // quoted timestamp (supported)
		`{"exp":"abc"}`,
		// Wrong types (stdlib owns the type errors).
		`{"user_id":5}`,
		`{"user_id":true}`,
		`{"user_id":[]}`,
		`{"user_id":{}}`,
		`{"exp":true}`,
		`{"aud":5}`,
		`{"aud":["a",5]}`,
		`{"permissions":"notanarray"}`,
		`{"permissions":[1,2]}`,
		// String-array and extra-map fast paths.
		`{"permissions":["p1","p2","p3"]}`,
		`{"permissions":[]}`,
		`{"permissions":["p1",]}`,
		`{"permissions":["esc\"q"]}`,
		`{"scopes":["s1","s2"]}`,
		`{"extra":{"s":"v","arr":["a","b"],"f":3.5,"i":42,"t":true,"f2":false,"n":null}}`,
		`{"extra":{}}`,
		`{"extra":{"nested":{"deep":1}}}`,
		`{"extra":{"mixed":[1,"a"]}}`,
		"{\"extra\":{\"esc\":\"a\\u0041b\"}}",
		`{"extra":{"num":1e999}}`,      // float64 overflow: stdlib errors
		`{"extra":{"num":1e-999}}`,     // underflow: stdlib errors too
		`{"extra":{"num":1e-320}}`,     // subnormal: both accept
		`{"extra":{"num":01}}`,         // invalid number: stdlib errors
		`{"extra":{"Whitespace":"x"}}`, // folded extra keys are literal map keys
		// Unknown fields are ignored; their values must still scan legally.
		`{"unknown":123}`,
		`{"unknown":null}`,
		`{"unknown":{"nested":[1,2,{"deep":true},["x"]]}}`,
		`{"UNKNOWN":"case sensitive"}`,
		`{"user_id_extra":"prefix not field"}`,
		// Duplicate keys: last wins.
		`{"user_id":"a","user_id":"b"}`,
		`{"exp":1,"exp":1750000000}`,
		`{"extra":{"a":1},"extra":{"b":2}}`,
		// Case-insensitive field matching (encoding/json folds keys).
		`{"Aud":["0","00000000"]}`,
		`{"USER_ID":"upper"}`,
		`{"UserId":"mixed"}`,
		`{"EXP":1750000000}`,
		`{"Token_Type":"access"}`,
		`{"aud":"x","AUD":"y"}`, // folded duplicate: last wins
		// Non-ASCII key folding corner cases (EqualFold 'ſ' ↔ 's').
		"{\"\xc5\xbfub\":\"x\"}", // ſub folds to sub under EqualFold
		"{\"user_id_longer_than_any_field_key\":\"x\",\"user_id\":\"y\"}",
		// StringOrSlice fallbacks inside aud (escaped / non-ASCII values).
		`{"aud":"a\"b"}`,
		`{"aud":"日本語"}`,
		`{"aud":["x","日"]}`,
		`{"aud":["x","a\"b"]}`,
		// Plain and null aud: the plain single-string fast path in setClaimField (slab-backed,
		// no fresh allocation) must decode identically to StringOrSlice.UnmarshalJSON,
		// and null must leave Audience nil like the stdlib decode.
		`{"aud":"plain"}`,
		`{"aud":""}`,
		`{"aud":null}`,
		// Number spellings the scanner must accept or decline identically.
		`{"extra":{"k":1E5}}`,
		`{"extra":{"k":-0}}`,
		`{"extra":{"k":0e0}}`,
		// Malformed JSON — errors must match stdlib's.
		``,
		`   `,
		`{`,
		`}`,
		`{"a"}`,
		`{"a":}`,
		`{,}`,
		`{"a":1,}`,
		`{"a":1} {"b":2}`,
		`{"a":1} trailing`,
		`[1,2]`,
		`"string"`,
		`123`,
		`true`,
		`false`,
		`{"a":01}`,  // leading zero
		`{"a":+1}`,  // plus sign
		`{"a":.5}`,  // bare fraction
		`{"a":1.}`,  // digit required after dot
		`{"a":1e}`,  // digit required after e
		`{"a":1e+}`, // digit required after sign
		`{"a":-}`,   // digit required after minus
		`{"a":tru}`, // truncated literal
		`{"a":truex}`,
		`{"a":[1,]}`,                     // trailing comma in array
		`{"a":"""}`,                      // empty then junk
		`{"a":"unterm`,                   // unterminated string
		`{"a":"bad\q"}`,                  // invalid escape
		`{"a":"bad\u00"}`,                // short unicode escape
		`{"a":"ctl` + "\x01" + `"}`,      // raw control byte in string
		`{"a":"bad utf8` + "\xff" + `"}`, // invalid UTF-8: stdlib rejects on unquote
		`{"a":` + strings.Repeat("[", 50) + strings.Repeat("]", 50) + `}`, // deep-ish nesting
		// token_type with a non-canonical value takes the generic string path.
		`{"token_type":"weird"}`,
		"{\"token_type\":\"\\u0061ccess\"}", // escaped 'a': fast path declines, stdlib decodes
		// Empty string values: slabString("") boundary.
		`{"sub":"","jti":""}`,
		// scopes declines mirror permissions.
		`{"scopes":"notanarray"}`,
		`{"scopes":[1,2]}`,
		// Extra-object scanner edges: malformed keys/colons/separators and truncations (both implementations must agree on the error).
		`{"extra":{1:2}}`,
		`{"extra":{"a" 1}}`,
		`{"extra":{"a":`,
		`{"extra":{"a":1`,
		`{"extra":{"a":1;}}`,
		`{"extra":{"a":"b","c"}}`,
		`{"extra":{"a":nul}}`,
		`{"extra":{"a":-}}`,
		// Escaped key inside extra: fast scan declines, stdlib decodes the key.
		"{\"extra\":{\"\\u0041\":\"v\"}}",
		// Truncated or junk-separated array after a valid element.
		`{"permissions":["a"`,
		`{"permissions":["a" }`,
	}

	for _, payload := range cases {
		name := payload
		if len(name) > 48 {
			name = name[:48] + "…"
		}
		t.Run(name, func(t *testing.T) {
			var fast Claims
			errFast := json.Unmarshal([]byte(payload), &fast)

			ref, errRef := unmarshalViaReflection([]byte(payload))

			// Error agreement (both nil or both non-nil with identical text).
			switch {
			case errFast == nil && errRef != nil:
				t.Fatalf("fast accepted, reflection rejected: %v\npayload: %q", errRef, payload)
			case errFast != nil && errRef == nil:
				t.Fatalf("fast rejected (%v), reflection accepted\npayload: %q", errFast, payload)
			case errFast != nil:
				if errFast.Error() != errRef.Error() {
					t.Fatalf("error mismatch:\n fast: %v\n  ref: %v\npayload: %q", errFast, errRef, payload)
				}
				return
			}

			// Value agreement.
			if !reflect.DeepEqual(fast, ref) {
				t.Fatalf("decode mismatch:\n fast: %+v\n  ref: %+v\npayload: %q", fast, ref, payload)
			}

			// Round-trip:
			// re-encoding the fast-decoded claims must equal re-encoding the reference decode.
			fastJSON, err := json.Marshal(&fast)
			if err != nil {
				t.Fatal(err)
			}
			refJSON, err := json.Marshal(&ref)
			if err != nil {
				t.Fatal(err)
			}
			if string(fastJSON) != string(refJSON) {
				t.Fatalf("re-encode mismatch:\n fast: %s\n  ref: %s", fastJSON, refJSON)
			}
		})
	}
}

// TestClaimsUnmarshalPreservesAbsentFields pins the stdlib semantics the RefreshInto path depends on:
// decoding into a non-zero Claims overwrites only the fields present in the payload.
func TestClaimsUnmarshalPreservesAbsentFields(t *testing.T) {
	c := Claims{
		UserID: "keep-me",
		Role:   "admin",
		RegisteredClaims: RegisteredClaims{
			Issuer:    "keep-iss",
			ExpiresAt: NewNumericDate(time.Unix(1800000000, 0).UTC()),
		},
	}
	payload := `{"username":"new"}`
	if err := json.Unmarshal([]byte(payload), &c); err != nil {
		t.Fatal(err)
	}
	if c.UserID != "keep-me" || c.Role != "admin" || c.Issuer != "keep-iss" {
		t.Fatalf("absent fields were clobbered: %+v", c)
	}
	if c.Username != "new" {
		t.Fatalf("present field not decoded: %+v", c)
	}
	if c.ExpiresAt.Unix() != 1800000000 {
		t.Fatalf("absent exp was clobbered: %+v", c)
	}
}

// TestAppendJSONAppends verifies the append contract: existing bytes are preserved,
// output continues from the end.
func TestAppendJSONAppends(t *testing.T) {
	c := Claims{UserID: "u1"}
	dst := []byte("prefix:")
	out, err := c.AppendJSON(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), "prefix:") {
		t.Fatalf("prefix clobbered: %s", out)
	}
	fresh, err := json.Marshal(&c)
	if err != nil {
		t.Fatal(err)
	}
	if string(out[len(dst):]) != string(fresh) {
		t.Fatalf("appended bytes differ from MarshalJSON:\n got: %s\nwant: %s", out[len(dst):], fresh)
	}
}

// TestAppendJSONExtraMarshalError verifies unsupported Extra values surface the same failure the reflection encoder produced.
func TestAppendJSONExtraMarshalError(t *testing.T) {
	c := Claims{Extra: map[string]any{"bad": make(chan int)}}
	if _, err := json.Marshal(&c); err == nil {
		t.Fatal("expected marshal error for channel value")
	}
}

// Direct unit tests for the scanner primitives.
// The differential tests above prove the fast path matches encoding/json end-to-end;
// these tables pin the individual decline/error branches that the end-to-end inputs reach only incidentally,
// so a regression cannot hide behind a coincidental fallback.

// TestUnmarshalFastDeclines drives unmarshalFast directly and asserts the fallback sentinel for structurally-doubtful inputs,
// and nil for inputs the scanner fully handles.
func TestUnmarshalFastDeclines(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		wantErr bool // true: errClaimsJSONFallback; false: nil
	}{
		{"empty", "", true},
		{"whitespace only", "  ", true},
		{"not an object", `[1,2]`, true},
		{"unterminated object", `{`, true},
		{"missing value", `{"a":}`, true},
		{"missing colon", `{"a"}`, true},
		{"trailing garbage after object", `{} x`, true},
		{"trailing garbage after value", `{"a":1} {"b":2}`, true},
		{"trailing comma", `{"a":1,}`, true},
		{"leading comma", `{,}`, true},
		{"value ends at EOF", `{"a":`, true},
		{"complete value ends at EOF", `{"a":1`, true},
		{"junk after object value", `{"a":1 x`, true},
		{"key ends at EOF", `{"a`, true},
		{"colon then EOF", `{"a":`, true},
		{"empty object", `{}`, false},
		{"known field", `{"user_id":"u1"}`, false},
		{"unknown long key", `{"user_id_longer_than_any_field_key":1}`, false},
		{"whitespace padded", ` { "user_id" : "u1" } `, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var c Claims
			err := c.unmarshalFast([]byte(tc.payload))
			if tc.wantErr && err != errClaimsJSONFallback {
				t.Fatalf("unmarshalFast(%q) err = %v, want errClaimsJSONFallback", tc.payload, err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unmarshalFast(%q) err = %v, want nil", tc.payload, err)
			}
		})
	}
}

// TestScanJSONString pins the string scanner's structural rejections and the plain classification (true exactly when the string is escape-free ASCII —
// the flag string consumers rely on to skip their own content re-scan).
func TestScanJSONString(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		wantEnd   int  // 0: expected error
		wantErr   bool // true when an error is expected
		wantPlain bool
	}{
		{"plain", `"abc"`, 5, false, true},
		{"empty", `""`, 2, false, true},
		{"escaped quote", `"a\"b"`, 6, false, false},
		{"escaped backslash", `"a\\b"`, 6, false, false},
		{"unicode escape", "\"a\\u0041b\"", 10, false, false},
		{"non-ascii byte", "\"a\xc3\xa9b\"", 6, false, false},
		{"short unicode escape", "\"a\\u00\"", 0, true, false},
		{"invalid escape", `"a\qb"`, 0, true, false},
		{"raw control byte", "\"a\x01b\"", 0, true, false},
		{"unterminated", `"abc`, 0, true, false},
		{"dangling backslash", `"abc\`, 0, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			end, plain, err := scanJSONString([]byte(tc.input), 0)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("scanJSONString(%q) = %d, want error", tc.input, end)
				}
				return
			}
			if err != nil {
				t.Fatalf("scanJSONString(%q) err = %v", tc.input, err)
			}
			if end != tc.wantEnd {
				t.Fatalf("scanJSONString(%q) = %d, want %d", tc.input, end, tc.wantEnd)
			}
			if plain != tc.wantPlain {
				t.Fatalf("scanJSONString(%q) plain = %v, want %v", tc.input, plain, tc.wantPlain)
			}
		})
	}
}

// TestScanJSONNumber pins the RFC 8259 grammar enforcement: accepted forms return an end index;
// every invalid form declines with the fallback error.
func TestScanJSONNumber(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantEnd int
		wantErr bool
	}{
		{"zero", "0", 1, false},
		{"negative zero", "-0", 2, false},
		{"integer", "123", 3, false},
		{"negative integer", "-123", 4, false},
		{"fraction", "1.5", 3, false},
		{"exponent", "1e5", 3, false},
		{"capital exponent", "1E5", 3, false},
		{"signed exponent", "1e+5", 4, false},
		{"negative exponent", "1.5e-10", 7, false},
		{"fraction then exponent", "0.5e3", 5, false},
		{"number then comma", "12,", 2, false},
		{"number then space", "12 ", 2, false},
		{"leading zero stops after first 0", "01", 1, false},
		{"double zero stops after first 0", "00", 1, false},
		{"lone minus", "-", 0, true},
		{"digit after dot missing", "1.", 0, true},
		{"bare fraction", ".5", 0, true},
		{"digit after e missing", "1e", 0, true},
		{"digit after sign missing", "1e+", 0, true},
		{"trailing junk halts scan", "1x", 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			end, err := scanJSONNumber([]byte(tc.input), 0)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("scanJSONNumber(%q) = %d, want error", tc.input, end)
				}
				return
			}
			if err != nil {
				t.Fatalf("scanJSONNumber(%q) err = %v", tc.input, err)
			}
			if end != tc.wantEnd {
				t.Fatalf("scanJSONNumber(%q) = %d, want %d", tc.input, end, tc.wantEnd)
			}
		})
	}
}

// TestScanJSONValueDepthLimit verifies nesting beyond encoding/json's limit declines rather than recursing:
// the payload is structurally brace-matched, so only the depth guard can stop the scan.
func TestScanJSONValueDepthLimit(t *testing.T) {
	deep := strings.Repeat("[", maxJSONDepth+2) + strings.Repeat("]", maxJSONDepth+2)
	if _, err := scanJSONValue([]byte(deep), 0, 0); err != errClaimsJSONFallback {
		t.Fatalf("deep nesting: err = %v, want errClaimsJSONFallback", err)
	}
}

// TestScanJSONLiteral pins the literal matcher: full match advances, any mismatch (truncation,
// wrong letter, trailing garbage) declines.
func TestScanJSONLiteral(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		lit     string
		wantEnd int
		wantErr bool
	}{
		{"true", "true", "true", 4, false},
		{"false", "false", "false", 5, false},
		{"null", "null", "null", 4, false},
		{"literal then more", "truex", "true", 4, false},
		{"truncated", "tru", "true", 0, true},
		{"wrong letter", "trne", "true", 0, true},
		{"empty input", "", "true", 0, true},
		{"empty literal matches empty", "", "", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			end, err := scanJSONLiteral([]byte(tc.input), 0, tc.lit)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("scanJSONLiteral(%q, %q) = %d, want error", tc.input, tc.lit, end)
				}
				return
			}
			if err != nil {
				t.Fatalf("scanJSONLiteral(%q, %q) err = %v", tc.input, tc.lit, err)
			}
			if end != tc.wantEnd {
				t.Fatalf("scanJSONLiteral(%q, %q) = %d, want %d", tc.input, tc.lit, end, tc.wantEnd)
			}
		})
	}
}

// TestScanJSONValueStructure drives every structural guard of the recursive value scanner directly:
// each malformed input must decline with the fallback sentinel,
// and each well-formed input must report its exact end.
func TestScanJSONValueStructure(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantEnd int
		wantErr bool
	}{
		// Well-formed values.
		{"string", `"ab"`, 4, false},
		{"number", "12", 2, false},
		{"true", "true", 4, false},
		{"false", "false", 5, false},
		{"null", "null", 4, false},
		{"empty object", `{}`, 2, false},
		{"object", `{"a":1,"b":[2]}`, 15, false},
		{"object with space", `{ "a" : 1 }`, 11, false},
		{"empty array", `[]`, 2, false},
		{"array", `[1,"a",true]`, 12, false},
		{"nested array", `[[1],[2]]`, 9, false},
		{"value followed by another", `1 2`, 1, false},
		// Object structure guards.
		{"object EOF after open brace", `{`, 0, true},
		{"object non-string key", `{x:1}`, 0, true},
		{"object EOF after key", `{"a"`, 0, true},
		{"object missing colon", `{"a" 1}`, 0, true},
		{"object EOF after colon", `{"a":`, 0, true},
		{"object EOF after value", `{"a":1`, 0, true},
		{"object EOF after comma", `{"a":1,`, 0, true},
		{"object junk after value", `{"a":1 x}`, 0, true},
		// Array structure guards.
		{"array EOF after open bracket", `[`, 0, true},
		{"array EOF after value", `[1`, 0, true},
		{"array EOF after comma", `[1,`, 0, true},
		{"array junk after value", `[1 x]`, 0, true},
		{"array trailing comma reads ] as value", `[1,]`, 0, true},
		// Non-value start.
		{"unexpected byte", `x`, 0, true},
		{"closing bracket is not a value", `]`, 0, true},
		{"closing brace is not a value", `}`, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			end, err := scanJSONValue([]byte(tc.input), 0, 0)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("scanJSONValue(%q) = %d, want error", tc.input, end)
				}
				return
			}
			if err != nil {
				t.Fatalf("scanJSONValue(%q) err = %v", tc.input, err)
			}
			if end != tc.wantEnd {
				t.Fatalf("scanJSONValue(%q) = %d, want %d", tc.input, end, tc.wantEnd)
			}
		})
	}
}

// FuzzClaimsJSON differentially fuzzes the fast paths against encoding/json:
// for arbitrary payloads, both decoders must agree on success/failure,
// decoded values, and error text; both encoders must agree byte-for-byte.
func FuzzClaimsJSON(f *testing.F) {
	seeds := []string{
		`{}`, `null`, `{"user_id":"u1"}`, `{"exp":1750000000}`,
		`{"user_id":"a\"b"}`, `{"aud":["x","y"]}`, `{"extra":{"k":1}}`,
		`{"a":1,}`, `{"a":tru}`, `["x"]`, `{"username":"é"}`,
		"{ \"x\" : [ 1 , 2 ] }", `{"exp":-0}`, `{"user_id":5}`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, payload string) {
		data := []byte(payload)

		var fast Claims
		errFast := json.Unmarshal(data, &fast)
		ref, errRef := unmarshalViaReflection(data)

		if (errFast == nil) != (errRef == nil) {
			t.Fatalf("error disagreement: fast=%v ref=%v payload=%q", errFast, errRef, payload)
		}
		if errFast != nil {
			if errFast.Error() != errRef.Error() {
				t.Fatalf("error text disagreement: fast=%q ref=%q payload=%q", errFast, errRef, payload)
			}
			return
		}
		if !reflect.DeepEqual(fast, ref) {
			t.Fatalf("value disagreement: fast=%+v ref=%+v payload=%q", fast, ref, payload)
		}

		fastJSON, errFastM := json.Marshal(&fast)
		refJSON, errRefM := marshalViaReflection(&fast)
		if (errFastM == nil) != (errRefM == nil) {
			t.Fatalf("marshal error disagreement: fast=%v ref=%v", errFastM, errRefM)
		}
		if errFastM == nil && string(fastJSON) != string(refJSON) {
			t.Fatalf("marshal disagreement: fast=%s ref=%s", fastJSON, refJSON)
		}
	})
}

// --- Claims pool ---

func TestClaimsPool(t *testing.T) {
	claims1 := getClaims()
	if claims1 == nil {
		t.Fatal("getClaims should return non-nil claims")
	}

	claims1.UserID = "test-user"
	claims1.Username = "test-username"
	claims1.Permissions = []string{"read"}
	claims1.Extra = map[string]any{"key": "value"}

	putClaims(claims1)

	claims2 := getClaims()
	if claims2 == nil {
		t.Fatal("getClaims should return non-nil claims after put")
	}

	if claims2.UserID != "" {
		t.Error("Claims from pool should have UserID reset")
	}
	if claims2.Username != "" {
		t.Error("Claims from pool should have Username reset")
	}
	if claims2.Permissions != nil {
		t.Error("Claims from pool should have Permissions reset to nil")
	}
	if claims2.Extra != nil {
		t.Error("Claims from pool should have Extra reset to nil")
	}

	putClaims(claims2)
}

// --- Claims decode caps (SEC-m3/A5 follow-ups: pure codec pins) ---

// TestUnicodeFoldAliasDecodeCap pins the decode cap against Unicode simple-fold field aliases:
// the fast scanner declines the non-ASCII key ('ſ' U+017F simple-folds to 's'),
// and the encoding/json fallback then matches it to the typed []string fields
// (Scopes/Permissions), which have no element cap of their own.
// The declined segment and the post-fallback field cap must both hard-reject
// an over-cap array before it survives a decode; at-cap aliases keep decoding.
func TestUnicodeFoldAliasDecodeCap(t *testing.T) {
	stringArray := func(n int) string {
		var b strings.Builder
		b.WriteByte('[')
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"a"`)
		}
		b.WriteByte(']')
		return b.String()
	}

	t.Run("fold alias over cap is hard-rejected", func(t *testing.T) {
		// 'ſcopes'/'permiſsions' decline the fast scanner (non-ASCII key) and land in
		// the reflection fallback via Unicode folding; '\u0073copes' unescapes to pure
		// ASCII and is dispatched to the capped fast array path — all three must reject.
		for _, key := range []string{"ſcopes", "permiſsions", `\u0073copes`} {
			payload := `{"user_id":"u","` + key + `":` + stringArray(1500) + `}`
			var c Claims
			if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
				t.Fatalf("key %q: 1500-element array err = %v, want ErrClaimsArrayTooLarge", key, err)
			}
		}
	})

	t.Run("fold alias at cap keeps decoding", func(t *testing.T) {
		// The declined-segment cap counts every string token in the segment, keys included:
		// 1 user_id key + 1 user_id value + 1 fold-alias key + N elements.
		payload := `{"user_id":"u","ſcopes":` + stringArray(997) + `}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("fold alias at cap err = %v, want nil", err)
		}
		if len(c.Scopes) != 997 {
			t.Fatalf("Scopes len = %d, want 997 (fold-aliased field must still populate)", len(c.Scopes))
		}
		var c2 Claims
		payload = `{"user_id":"u","ſcopes":` + stringArray(998) + `}`
		if err := c2.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("fold alias one-over cap err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("number elements under fold alias are hard-rejected by the element cap", func(t *testing.T) {
		// Number elements evade the string-token count entirely, so the reflection decode's
		// []string type error was the only rejection — after it had already materialized the
		// element-count-sized slice. The declined key's own array value now pays the same
		// authoritative element cap as the known-key setters (pre-materialization).
		var b strings.Builder
		b.WriteString(`{"user_id":"u","ſcopes":[`)
		for i := range 1500 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString("1")
		}
		b.WriteString(`]}`)
		var c Claims
		if err := c.UnmarshalJSON([]byte(b.String())); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("1500-number fold-alias array err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("fold-alias at-cap number array declines to the type error", func(t *testing.T) {
		// 1000 numbers under a fold-alias key: under the element cap, so no hard rejection —
		// the fallback owns the shape and reports its []string type error.
		var b strings.Builder
		b.WriteString(`{"user_id":"u","ſcopes":[`)
		for i := range 1000 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString("1")
		}
		b.WriteString(`]}`)
		var c Claims
		if err := c.UnmarshalJSON([]byte(b.String())); err == nil || errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("at-cap number-array fold alias err = %v, want the fallback's type error", err)
		}
	})

	t.Run("later unknown key's over-cap array does not false-positive", func(t *testing.T) {
		// The declined-key array check is scoped to the declined key's OWN value:
		// an unknown plain key's array is skipped by the reflection fallback
		// (no DisallowUnknownFields) and materializes nothing, so it must not trigger the cap.
		var b strings.Builder
		b.WriteString(`{"user_id":"u","ſcopes":["x"],"zzz":[`)
		for i := range 1500 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString("1")
		}
		b.WriteString(`]}`)
		var c Claims
		if err := c.UnmarshalJSON([]byte(b.String())); err != nil {
			t.Fatalf("declined key + unknown-key array err = %v, want nil (unknown members are skipped)", err)
		}
		// The reflection fallback's Unicode fold matches 'ſcopes' to Scopes —
		// the decode must succeed with that value and no more.
		if len(c.Scopes) != 1 || c.Scopes[0] != "x" {
			t.Fatalf("Scopes = %v, want [x] (fold-aliased field must still populate)", c.Scopes)
		}
	})

	t.Run("plain key over cap stays hard-rejected", func(t *testing.T) {
		payload := `{"user_id":"u","scopes":` + stringArray(1500) + `}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("plain 1500-element scopes err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})
}

// TestMergedExtraCapAcrossDeclinedSegments pins the merged-map entry cap over the
// encoding/json fallback: a declined "extra" occurrence (escaped key, nested value)
// applies ZERO entries during the fast scan, so setExtraMap's cumulative entry bound
// never fires for it and nothing else counted the merged total — duplicate occurrences
// then re-merged in the reflection fallback with no cap. The post-fallback cap check
// (UnmarshalJSON, alongside the Scopes/Permissions field caps) makes the bound
// authoritative for what the fallback materialized, closing the pre-verification
// amplification hole (4 under-cap segments merged to a 4000-entry map).
func TestMergedExtraCapAcrossDeclinedSegments(t *testing.T) {
	flatMap := func(pairs, offset int) string {
		var b strings.Builder
		for i := range pairs {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"k`)
			b.WriteString(strconv.Itoa(i + offset))
			b.WriteString(`":"v"`)
		}
		return b.String()
	}

	t.Run("declined segment pushing the merged total over cap is rejected", func(t *testing.T) {
		// 1000 fast-applied pairs (the fast path's pre-insert bound allows exactly 1000)
		// + 1 more entry behind an escaped key whose segment declines softly:
		// the merged map must not exceed 1000.
		payload := `{"user_id":"u","extra":{` + flatMap(1000, 0) + `},"extra":{"\u0041":1}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("1000 + declined 1 err = %v, want ErrClaimsArrayTooLarge (merged 1001)", err)
		}
	})

	t.Run("merged total at cap across a declined segment decodes", func(t *testing.T) {
		// 999 pairs + the declined segment's single entry = exactly 1000 merged entries (at cap, kept).
		payload := `{"user_id":"u","extra":{` + flatMap(999, 0) + `},"extra":{"\u0041":1}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("999 + declined 1 err = %v, want nil (exactly 1000 merged)", err)
		}
		if len(c.Extra) != 1000 {
			t.Fatalf("merged Extra size = %d, want 1000", len(c.Extra))
		}
	})

	t.Run("multiple under-cap declined segments cannot jointly exceed the cap", func(t *testing.T) {
		// Four segments of 1000 escaped-KEY pairs each: every segment declines softly
		// (keys not plain), each individually at its segment cap, merged total 4000 —
		// the post-fallback check must reject what the segment caps cannot see.
		var b strings.Builder
		b.WriteString(`{"user_id":"u"`)
		for seg := range 4 {
			b.WriteString(`,"extra":{`)
			for i := range 1000 {
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(`"\u0041`)
				b.WriteString(strconv.Itoa(seg))
				b.WriteString(strconv.Itoa(i))
				b.WriteString(`":1`)
			}
			b.WriteByte('}')
		}
		b.WriteByte('}')
		var c Claims
		if err := c.UnmarshalJSON([]byte(b.String())); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("4x1000 escaped-key segments err = %v, want ErrClaimsArrayTooLarge (merged 4000)", err)
		}
	})
}

// TestExtraNestedContainerDecodeCap pins the decode element cap against nested containers inside an extra value (SEC-A5 follow-up):
// the fast scanner declines nested shapes to the encoding/json fallback,
// which materializes them into []any/map[string]any —
// exactly the pre-verification amplification maxDecodedArrayItems exists to bound.
// A declined value whose decoded form exceeds the cap must be hard-rejected like the flat arrays;
// shapes at or under the cap keep decoding (behavior unchanged).
func TestExtraNestedContainerDecodeCap(t *testing.T) {
	stringArray := func(n int) string {
		var b strings.Builder
		b.WriteByte('[')
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"aaa"`)
		}
		b.WriteByte(']')
		return b.String()
	}
	escapedArray := func(n int) string {
		var b strings.Builder
		b.WriteByte('[')
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"a\u0041"`) // escaped content: flat scanner declines
		}
		b.WriteByte(']')
		return b.String()
	}

	t.Run("nested array over cap is hard-rejected", func(t *testing.T) {
		payload := `{"user_id":"u","extra":{"k":[` + stringArray(1500) + `]}}`
		var c Claims
		err := c.UnmarshalJSON([]byte(payload))
		if !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("nested 1500-element array err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("nested array at cap still decodes", func(t *testing.T) {
		// Two at-cap shapes. The DIRECT form (fastStringArray accepts it outright,
		// no decline) keeps its 1000-element boundary unchanged.
		payload := `{"user_id":"u","extra":{"k":` + stringArray(1000) + `}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("direct 1000-element array err = %v, want nil (at-cap shapes keep decoding)", err)
		}
		if inner, ok := c.Extra["k"].([]any); !ok || len(inner) != 1000 {
			t.Fatalf("Extra[k] len = %d, want 1000", len(inner))
		}

		// The doubly-nested form [[...]] declines (the outer array holds a container),
		// so the declined-segment cap counts the whole extra segment — container keys included,
		// the precise measure of what the encoding/json fallback would materialize (same all-content counting as the arrays' up-front estimate).
		// Boundary: 1 key + N elements.
		doublyNested := func(n int) string {
			return `{"user_id":"u","extra":{"k":[` + stringArray(n) + `]}}`
		}
		var c2 Claims
		if err := c2.UnmarshalJSON([]byte(doublyNested(999))); err != nil {
			t.Fatalf("doubly-nested 999-element array err = %v, want nil (1 key + 999 = at cap)", err)
		}
		var c3 Claims
		if err := c3.UnmarshalJSON([]byte(doublyNested(1000))); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("doubly-nested 1000-element array err = %v, want ErrClaimsArrayTooLarge (1 key + 1000 over cap)", err)
		}
	})

	t.Run("one string over cap is rejected (boundary)", func(t *testing.T) {
		payload := `{"user_id":"u","extra":{"k":[` + stringArray(1001) + `]}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("nested 1001-element array err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("array inside nested object value is hard-rejected", func(t *testing.T) {
		payload := `{"user_id":"u","extra":{"k":{"v":[` + stringArray(1500) + `]}}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("object-held nested array err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("escaped strings counted exactly, not by quote estimate", func(t *testing.T) {
		// 1200 escaped elements: the exact deep count is 1200 strings — over the cap, rejected.
		payload := `{"user_id":"u","extra":{"k":[` + escapedArray(1200) + `]}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("escaped 1200-element array err = %v, want ErrClaimsArrayTooLarge", err)
		}
		// 600 escaped elements: estimate (600) under the cap, exact walk never runs,
		// the fallback decodes — behavior unchanged.
		payload = `{"user_id":"u","extra":{"k":[` + escapedArray(600) + `]}}`
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("escaped 600-element array err = %v, want nil", err)
		}
	})

	t.Run("quote-dense small array does not false-positive", func(t *testing.T) {
		// 260 elements of five \" escapes each:
		// 2600 quote chars push the estimate to 1300 (> cap) but the exact deep count is 260 strings —
		// the exact walk must overrule the estimate, not reject.
		var b strings.Builder
		b.WriteString(`{"user_id":"u","extra":{"k":{"v":[`)
		for i := range 260 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"a\"b\"c\"d\"e"`)
		}
		b.WriteString(`]}}}`)
		var c Claims
		if err := c.UnmarshalJSON([]byte(b.String())); err != nil {
			t.Fatalf("quote-dense 260-element array err = %v, want nil (no false positive)", err)
		}
	})

	t.Run("flat extra array value stays hard-rejected", func(t *testing.T) {
		payload := `{"user_id":"u","extra":{"k":` + stringArray(1500) + `}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("flat 1500-element extra array err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("small nested shapes decode unchanged", func(t *testing.T) {
		payload := `{"user_id":"u","extra":{"k":{"v":[["a","b"],"c"]},"j":[1,true,null]}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("small nested shapes err = %v, want nil (fallback owns the decode)", err)
		}
	})

	t.Run("keys-heavy nested object over cap is hard-rejected", func(t *testing.T) {
		// 1200 keys + 1200 string values inside a nested object value:
		// the exact deep count includes map keys — the fallback materializes each one.
		var b strings.Builder
		b.WriteString(`{"user_id":"u","extra":{"k":{`)
		for i := range 1200 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"kk":"vv"`)
		}
		b.WriteString(`}}}`)
		var c Claims
		if err := c.UnmarshalJSON([]byte(b.String())); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("keys-heavy nested object err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("deep nesting with few strings does not false-positive", func(t *testing.T) {
		// 2500 levels of single-element nesting around one string:
		// far past the fast scanner's structural walk needs,
		// and both the exact deep count (1 string) and the decode must succeed —
		// depth alone never trips the element cap.
		payload := `{"user_id":"u","extra":{"k":` + strings.Repeat("[", 2500) + `"s"` + strings.Repeat("]", 2500) + `}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("deep-nested single string err = %v, want nil", err)
		}
	})
}

// TestFlatExtraMapDecodeCap pins the decode cap against the extra map itself: before this guard,
// the flat map's own keys/values were the one decode shape without a bound —
// a 64KB payload of `"k":"v"` pairs materialized a multi-thousand-entry map before the signature was verified,
// the exact pre-verification amplification maxDecodedArrayItems exists to bound.
// The bound counts distinct entries in the decode loop,
// so it is cumulative across duplicate "extra" occurrences (encoding/json merges them into one map),
// while nested shapes keep their own per-value caps.
func TestFlatExtraMapDecodeCap(t *testing.T) {
	// flatMap renders pairs of distinct keys,
	// starting at key index offset so merged segments hold distinct entries.
	flatMap := func(pairs, offset int) string {
		var b strings.Builder
		for i := range pairs {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"k`)
			b.WriteString(strconv.Itoa(i + offset))
			b.WriteString(`":"v"`)
		}
		return b.String()
	}

	t.Run("flat map far over cap is hard-rejected", func(t *testing.T) {
		payload := `{"user_id":"u","extra":{` + flatMap(1500, 0) + `}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("flat 1500-pair extra map err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("flat map exactly at cap decodes", func(t *testing.T) {
		// 1000 distinct entries (10x headroom over maxExtraSize's 50-entry creation bound) —
		// at-cap shapes keep decoding.
		payload := `{"user_id":"u","extra":{` + flatMap(1000, 0) + `}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("flat 1000-entry extra map err = %v, want nil (at-cap shapes keep decoding)", err)
		}
		if len(c.Extra) != 1000 {
			t.Fatalf("Extra map size = %d, want 1000", len(c.Extra))
		}
	})

	t.Run("one entry over cap is rejected (boundary)", func(t *testing.T) {
		payload := `{"user_id":"u","extra":{` + flatMap(1001, 0) + `}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("flat 1001-entry extra map err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("duplicate keys within a segment do not trip the bound", func(t *testing.T) {
		// 3000 occurrences of the same key overwrite in place: the map holds one entry,
		// so the bound (which counts distinct entries) must not fire and the decode must succeed with no amplification.
		var b strings.Builder
		b.WriteString(`{"user_id":"u","extra":{`)
		for i := range 3000 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"k":"v"`)
		}
		b.WriteString(`}}`)
		var c Claims
		if err := c.UnmarshalJSON([]byte(b.String())); err != nil {
			t.Fatalf("duplicate-key extra segment err = %v, want nil", err)
		}
		if len(c.Extra) != 1 {
			t.Fatalf("Extra map size = %d, want 1", len(c.Extra))
		}
	})

	t.Run("merged map past the entry cap across duplicate extra keys is rejected", func(t *testing.T) {
		// Two 500-pair segments with distinct keys merge to exactly 1000 entries (at cap, kept);
		// one more entry from a third segment must trip the cumulative bound.
		atCap := `{"user_id":"u","extra":{` + flatMap(500, 0) + `},"extra":{` + flatMap(500, 500) + `}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(atCap)); err != nil {
			t.Fatalf("two 500-pair extra segments err = %v, want nil (exactly at cap)", err)
		}
		if len(c.Extra) != 1000 {
			t.Fatalf("merged Extra size = %d, want 1000", len(c.Extra))
		}

		overCap := `{"user_id":"u","extra":{` + flatMap(500, 0) + `},"extra":{` + flatMap(500, 500) + `},"extra":{"z":"z"}}`
		var c2 Claims
		if err := c2.UnmarshalJSON([]byte(overCap)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("1001st merged entry err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("at-cap nested array inside a value still decodes", func(t *testing.T) {
		// The entry bound counts the flat map's distinct entries;
		// a nested at-cap array inside a value keeps its own per-value cap semantics (1 flat entry + 1000 array elements decodes).
		var arr strings.Builder
		arr.WriteString(`{"user_id":"u","extra":{"arr":[`)
		for i := range 1000 {
			if i > 0 {
				arr.WriteByte(',')
			}
			arr.WriteString(`"aaa"`)
		}
		arr.WriteString(`]}}`)
		var c Claims
		if err := c.UnmarshalJSON([]byte(arr.String())); err != nil {
			t.Fatalf("extra entry + at-cap nested array err = %v, want nil", err)
		}
	})

	t.Run("over-cap flat map behind an escaped key is hard-rejected", func(t *testing.T) {
		// Declined-segment cap (hole closure): the map's first key is escaped,
		// so setExtraMap declines before its decode loop ever runs —
		// without the declinedSegmentCap guard the payload-wide encoding/json fallback would materialize all 1500 pairs unbounded.
		payload := `{"user_id":"u","extra":{"\u0061":"v",` + flatMap(1500, 0) + `}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("escaped-key declined over-cap extra map err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("over-cap flat map behind an escaped value is hard-rejected", func(t *testing.T) {
		// The escaped value sits FIRST so the string-value decline path is what fires;
		// placed last it would be preceded by the loop entry bound (same sentinel,
		// different guard).
		payload := `{"user_id":"u","extra":{"z":"a\"b",` + flatMap(1500, 0) + `}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("escaped-value declined over-cap extra map err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})

	t.Run("under-cap declined segment still decodes via fallback", func(t *testing.T) {
		// 10 escaped-key pairs: far under the cap,
		// the declinedSegmentCap guard must not fire and the fallback decode succeeds.
		payload := `{"user_id":"u","extra":{"\u0061":"v","b":"c"}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("small escaped-key extra map err = %v, want nil", err)
		}
		if len(c.Extra) != 2 {
			t.Fatalf("Extra map size = %d, want 2", len(c.Extra))
		}
	})

	t.Run("declined shape counts sibling flat entries toward the cap", func(t *testing.T) {
		// 990 flat pairs (fast-path accepted) plus one nested-container value that declines:
		// the whole-segment count (990 keys + 990 values + the declined value's 21 string tokens) exceeds the cap,
		// so the combined materialization the fallback would produce is hard-rejected.
		var b strings.Builder
		b.WriteString(`{"user_id":"u","extra":{`)
		b.WriteString(flatMap(990, 0))
		b.WriteString(`,"z":{"n":[`)
		for i := range 20 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"s"`)
		}
		b.WriteString(`]}}}`)
		var c Claims
		if err := c.UnmarshalJSON([]byte(b.String())); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("declined value + heavy flat siblings err = %v, want ErrClaimsArrayTooLarge", err)
		}

		// The same shape with light flat siblings stays under the cap and decodes via the fallback (no false positive).
		b.Reset()
		b.WriteString(`{"user_id":"u","extra":{"z":{"n":[`)
		for i := range 20 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"s"`)
		}
		b.WriteString(`]},"a":"b"}}`)
		var c2 Claims
		if err := c2.UnmarshalJSON([]byte(b.String())); err != nil {
			t.Fatalf("declined value + light siblings err = %v, want nil", err)
		}
	})

	t.Run("structural break is not hard-rejected", func(t *testing.T) {
		// A malformed document fails encoding/json's validity pre-scan before allocating anything,
		// so a structural break reports encoding/json's syntax error,
		// not the decode-cap sentinel — the token is rejected either way,
		// and this pins which error surfaces. The break sits at the segment start:
		// the scanner stops there, so no entry bound or declined-segment cap is consulted.
		payload := `{"user_id":"u","extra":{"broken`
		var c Claims
		err := c.UnmarshalJSON([]byte(payload))
		if err == nil || errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("structurally broken extra segment err = %v, want an encoding/json syntax error", err)
		}
	})

	t.Run("over-cap flat map rejected on the verified parse path", func(t *testing.T) {
		// End-to-end: a validly signed token whose extra map exceeds the cap is rejected by Parse with the sentinel under ErrInvalidToken.
		p, err := newTestProcessor(testSecretKey)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer func() { _ = p.Close() }() // best-effort cleanup
		token := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
			`{"user_id":"u","extra":{`+flatMap(1500, 0)+`}}`, testSecretKey)
		if _, err := p.Parse(token); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("Parse(flat 1500-pair extra map) err = %v, want ErrClaimsArrayTooLarge", err)
		}
		var pc Claims
		if err := p.ParseUnverified(token, &pc); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("ParseUnverified(flat 1500-pair extra map) err = %v, want ErrClaimsArrayTooLarge", err)
		}
	})
}

// --- Cap-estimator primitives (direct unit coverage for the estimate/exact two-stage walkers;
// through the decode-cap tests above only the over-cap string-array shapes ever reach the exact walk) ---

// TestJSONCapEstimators covers the four estimator primitives directly:
// countJSONStringsValue's full grammar walk (strings, objects, arrays, literals, numbers,
// unverifiable shapes, depth bound),
// countJSONArrayElements' top-level element count and malformed rejections,
// and both over-limit gates' estimate short-circuit and exact-walk adjudication.
func TestJSONCapEstimators(t *testing.T) {
	t.Run("countJSONStringsValue", func(t *testing.T) {
		tests := []struct {
			name      string
			in        string
			wantCount int
			wantEnd   int
			wantOK    bool
		}{
			{"string", `"abc"`, 1, 5, true},
			{"empty object", `{}`, 0, 2, true},
			{"object counts keys and string values", `{"a":"x","b":"y"}`, 4, 17, true},
			{"object with non-string values", `{"a":1,"b":true}`, 2, 16, true},
			{"nested object", `{"a":{"b":"c"}}`, 3, 15, true},
			{"empty array", `[]`, 0, 2, true},
			{"array of strings", `["a","b"]`, 2, 9, true},
			{"mixed array", `["a",1,true,null,-2]`, 1, 20, true},
			{"nested arrays", `[["a"],["b","c"]]`, 3, 17, true},
			{"literal true", `true`, 0, 4, true},
			{"literal false", `false`, 0, 5, true},
			{"literal null", `null`, 0, 4, true},
			{"number", `-1.5e3`, 0, 6, true},
			{"empty input", ``, 0, 0, false},
			{"invalid value start", `@`, 0, 0, false},
			{"unterminated string", `"abc`, 0, 0, false},
			{"object truncated", `{"a":1`, 0, 0, false},
			{"object bad delimiter", `{"a":1 x}`, 0, 0, false},
			{"array truncated", `["a"`, 0, 0, false},
			{"array bad delimiter", `["a" "b"]`, 0, 0, false},
			{"literal misspelled", `tru`, 0, 0, false},
			{"number invalid grammar", `1.`, 0, 0, false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				count, end, ok := countJSONStringsValue([]byte(tt.in), 0, 0)
				if ok != tt.wantOK || count != tt.wantCount || end != tt.wantEnd {
					t.Errorf("countJSONStringsValue(%s) = (%d, %d, %v), want (%d, %d, %v)",
						tt.in, count, end, ok, tt.wantCount, tt.wantEnd, tt.wantOK)
				}
			})
		}

		// Depth bound: nesting one level beyond maxJSONDepth is unverifiable;
		// at the bound it still counts.
		deep := strings.Repeat("[", maxJSONDepth+1) + `"s"` + strings.Repeat("]", maxJSONDepth+1)
		if _, _, ok := countJSONStringsValue([]byte(deep), 0, 0); ok {
			t.Error("depth beyond maxJSONDepth must be unverifiable")
		}
		atBound := strings.Repeat("[", maxJSONDepth) + `"s"` + strings.Repeat("]", maxJSONDepth)
		if count, _, ok := countJSONStringsValue([]byte(atBound), 0, 0); !ok || count != 1 {
			t.Errorf("depth at maxJSONDepth = (%d, %v), want (1, true)", count, ok)
		}
	})

	t.Run("countJSONArrayElements", func(t *testing.T) {
		tests := []struct {
			name      string
			in        string
			wantCount int
		}{
			{"empty array", `[]`, 0},
			{"single string", `["a"]`, 1},
			{"three scalars", `[1,2,null]`, 3},
			{"nested containers count once", `[["a"],{"b":1}]`, 2},
			{"not an array", `{"a":1}`, 0},
			{"empty input", ``, 0},
			{"truncated", `["a"`, 0},
			{"missing comma", `["a" "b"]`, 0},
			{"trailing comma", `["a",]`, 0},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if got := countJSONArrayElements([]byte(tt.in)); got != tt.wantCount {
					t.Errorf("countJSONArrayElements(%s) = %d, want %d", tt.in, got, tt.wantCount)
				}
			})
		}

		// Exact cap boundary: the estimator feeds this count,
		// so both sides of maxDecodedArrayItems are pinned.
		arrayOf := func(n int) string {
			elems := make([]string, n)
			for i := range elems {
				elems[i] = `"a"`
			}
			return "[" + strings.Join(elems, ",") + "]"
		}
		if got := countJSONArrayElements([]byte(arrayOf(maxDecodedArrayItems))); got != maxDecodedArrayItems {
			t.Errorf("at-cap array count = %d, want %d", got, maxDecodedArrayItems)
		}
		if got := countJSONArrayElements([]byte(arrayOf(maxDecodedArrayItems + 1))); got != maxDecodedArrayItems+1 {
			t.Errorf("over-cap array count = %d, want %d", got, maxDecodedArrayItems+1)
		}
	})

	t.Run("jsonArrayOverLimit", func(t *testing.T) {
		// Estimate within the cap is conclusive WITHOUT the exact walk (plain arrays never pay it);
		// estimate over the cap is adjudicated by the exact count,
		// so overshooting estimates cannot false-positive.
		stringArray := func(n int) string {
			elems := make([]string, n)
			for i := range elems {
				elems[i] = `"a"`
			}
			return "[" + strings.Join(elems, ",") + "]"
		}
		if jsonArrayOverLimit([]byte(stringArray(maxDecodedArrayItems))) {
			t.Error("at-cap string array must pass the estimate")
		}
		if !jsonArrayOverLimit([]byte(stringArray(maxDecodedArrayItems + 1))) {
			t.Error("over-cap string array must be rejected")
		}

		// Number-only array: quotes/2 undercounts; commas+1 is the estimate that must catch it.
		nums := make([]string, maxDecodedArrayItems+1)
		for i := range nums {
			nums[i] = strconv.Itoa(i)
		}
		if !jsonArrayOverLimit([]byte("[" + strings.Join(nums, ",") + "]")) {
			t.Error("over-cap number-only array must be rejected via the comma estimate")
		}

		// Overshoot adjudication:
		// a small array whose strings are comma-dense pushes the estimate past the cap;
		// the exact walk must overrule it.
		commaDense := `["a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t", "u,v,w,x,y,z,1,2,3,4,5,6,7,8,9,0"]`
		if jsonArrayOverLimit([]byte(commaDense)) {
			t.Error("comma-dense small array must not false-positive")
		}

		// Non-array input and empty input are out of scope by contract.
		if jsonArrayOverLimit([]byte(`{"a":1}`)) || jsonArrayOverLimit(nil) {
			t.Error("non-array input must report not-over-limit")
		}
	})

	t.Run("jsonDeepOverLimit", func(t *testing.T) {
		// Estimate within the cap short-circuits;
		// over the cap the exact deep count (escaped quotes consumed by the string scanner,
		// map keys counted) adjudicates.
		atCap := `{"k":"` + strings.Repeat("a", 2*maxDecodedArrayItems) + `","j":"b"}`
		if jsonDeepOverLimit([]byte(atCap)) {
			t.Error("two string tokens must pass regardless of byte length")
		}

		over := `{"k":"` + strings.Repeat(`a`, 1000) + `","arr":[` +
			strings.Join(strings.Split(strings.Repeat(`"s",`, maxDecodedArrayItems), ",")[:maxDecodedArrayItems], ",") + `]}`
		if !jsonDeepOverLimit([]byte(over)) {
			t.Error("over-cap deep string count must be rejected")
		}

		// Escaped quotes never inflate the exact count:
		// 1200 escaped-quote pairs push the estimate over the cap, but the exact count is 2.
		escaped := `{"k":"` + strings.Repeat(`\"`, 1200) + `"}`
		if jsonDeepOverLimit([]byte(escaped)) {
			t.Error("escaped-quote-dense small value must not false-positive")
		}

		// Map keys count: 1200 keys inside a nested object are 1200 tokens.
		var b strings.Builder
		b.WriteString(`{"deep":{`)
		for i := range 1200 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"kk":"vv"`)
		}
		b.WriteString(`}}`)
		if !jsonDeepOverLimit([]byte(b.String())) {
			t.Error("keys-heavy nested object must be rejected (keys count)")
		}
	})
}

// TestExtraMapScannerDefensiveEdges drives the flat-map scanner's soft-decline branches directly:
// every malformed shape here is structurally invalid JSON,
// so through Claims.UnmarshalJSON they would surface as encoding/json syntax errors and these branches would stay unreachable —
// the direct calls pin that each one declines (never panics, never partially decodes).
func TestExtraMapScannerDefensiveEdges(t *testing.T) {
	t.Run("countJSONStringsDeep unverifiable", func(t *testing.T) {
		if got := countJSONStringsDeep([]byte(`@`)); got != 0 {
			t.Errorf("countJSONStringsDeep(invalid) = %d, want 0 (unknown)", got)
		}
	})

	t.Run("setExtraMap declines", func(t *testing.T) {
		cases := []struct{ name, in string }{
			{"non-quote key", `{k:1}`},
			{"unterminated key", `{"k:1}`},
			{"missing colon", `{"k" 1}`},
			{"early end after colon", `{"k":   `},
			{"unterminated string value", `{"k":"v}`},
			{"malformed array value", `{"k":[}`},
			{"array bad element start", `{"k":[1,2]}`},
			{"array bad delimiter", `{"k":["a" "b"]}`},
			{"array trailing comma", `{"k":["a",]}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := map[string]any{}
				if err := setExtraMap(&m, []byte(tc.in)); !errors.Is(err, errClaimsJSONFallback) {
					t.Errorf("setExtraMap(%q) err = %v, want errClaimsJSONFallback", tc.in, err)
				}
			})
		}
	})

	t.Run("fastStringArray declines", func(t *testing.T) {
		for _, in := range []string{`[ `, `["a"`, `["a" "b"]`, `["a",]`, `[1]`} {
			if _, err := fastStringArray([]byte(in)); err == nil || errors.Is(err, ErrClaimsArrayTooLarge) {
				t.Errorf("fastStringArray(%q) err = %v, want a soft decline", in, err)
			}
		}
	})
}
