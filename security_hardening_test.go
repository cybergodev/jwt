package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cybergodev/jwt/internal"
)

// Regression tests for the SEC-001 audit hardening fixes:
//   - SEC-M1: ParseInto/RefreshInto reset the caller's claims struct on error
//   - SEC-m1: error strings cannot carry raw control characters; Extra keys
//     reject newlines
//   - SEC-m2: duplicate "alg" header keys are rejected
//   - SEC-m3: claims array fields are capped at decode time
//   - SEC-m4: HMAC key minimums follow RFC 7518 §3.0.2 per hash size
//   - A4: attacker-influenced values echoed into errors are truncated

const hardeningPayload = `{"user_id":"u1","iss":"jwt-service","exp":9999999999}`

// signTestToken builds header.payload.signature with HMAC-SHA256 over the
// exact signing string — for headers the library itself would never produce.
func signTestToken(t *testing.T, headerJSON, payloadJSON, key string) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	header := b64([]byte(headerJSON))
	signing := header + "." + b64([]byte(payloadJSON))
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(signing))
	return signing + "." + b64(mac.Sum(nil))
}

// strongTestKey derives deterministic high-entropy key material of exactly n
// bytes (LCG over the full byte range), so per-length key tests are not
// rejected by IsWeakKey for repetition/entropy reasons.
func strongTestKey(n int) string {
	b := make([]byte, 0, n)
	state := uint32(0x9e3779b9)
	for i := 0; i < n; i++ {
		state = state*1664525 + 1013904223
		b = append(b, byte(state>>24))
	}
	return string(b)
}

// --- SEC-M1: reset-on-failure ---

func TestParseIntoResetsClaimsOnFailure(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	token := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{"user_id":"ATTACKER","role":"admin","exp":9999999999}`, foreignSecretKey)
	claims := &Claims{}
	_, err := p.ParseInto(token, claims)
	if err == nil {
		t.Fatal("ParseInto(wrong-key token) must fail")
	}
	if claims.UserID != "" || claims.Role != "" || claims.Username != "" ||
		claims.ID != "" || claims.TokenType != "" || !claims.ExpiresAt.IsZero() {
		t.Errorf("claims not reset after failed ParseInto: %+v", *claims)
	}
}

func TestRefreshIntoResetsCustomClaimsOnFailure(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	token := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{"user_id":"ATTACKER","email":"attacker@example.invalid","exp":9999999999}`, foreignSecretKey)
	claims := &TestCustomClaims{TeamID: "pre-existing"}
	_, err := p.RefreshInto(token, claims)
	if err == nil {
		t.Fatal("RefreshInto(wrong-key token) must fail")
	}
	if claims.UserID != "" || claims.Email != "" || claims.TeamID != "" {
		t.Errorf("custom claims not reset after failed RefreshInto: %+v", *claims)
	}
}

func TestParseIntoSuccessUnaffected(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	token, err := p.Create(&TestCustomClaims{UserID: "u1", Email: "alice@example.invalid"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	// Pre-existing fields survive a successful parse; parsed data fills in.
	target := &TestCustomClaims{TeamID: "pre-existing"}
	if _, err := p.ParseInto(token, target); err != nil {
		t.Fatalf("ParseInto(valid token) error = %v", err)
	}
	if target.TeamID != "pre-existing" || target.UserID != "u1" || target.Email != "alice@example.invalid" {
		t.Errorf("ParseInto(valid) = %+v, want parsed fields with pre-existing data kept", target)
	}
}

// --- SEC-m1: error-string hygiene ---

func TestValidationErrorFieldSanitizedInErrorMessage(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	claims := &Claims{UserID: "u1", Username: "alice",
		Extra: map[string]any{"bad\x00key\x01here": "v"}}
	_, err := p.Create(claims)
	if err == nil || !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("Create(control-char key) error = %v, want ErrInvalidClaims", err)
	}
	msg := err.Error()
	for i := 0; i < len(msg); i++ {
		if c := msg[i]; c < 0x20 || c == 0x7f {
			t.Fatalf("error message contains raw control byte 0x%02x: %q", c, msg)
		}
	}
	if !strings.Contains(msg, `\x00`) {
		t.Errorf("error message should contain the escaped form \\x00: %q", msg)
	}
}

func TestExtraKeyNewlineRejected(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	claims := &Claims{UserID: "u1", Username: "alice",
		Extra: map[string]any{"key\nFAKE-LOG-LINE\r\n": "v"}}
	_, err := p.Create(claims)
	if err == nil || !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("Create(newline key) error = %v, want ErrInvalidClaims", err)
	}
	if !strings.Contains(err.Error(), "must not contain newline") {
		t.Errorf("error = %v, want newline-policy message", err)
	}
}

// --- SEC-m2: duplicate alg header keys ---

func TestDuplicateAlgHeaderRejected(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	cases := []struct {
		name   string
		header string
	}{
		{"plain dup", `{"alg":"HS256","alg":"HS384","typ":"JWT"}`},
		{"dup reversed", `{"alg":"HS384","alg":"HS256","typ":"JWT"}`},
		{"escaped-key dup", `{"alg":"HS256","alg":"HS384","typ":"JWT"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := signTestToken(t, tc.header, hardeningPayload, testSecretKey)
			if _, err := p.Parse(token); err == nil {
				t.Error("Parse(duplicate alg) must be rejected even with a valid signature")
			} else if !errors.Is(err, ErrInvalidToken) {
				t.Errorf("Parse(duplicate alg) error = %v, want ErrInvalidToken", err)
			}
		})
	}

	// Control: a nested-object "alg" key is inside a VALUE — not a duplicate.
	nested := signTestToken(t, `{"a":{"alg":"HS384"},"alg":"HS256","typ":"JWT"}`, hardeningPayload, testSecretKey)
	if _, err := p.Parse(nested); err != nil {
		t.Errorf("Parse(nested-object alg key) error = %v, want success", err)
	}
	// Control: unique header still parses.
	control := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, hardeningPayload, testSecretKey)
	if _, err := p.Parse(control); err != nil {
		t.Errorf("Parse(unique alg control) error = %v", err)
	}
}

// --- SEC-m3: decoded array element cap ---

func TestDecodedArrayLimitRejected(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	aud := func(n int) string {
		elems := make([]string, n)
		for i := range elems {
			elems[i] = `"a"`
		}
		return `{"user_id":"u1","aud":[` + strings.Join(elems, ",") + `],"exp":9999999999}`
	}

	// Boundary at the cap (decode-only path, signature deliberately foreign).
	okToken := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, aud(maxDecodedArrayItems), foreignSecretKey)
	if err := p.ParseUnverified(okToken, &Claims{}); err != nil {
		t.Errorf("ParseUnverified(%d-element aud) error = %v", maxDecodedArrayItems, err)
	}
	overToken := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, aud(maxDecodedArrayItems+1), foreignSecretKey)
	err := p.ParseUnverified(overToken, &Claims{})
	if err == nil || !errors.Is(err, ErrClaimsArrayTooLarge) {
		t.Errorf("ParseUnverified(%d-element aud) error = %v, want ErrClaimsArrayTooLarge", maxDecodedArrayItems+1, err)
	}

	// Verified path: oversized permissions rejected at decode, before trust.
	perms := make([]string, maxDecodedArrayItems+50)
	for i := range perms {
		perms[i] = `"p"`
	}
	signed := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{"user_id":"u1","iss":"jwt-service","permissions":[`+strings.Join(perms, ",")+`],"exp":9999999999}`,
		testSecretKey)
	_, err = p.Parse(signed)
	// Pins the DecodeSegment hard-rejection contract: the cap is authoritative
	// through the verified Parse path too — no fallback re-decode, and the
	// public sentinel stays errors.Is-reachable end to end.
	if err == nil || !errors.Is(err, ErrClaimsArrayTooLarge) {
		t.Errorf("Parse(%d-element permissions) error = %v, want ErrClaimsArrayTooLarge", len(perms), err)
	}
}

// --- SEC-m4: HMAC key length tiering (RFC 7518 §3.0.2) ---

func TestHMACKeyLengthTiering(t *testing.T) {
	tests := []struct {
		method    SigningMethod
		keyLen    int
		wantErr   bool
		errSubstr string
	}{
		{SigningMethodHS256, 32, false, ""},
		{SigningMethodHS256, 31, true, "minimum 32 bytes required for HS256"},
		{SigningMethodHS384, 48, false, ""},
		{SigningMethodHS384, 47, true, "minimum 48 bytes required for HS384"},
		{SigningMethodHS512, 64, false, ""},
		{SigningMethodHS512, 63, true, "minimum 64 bytes required for HS512"},
	}
	for _, tt := range tests {
		t.Run(string(tt.method)+"-"+string(rune('0'+tt.keyLen%10)), func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.SigningMethod = tt.method
			cfg.SecretKey = strongTestKey(tt.keyLen)
			p, err := New(cfg)
			if tt.wantErr {
				if err == nil {
					_ = p.Close() // best-effort cleanup
					t.Fatalf("New(%s, %d-byte key) must fail", tt.method, tt.keyLen)
				}
				if !errors.Is(err, ErrInvalidSecretKey) || !strings.Contains(err.Error(), tt.errSubstr) {
					t.Errorf("New(%s, %d-byte key) error = %v, want ErrInvalidSecretKey with %q", tt.method, tt.keyLen, err, tt.errSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("New(%s, %d-byte key) error = %v", tt.method, tt.keyLen, err)
			}
			_ = p.Close() // best-effort cleanup
		})
	}
}

// --- A4: truncated attacker-controlled echoes in errors ---

func TestNumericDateErrorEchoTruncated(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	payload := `{"user_id":"u1","exp":"` + strings.Repeat("9", 300) + `"}`
	token := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, payload, testSecretKey)
	_, err := p.Parse(token)
	if err == nil {
		t.Fatal("Parse(oversized exp value) must fail")
	}
	if len(err.Error()) > 300 {
		t.Errorf("error message is %d bytes; attacker echo not truncated: %.120q", len(err.Error()), err.Error())
	}
}

func TestInsecureAlgEchoTruncated(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	header := `{"alg":" none` + strings.Repeat(" ", 3000) + `","typ":"JWT"}`
	token := signTestToken(t, header, hardeningPayload, testSecretKey)
	var c Claims
	err := p.ParseUnverified(token, &c)
	if err == nil {
		t.Fatal("ParseUnverified(insecure alg) must fail")
	}
	if len(err.Error()) > 200 {
		t.Errorf("error message is %d bytes; alg echo not truncated", len(err.Error()))
	}
}

// --- SanitizeEcho unit edges ---

func TestSanitizeEcho(t *testing.T) {
	if got := internal.SanitizeEcho("a\x00b\n", 64); got != `a\x00b\x0a` {
		t.Errorf("SanitizeEcho(control chars) = %q, want %q", got, `a\x00b\x0a`)
	}
	got := internal.SanitizeEcho(strings.Repeat("A", 100), 10)
	if len(got) != 12 || !strings.HasSuffix(got, "..") {
		t.Errorf("SanitizeEcho(truncated) = %q, want 10 chars + marker", got)
	}
	if got := internal.SanitizeEcho("plain", 64); got != "plain" {
		t.Errorf("SanitizeEcho(passthrough) = %q", got)
	}
}

// --- A5: SecretKeyBytes ---

func TestSecretKeyBytesAccepted(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKeyBytes = []byte(strongTestKey(48))
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New(SecretKeyBytes) error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	token, err := p.Create(&Claims{UserID: "u1", Username: "alice"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := p.Parse(token); err != nil {
		t.Errorf("Parse() error = %v, want round-trip success", err)
	}
}

func TestSecretKeyBytesExclusive(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = strongTestKey(32)
	cfg.SecretKeyBytes = []byte(strongTestKey(32))
	_, err := New(cfg)
	if err == nil || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("New(dual key sources) error = %v, want ErrInvalidConfig", err)
	}
	if !strings.Contains(err.Error(), "exactly one") {
		t.Errorf("error = %v, want 'exactly one' guidance", err)
	}
}

func TestSecretKeyBytesTieringApplies(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SigningMethod = SigningMethodHS512
	cfg.SecretKeyBytes = []byte(strongTestKey(33))
	_, err := New(cfg)
	if err == nil || !errors.Is(err, ErrInvalidSecretKey) || !strings.Contains(err.Error(), "minimum 64 bytes") {
		t.Fatalf("New(HS512, 33-byte SecretKeyBytes) error = %v, want RFC tiering error", err)
	}
}

func TestSecretKeyBytesZeroedOnClose(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKeyBytes = []byte(strongTestKey(32))
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	for i, b := range p.secretKey {
		if b != 0 {
			t.Fatalf("secretKey not zeroed at offset %d after Close", i)
		}
	}
}

// --- A2: OnActiveEviction callback ---

func TestOnActiveEvictionCallback(t *testing.T) {
	// Sample token for the re-entrancy probe (well-formed, signature invalid).
	sampleToken := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, hardeningPayload, foreignSecretKey)
	var p *Processor // declared first: the closure re-enters this processor

	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist.MaxSize = 4
	cfg.Blacklist.CleanupInterval = time.Hour // keep entries alive during the test

	var mu sync.Mutex
	dropped := make(map[string]bool)
	cfg.Blacklist.OnActiveEviction = func(tokenID string, expiresAt time.Time) {
		// Re-enter THIS processor's store: the callback must run outside the
		// store lock — a non-reentrant RWMutex would deadlock on Contains
		// otherwise (the test hanging is the failure signal).
		_, _ = p.IsRevoked(sampleToken)
		mu.Lock()
		dropped[tokenID] = true
		mu.Unlock()
	}
	var err error
	p, err = New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	// 8 revocations against a 4-entry store: Adds 5..8 each evict one
	// still-active entry → exactly 4 callbacks.
	for i := 0; i < 8; i++ {
		token, err := p.Create(&Claims{UserID: "u" + strconv.Itoa(i), Username: "u"})
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		if err := p.Revoke(token); err != nil {
			t.Fatalf("Revoke() error = %v", err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(dropped) != 4 {
		t.Errorf("expected exactly 4 active evictions (maxSize 4, 8 revocations), got %d", len(dropped))
	}
}

// --- A3: global rate limit ---

func TestGlobalRateLimitBackstopsSubjectRotation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.EnableRateLimit = true
	cfg.RateLimitRate = 5
	cfg.RateLimitWindow = time.Minute
	cfg.EnableGlobalRateLimit = true
	cfg.GlobalRateLimitRate = 8
	cfg.GlobalRateLimitWindow = time.Minute
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	// Distinct subjects keep the per-subject limiter quiet; the global bucket
	// must trip on the 9th operation (rate 8).
	for i := 0; i < 8; i++ {
		claims := &Claims{UserID: "user-" + strconv.Itoa(i), Username: "u"}
		if _, err := p.Create(claims); err != nil {
			t.Fatalf("Create(%d) error = %v, want global budget to cover it", i, err)
		}
	}
	_, err = p.Create(&Claims{UserID: "user-over", Username: "u"})
	if err == nil || !errors.Is(err, ErrRateLimitExceeded) {
		t.Fatalf("Create(9th) error = %v, want ErrRateLimitExceeded from the global bucket", err)
	}
}

func TestGlobalRateLimitDisabledByDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.EnableRateLimit = true
	cfg.RateLimitRate = 3
	cfg.RateLimitWindow = time.Minute
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	// With the global dimension off, distinct subjects are limited only by
	// their own buckets — 20 distinct creates must all pass.
	for i := 0; i < 20; i++ {
		claims := &Claims{UserID: "u-" + strconv.Itoa(i), Username: "u"}
		if _, err := p.Create(claims); err != nil {
			t.Fatalf("Create(%d) error = %v, want success without global limit", i, err)
		}
	}
}

// --- SEC-m3 residual: scalar/number-only arrays are capped too ---

func TestDecodedScalarArrayLimitRejected(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	nums := func(n int) string {
		elems := make([]string, n)
		for i := range elems {
			elems[i] = strconv.Itoa(i)
		}
		return strings.Join(elems, ",")
	}
	// Number-only array: quotes/2 undercounts; the comma estimate must catch it.
	payload := `{"user_id":"u1","extra":{"nums":[` + nums(maxDecodedArrayItems+1) + `]}}`
	token := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, payload, foreignSecretKey)
	err := p.ParseUnverified(token, &Claims{})
	if err == nil || !errors.Is(err, ErrClaimsArrayTooLarge) {
		t.Fatalf("ParseUnverified(number array over cap) error = %v, want ErrClaimsArrayTooLarge", err)
	}

	// Boundary: exactly maxDecodedArrayItems numbers pass.
	okPayload := `{"user_id":"u1","extra":{"nums":[` + nums(maxDecodedArrayItems) + `]}}`
	okToken := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, okPayload, foreignSecretKey)
	if err := p.ParseUnverified(okToken, &Claims{}); err != nil {
		t.Errorf("ParseUnverified(%d-element number array) error = %v, want success", maxDecodedArrayItems, err)
	}
}

// escU builds a literal \uXXXX escape sequence. The backslash is constructed
// via rune(92) so no source- or transport-level escape processing can rewrite
// the payload bytes (a literal backslash-u sequence in a raw string has been
// silently normalized to its codepoint before).
func escU(hex string) string {
	return string(rune(92)) + "u" + hex
}

// TestDecodedArrayLimitCoversDeclinedShapes pins the three bypass faces where
// a declined field or key used to let an oversized array reach the
// encoding/json fallback decode unbounded: (R1) an array whose elements
// themselves decline the fast scanner, (R2) an oversized array positioned
// behind an earlier field-level decline — the fast scan must keep going so
// the cap still fires — and (R5) an oversized array behind an ESCAPED key,
// whose raw length hides the field-name match from the dispatch pre-check.
func TestDecodedArrayLimitCoversDeclinedShapes(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	// R1: escaped elements decline the per-element scan; the cap must reject
	// at fastStringArray's entry instead of letting the fallback allocate.
	escElem := `"a` + escU("0041") + `"`
	esc := func(n int) string {
		return strings.Repeat(escElem+",", n-1) + escElem
	}
	r1 := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{"user_id":"u1","iss":"jwt-service","permissions":[`+esc(maxDecodedArrayItems+1)+`],"exp":9999999999}`,
		testSecretKey)
	_, err := p.Parse(r1)
	if err == nil || !errors.Is(err, ErrClaimsArrayTooLarge) {
		t.Errorf("Parse(%d escaped-element permissions) error = %v, want ErrClaimsArrayTooLarge", maxDecodedArrayItems+1, err)
	}

	// R2: oversized extra array behind a declined (escaped) user_id — the
	// continued fast scan must reach the extra gate, not leave it to the
	// fallback reflection decode.
	nums := make([]string, maxDecodedArrayItems+1)
	for i := range nums {
		nums[i] = strconv.Itoa(i)
	}
	declinedUID := `"a` + escU("0041") + `"`
	r2 := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{"user_id":`+declinedUID+`,"iss":"jwt-service","extra":{"nums":[`+strings.Join(nums, ",")+`]},"exp":9999999999}`,
		testSecretKey)
	_, err = p.Parse(r2)
	if err == nil || !errors.Is(err, ErrClaimsArrayTooLarge) {
		t.Errorf("Parse(declined user_id + %d-element extra array) error = %v, want ErrClaimsArrayTooLarge", maxDecodedArrayItems+1, err)
	}

	// R5: an ESCAPED key unescapes to "permissions" (16 raw bytes, 11
	// unescaped); the fast path must dispatch it so its value pays the
	// element cap instead of reaching the fallback unbounded.
	escPermKey := `"p` + escU("0065") + `rmissions"`
	r5 := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{`+escPermKey+`:[`+esc(maxDecodedArrayItems+1)+`],"user_id":"u1","iss":"jwt-service","exp":9999999999}`,
		testSecretKey)
	_, err = p.Parse(r5)
	if err == nil || !errors.Is(err, ErrClaimsArrayTooLarge) {
		t.Errorf("Parse(escaped permissions key + %d elements) error = %v, want ErrClaimsArrayTooLarge", maxDecodedArrayItems+1, err)
	}

	// No false positive: within-cap escaped shapes decode via the fallback —
	// the cap estimates must not reject them.
	okR1 := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{"user_id":"u1","iss":"jwt-service","permissions":[`+esc(maxDecodedArrayItems)+`],"exp":9999999999}`,
		testSecretKey)
	claims, err := p.Parse(okR1)
	if err != nil {
		t.Fatalf("Parse(%d escaped-element permissions) error = %v, want success", maxDecodedArrayItems, err)
	}
	if len(claims.Permissions) != maxDecodedArrayItems {
		t.Errorf("decoded permissions len = %d, want %d", len(claims.Permissions), maxDecodedArrayItems)
	}

	okR2 := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{"user_id":`+declinedUID+`,"iss":"jwt-service","extra":{"nums":[`+
			strings.Join(nums[:maxDecodedArrayItems], ",")+`]},"exp":9999999999}`,
		testSecretKey)
	claims2, err := p.Parse(okR2)
	if err != nil {
		t.Fatalf("Parse(declined user_id + %d-element extra array) error = %v, want success", maxDecodedArrayItems, err)
	}
	if got := claims2.Extra["nums"].([]any); len(got) != maxDecodedArrayItems {
		t.Errorf("decoded extra nums len = %d, want %d", len(got), maxDecodedArrayItems)
	}

	okR5 := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{`+escPermKey+`:[`+esc(maxDecodedArrayItems)+`],"user_id":"u1","iss":"jwt-service","exp":9999999999}`,
		testSecretKey)
	claims3, err := p.Parse(okR5)
	if err != nil {
		t.Fatalf("Parse(escaped permissions key + %d elements) error = %v, want success", maxDecodedArrayItems, err)
	}
	if len(claims3.Permissions) != maxDecodedArrayItems {
		t.Errorf("decoded permissions len = %d, want %d", len(claims3.Permissions), maxDecodedArrayItems)
	}
}

// --- A2 companion: BlacklistStats polling API ---

func TestBlacklistStats(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.Blacklist.MaxSize = 4
	cfg.Blacklist.CleanupInterval = time.Hour // keep entries alive during the test
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	s := p.BlacklistStats()
	if s.MaxSize != 4 || s.Size != 0 || s.ActiveEvictions != 0 {
		t.Fatalf("initial stats = %+v, want {0 4 0}", s)
	}

	// 5 revocations against a 4-entry store: the 5th Add evicts one
	// still-active entry; size returns to 4, counter records 1.
	for i := 0; i < 5; i++ {
		token, err := p.Create(&Claims{UserID: "u" + strconv.Itoa(i), Username: "u"})
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		if err := p.Revoke(token); err != nil {
			t.Fatalf("Revoke() error = %v", err)
		}
	}
	s = p.BlacklistStats()
	if s.Size != 4 || s.ActiveEvictions != 1 {
		t.Errorf("stats after 5 revocations = %+v, want Size=4 ActiveEvictions=1", s)
	}

	// The counter counts even without a callback configured (this cfg has none).
	// Closed processor reports the zero value.
	p2, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := p2.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got := p2.BlacklistStats(); got != (BlacklistStats{}) {
		t.Errorf("closed-processor stats = %+v, want zero", got)
	}

	// Custom store without stats reporting reports the zero value.
	cfg3 := DefaultConfig()
	cfg3.SecretKey = testSecretKey
	cfg3.Blacklist.Store = newTestMockStore()
	p3, err := New(cfg3)
	if err != nil {
		t.Fatalf("New(custom store) error = %v", err)
	}
	defer func() { _ = p3.Close() }() // best-effort cleanup
	if got := p3.BlacklistStats(); got != (BlacklistStats{}) {
		t.Errorf("custom-store stats = %+v, want zero (stats unsupported)", got)
	}
}

// --- A6 companion: opt-in typ header gate (RFC 8725 §3.11) ---

// typPayload is a minimal valid payload for typ-gate tests (iss matches the
// DefaultConfig issuer so success-path cases pass registered validation; jti
// lets the Revoke/IsRevoked gate-exemption cases extract a token ID).
const typPayload = `{"user_id":"typ-user","username":"typ-user","iss":"jwt-service","jti":"typ-jti-1"}`

func TestRejectTypMismatchDisabledByDefault(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	// A foreign typ passes while the gate is off — external issuers use
	// RFC 9068-style typ values ("at+jwt"), so rejecting them by default
	// would break acceptance of third-party tokens.
	token := signTestToken(t, `{"alg":"HS256","typ":"at+jwt"}`, typPayload, testSecretKey)
	if _, err := p.Parse(token); err != nil {
		t.Errorf("Parse(foreign typ, gate off) error = %v, want success", err)
	}
}

func TestRejectTypMismatchGate(t *testing.T) {
	p := newTestProcessorWithConfig(t, func(c *Config) { c.RejectTypMismatch = true })
	defer func() { _ = p.Close() }() // best-effort cleanup

	// Present-but-different typ is rejected on the fast path.
	foreign := signTestToken(t, `{"alg":"HS256","typ":"at+jwt"}`, typPayload, testSecretKey)
	if _, err := p.Parse(foreign); !errors.Is(err, ErrTypHeaderMismatch) {
		t.Errorf("Parse(foreign typ, gate on) error = %v, want ErrTypHeaderMismatch", err)
	}
	// ...and on the slow path (the escaped alg key forces the full header decode).
	slowForeign := signTestToken(t, `{"a\u006Cg":"HS256","typ":"rt+jwt"}`, typPayload, testSecretKey)
	if _, err := p.Parse(slowForeign); !errors.Is(err, ErrTypHeaderMismatch) {
		t.Errorf("Parse(slow path foreign typ) error = %v, want ErrTypHeaderMismatch", err)
	}

	// Absent typ is accepted: external issuers commonly omit it.
	bare := signTestToken(t, `{"alg":"HS256"}`, typPayload, testSecretKey)
	if _, err := p.Parse(bare); err != nil {
		t.Errorf("Parse(absent typ) error = %v, want success", err)
	}
	// Exact "JWT" is accepted.
	own := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, typPayload, testSecretKey)
	if _, err := p.Parse(own); err != nil {
		t.Errorf("Parse(typ JWT) error = %v, want success", err)
	}

	// The gate covers the refresh paths too.
	strict := newTestProcessorWithConfig(t, func(c *Config) { c.RejectTypMismatch = true })
	defer func() { _ = strict.Close() }() // best-effort cleanup
	refreshForeign := signTestToken(t, `{"alg":"HS256","typ":"rt+jwt"}`, typPayload, testSecretKey)
	if _, err := strict.Refresh(refreshForeign); !errors.Is(err, ErrTypHeaderMismatch) {
		t.Errorf("Refresh(foreign typ) error = %v, want ErrTypHeaderMismatch", err)
	}

	// Revoke/IsRevoked are deliberately unaffected by the gate. The payload
	// has no exp, so Revoke reports ErrBlacklistTTLCapped (entry written with
	// the default TTL, partial coverage) — either way the gate did not block
	// the revocation.
	if err := strict.Revoke(refreshForeign); err != nil && !errors.Is(err, ErrBlacklistTTLCapped) {
		t.Errorf("Revoke(foreign typ) error = %v, want nil or ErrBlacklistTTLCapped (gate must not apply)", err)
	}
	revoked, err := strict.IsRevoked(refreshForeign)
	if err != nil || !revoked {
		t.Errorf("IsRevoked(foreign typ) = (%v, %v), want (true, nil)", revoked, err)
	}
}
