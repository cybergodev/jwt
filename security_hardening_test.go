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
//   - SEC-m4: HMAC key minimums follow RFC 7518 §3.2 per hash size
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

// --- SEC-m4: HMAC key length tiering (RFC 7518 §3.2) ---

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

// --- SEC-A1: out-of-range NumericDate fails closed (never-expiring credential guard) ---

// TestNumericDateOutOfRangeFailsClosed pins the end-to-end consequences of
// the out-of-range date contract: Create refuses claims whose exp cannot be
// represented on the wire (previously it minted "exp":null — a token the
// library reported as created but that never expires), and an absurd TTL is
// rejected at mint time for the same reason.
func TestNumericDateOutOfRangeFailsClosed(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }()

	// Caller-supplied far-future exp on otherwise-valid claims.
	if _, err := p.Create(&Claims{
		UserID:           "u1",
		RegisteredClaims: RegisteredClaims{ExpiresAt: NewNumericDate(time.Unix(maxValidTimestamp+1, 0).UTC())},
	}); err == nil {
		t.Error("Create with far-future ExpiresAt must fail")
	}
	// Pre-1970 nbf.
	if _, err := p.Create(&Claims{
		UserID:           "u1",
		RegisteredClaims: RegisteredClaims{NotBefore: NewNumericDate(time.Unix(-100, 0).UTC())},
	}); err == nil {
		t.Error("Create with pre-1970 NotBefore must fail")
	}
	// Note: a Config TTL cannot reach the out-of-range branch — time.Duration
	// tops out around 292 years, so now+TTL stays representable for every
	// accepted config. The exposure is caller-supplied dates only, covered above.
}

// --- SEC-A2: RejectTypMismatch covers present-but-non-string/empty typ ---

func TestRejectTypMismatchNonStringAndEmptyTyp(t *testing.T) {
	key := testSecretKey
	payload := hardeningPayload

	nonString := signTestToken(t, `{"alg":"HS256","typ":123}`, payload, key)
	empty := signTestToken(t, `{"alg":"HS256","typ":""}`, payload, key)
	absent := signTestToken(t, `{"alg":"HS256"}`, payload, key)
	foreign := signTestToken(t, `{"alg":"HS256","typ":"at+jwt"}`, payload, key)

	// Flag off: historical acceptance on every shape.
	p := newTestProcessorWithConfig(t, nil)
	for name, tok := range map[string]string{"non-string": nonString, "empty": empty, "absent": absent, "foreign": foreign} {
		if _, err := p.Parse(tok); err != nil {
			t.Errorf("gate off: Parse(%s typ) = %v, want accepted", name, err)
		}
	}
	_ = p.Close()

	// Flag on: any present-but-not-JWT typ — non-string, empty string, or a
	// foreign media type — is rejected; a genuinely absent typ is accepted.
	p = newTestProcessorWithConfig(t, func(c *Config) { c.RejectTypMismatch = true })
	defer func() { _ = p.Close() }()
	for name, tok := range map[string]string{"non-string": nonString, "empty": empty, "foreign": foreign} {
		if _, err := p.Parse(tok); !errors.Is(err, ErrTypHeaderMismatch) {
			t.Errorf("gate on: Parse(%s typ) err = %v, want ErrTypHeaderMismatch", name, err)
		}
	}
	if _, err := p.Parse(absent); err != nil {
		t.Errorf("gate on: Parse(absent typ) err = %v, want accepted", err)
	}
	// The fast path (unique alg, verifiable header — escaped keys stay fast;
	// the walker unescapes them) must reject the same shapes as the slow
	// path, which this genuinely exercises via a header the walker declines
	// (nesting beyond maxHeaderWalkDepth) while encoding/json still decodes.
	escaped := signTestToken(t, `{"typ":123,"a\u006Cg":"HS256"}`, payload, key)
	if _, err := p.Parse(escaped); !errors.Is(err, ErrTypHeaderMismatch) {
		t.Errorf("gate on: Parse(escaped-key non-string typ) err = %v, want ErrTypHeaderMismatch", err)
	}
	deep := strings.Repeat("[", 150) + strings.Repeat("]", 150)
	deepHeader := `{"typ":123,"a":` + deep + `,"alg":"HS256"}`
	if _, err := p.Parse(signTestToken(t, deepHeader, payload, key)); !errors.Is(err, ErrTypHeaderMismatch) {
		t.Errorf("gate on: Parse(deep-nested header, slow path) err = %v, want ErrTypHeaderMismatch", err)
	}
	// Same slow-path header but with typ absent: accepted.
	deepHeaderAbsent := `{"a":` + deep + `,"alg":"HS256"}`
	if _, err := p.Parse(signTestToken(t, deepHeaderAbsent, payload, key)); err != nil {
		t.Errorf("gate on: Parse(deep-nested header, typ absent) err = %v, want accepted", err)
	}
}

// --- SEC-A3: ParseInto/RefreshInto zero the struct on early errors ---

func TestParseIntoResetsClaimsOnEarlyErrors(t *testing.T) {
	stale := &Claims{
		UserID: "PREVIOUS", Role: "admin",
		Permissions: []string{"read", "write"},
	}
	stale.ID = "tok_stale"

	checkReset := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, ErrEmptyToken) && !errors.Is(err, ErrProcessorClosed) {
			t.Fatalf("ParseInto(empty) err = %v, want an early guard error", err)
		}
		if stale.UserID != "" || stale.Role != "" || stale.Permissions != nil || stale.ID != "" {
			t.Errorf("claims not reset after early-error ParseInto: %+v", *stale)
		}
	}

	p := newTestProcessorWithConfig(t, nil)
	_, err := p.ParseInto("", stale)
	checkReset(t, err)
	_ = p.Close()

	// Closed processor: the earliest possible error path must still zero.
	stale.UserID, stale.Role, stale.Permissions, stale.ID = "PREVIOUS", "admin", []string{"read"}, "tok_stale"
	_, err = p.ParseInto("", stale)
	checkReset(t, err)
}

func TestRefreshIntoResetsClaimsOnEarlyErrors(t *testing.T) {
	stale := &Claims{UserID: "PREVIOUS", Role: "admin"}
	stale.ID = "tok_stale"

	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }()

	if _, err := p.RefreshInto("", stale); !errors.Is(err, ErrEmptyToken) {
		t.Fatalf("RefreshInto(empty) err = %v, want ErrEmptyToken", err)
	}
	if stale.UserID != "" || stale.Role != "" || stale.ID != "" {
		t.Errorf("claims not reset after empty-token RefreshInto: %+v", *stale)
	}
}

// --- SEC-A4: Refresh re-checks deep creation constraints for built-in claims ---

func TestRefreshReValidatesDeepConstraints(t *testing.T) {
	p := newTestProcessorWithConfig(t, func(c *Config) { c.RejectRefreshAsAccess = true })
	defer func() { _ = p.Close() }()

	// Craft a refresh token whose Role violates the 256-byte creation limit
	// (simulating a sibling service sharing the signing key, or a legacy
	// token minted before the limit existed). It carries token_type refresh.
	hostilePayload := `{"user_id":"u1","role":"` + strings.Repeat("x", 300) + `","token_type":"refresh","iss":"jwt-service","exp":9999999999}`
	hostile := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, hostilePayload, testSecretKey)

	if _, err := p.Refresh(hostile); !errors.Is(err, ErrInvalidClaims) {
		t.Errorf("Refresh(hostile role) err = %v, want ErrInvalidClaims", err)
	}

	// Control: a conforming refresh token still refreshes.
	good := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{"user_id":"u1","token_type":"refresh","iss":"jwt-service","exp":9999999999}`, testSecretKey)
	if _, err := p.Refresh(good); err != nil {
		t.Errorf("Refresh(conforming token) err = %v, want accepted", err)
	}

	// RefreshInto applies the same re-check on the built-in claims type.
	hostileInto := &Claims{}
	if _, err := p.RefreshInto(hostile, hostileInto); !errors.Is(err, ErrInvalidClaims) {
		t.Errorf("RefreshInto(hostile role) err = %v, want ErrInvalidClaims", err)
	}
}

// TestExtraNestedContainerDecodeCap pins the decode element cap against
// nested containers inside an extra value (SEC-A5 follow-up): the fast
// scanner declines nested shapes to the encoding/json fallback, which
// materializes them into []any/map[string]any — exactly the pre-verification
// amplification maxDecodedArrayItems exists to bound. A declined value whose
// decoded form exceeds the cap must be hard-rejected like the flat arrays;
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
		payload := `{"user_id":"u","extra":{"k":[` + stringArray(1000) + `]}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("nested 1000-element array err = %v, want nil (at-cap shapes keep decoding)", err)
		}
		outer, ok := c.Extra["k"].([]any)
		if !ok || len(outer) != 1 {
			t.Fatalf("Extra[k] shape = %T, want []any with 1 element", c.Extra["k"])
		}
		if inner, ok := outer[0].([]any); !ok || len(inner) != 1000 {
			t.Fatalf("nested element len = %d, want 1000", len(inner))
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
		// 1200 escaped elements: the exact deep count is 1200 strings — over
		// the cap, rejected.
		payload := `{"user_id":"u","extra":{"k":[` + escapedArray(1200) + `]}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("escaped 1200-element array err = %v, want ErrClaimsArrayTooLarge", err)
		}
		// 600 escaped elements: estimate (600) under the cap, exact walk never
		// runs, the fallback decodes — behavior unchanged.
		payload = `{"user_id":"u","extra":{"k":[` + escapedArray(600) + `]}}`
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("escaped 600-element array err = %v, want nil", err)
		}
	})

	t.Run("quote-dense small array does not false-positive", func(t *testing.T) {
		// 260 elements of five \" escapes each: 2600 quote chars push the
		// estimate to 1300 (> cap) but the exact deep count is 260 strings —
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
		// 1200 keys + 1200 string values inside a nested object value: the
		// exact deep count includes map keys — the fallback materializes
		// each one.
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
		// 2500 levels of single-element nesting around one string: far past
		// the fast scanner's structural walk needs, and both the exact deep
		// count (1 string) and the decode must succeed — depth alone never
		// trips the element cap.
		payload := `{"user_id":"u","extra":{"k":` + strings.Repeat("[", 2500) + `"s"` + strings.Repeat("]", 2500) + `}}`
		var c Claims
		if err := c.UnmarshalJSON([]byte(payload)); err != nil {
			t.Fatalf("deep-nested single string err = %v, want nil", err)
		}
	})
}

// --- Crit header rejection (RFC 7515 §4.1.11) ---

// TestCritHeaderRejected pins the crit policy: this package implements no
// critical extensions, so EVERY header carrying a top-level crit parameter is
// rejected — on the fast path (verifiable header, crit seen by the walk), the
// slow path (crit + duplicate alg, or shapes the walk cannot verify), and
// ParseUnverified. Tokens without crit stay accepted on both paths.
func TestCritHeaderRejected(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	payload := hardeningPayload

	// Top-level crit — rejected on every path. Fast-path entries exercise the
	// walker's crit detection; the duplicate-alg entry forces the slow path
	// (the walker reports crit and the parser rejects before adjudicating the
	// duplicate).
	tests := []struct {
		name   string
		header string
	}{
		{"crit array fast path", `{"alg":"HS256","typ":"JWT","crit":["b64"]}`},
		{"crit first fast path", `{"crit":["b64"],"alg":"HS256","typ":"JWT"}`},
		{"crit non-string fast path", `{"alg":"HS256","typ":"JWT","crit":123}`},
		{"crit null fast path", `{"alg":"HS256","typ":"JWT","crit":null}`},
		{"crit escaped key fast path", `{"c\u0072it":["b64"],"alg":"HS256","typ":"JWT"}`},
		{"crit and duplicate alg", `{"crit":["b64"],"alg":"HS256","alg":"HS384","typ":"JWT"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := signTestToken(t, tt.header, payload, testSecretKey)

			if _, err := p.Parse(token); !errors.Is(err, ErrCritHeaderUnsupported) || !errors.Is(err, ErrInvalidToken) {
				t.Errorf("Parse(crit header) err = %v, want ErrCritHeaderUnsupported (under ErrInvalidToken)", err)
			}
			claims := &Claims{}
			if _, err := p.ParseInto(token, claims); !errors.Is(err, ErrCritHeaderUnsupported) {
				t.Errorf("ParseInto(crit header) err = %v, want ErrCritHeaderUnsupported", err)
			}
			if err := p.ParseUnverified(token, &Claims{}); !errors.Is(err, ErrCritHeaderUnsupported) {
				t.Errorf("ParseUnverified(crit header) err = %v, want ErrCritHeaderUnsupported", err)
			}
			if err := p.Revoke(token); !errors.Is(err, ErrCritHeaderUnsupported) {
				t.Errorf("Revoke(crit header) err = %v, want ErrCritHeaderUnsupported", err)
			}
		})
	}

	// crit that is NOT a top-level member stays accepted on both paths —
	// only the header parameter itself is reserved (RFC 7515 §4.1.11 governs
	// the parameter, not coincidental strings inside values or nested data).
	t.Run("non-top-level crit stays accepted", func(t *testing.T) {
		for name, header := range map[string]string{
			"nested in object":    `{"a":{"crit":["b64"]},"alg":"HS256","typ":"JWT"}`,
			"inside value string": `{"x":"\"crit\":[1]","alg":"HS256","typ":"JWT"}`,
		} {
			token := signTestToken(t, header, payload, testSecretKey)
			if _, err := p.Parse(token); err != nil {
				t.Errorf("Parse(%s) err = %v, want nil", name, err)
			}
			if err := p.ParseUnverified(token, &Claims{}); err != nil {
				t.Errorf("ParseUnverified(%s) err = %v, want nil", name, err)
			}
		}
	})

	t.Run("control token without crit still verifies", func(t *testing.T) {
		token := signTestToken(t, `{"alg":"HS256","typ":"JWT","kid":"k1"}`, payload, testSecretKey)
		if _, err := p.Parse(token); err != nil {
			t.Errorf("Parse(no crit) err = %v, want nil", err)
		}
	})
}

// --- RequireJTI ---

// jtiLessToken hand-signs a valid HS256 access token with no jti claim
// (Create always stamps a jti, so revocation-uncovered tokens can only be
// simulated directly).
func jtiLessToken(t *testing.T, tokenType string) string {
	t.Helper()
	payload := `{"user_id":"u1","iss":"jwt-service","exp":9999999999,"token_type":"` + tokenType + `"}`
	return signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, payload, testSecretKey)
}

func TestRequireJTI(t *testing.T) {
	t.Run("default accepts jti-less token", func(t *testing.T) {
		p := newTestProcessorWithConfig(t, nil)
		defer func() { _ = p.Close() }() // best-effort cleanup

		if _, err := p.Parse(jtiLessToken(t, "access")); err != nil {
			t.Errorf("Parse(jti-less) err = %v, want nil (historical default)", err)
		}
	})

	t.Run("RequireJTI rejects jti-less token", func(t *testing.T) {
		p := newTestProcessorWithConfig(t, func(c *Config) { c.RequireJTI = true })
		defer func() { _ = p.Close() }() // best-effort cleanup

		if _, err := p.Parse(jtiLessToken(t, "access")); !errors.Is(err, ErrTokenMissingID) {
			t.Errorf("Parse(jti-less, RequireJTI) err = %v, want ErrTokenMissingID", err)
		}
		// RefreshInto enforces the same gate on the incoming refresh token.
		claims := &TestCustomClaims{TeamID: "pre-existing"}
		if _, err := p.RefreshInto(jtiLessToken(t, "refresh"), claims); !errors.Is(err, ErrTokenMissingID) {
			t.Errorf("RefreshInto(jti-less, RequireJTI) err = %v, want ErrTokenMissingID", err)
		}
		if claims.TeamID != "" {
			t.Errorf("claims not reset after failed RefreshInto: TeamID=%q", claims.TeamID)
		}
		// Revoke rejects jti-less tokens regardless of the flag (revocation
		// is keyed on the ID).
		if err := p.Revoke(jtiLessToken(t, "access")); !errors.Is(err, ErrTokenMissingID) {
			t.Errorf("Revoke(jti-less) err = %v, want ErrTokenMissingID", err)
		}
	})

	t.Run("RequireJTI accepts processor-issued token", func(t *testing.T) {
		p := newTestProcessorWithConfig(t, func(c *Config) { c.RequireJTI = true })
		defer func() { _ = p.Close() }() // best-effort cleanup

		token, err := p.Create(&Claims{UserID: "u1"})
		if err != nil {
			t.Fatalf("Create() err = %v", err)
		}
		if _, err := p.Parse(token); err != nil {
			t.Errorf("Parse(processor token) err = %v, want nil (Create always stamps jti)", err)
		}
	})
}

// --- Typed-nil interface guards ---

func TestTypedNilConfigRejected(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey

	t.Run("typed-nil clock", func(t *testing.T) {
		c := cfg
		c.Clock = (*testClock)(nil)
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("Validate(typed-nil Clock) err = %v, want ErrInvalidConfig", err)
		}
	})
	t.Run("typed-nil rate limiter", func(t *testing.T) {
		c := cfg
		c.RateLimiter = (*RateLimiter)(nil)
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("Validate(typed-nil RateLimiter) err = %v, want ErrInvalidConfig", err)
		}
	})
	t.Run("typed-nil blacklist store", func(t *testing.T) {
		c := cfg
		c.Blacklist.Store = (*testMockStore)(nil)
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("Validate(typed-nil Blacklist.Store) err = %v, want ErrInvalidConfig", err)
		}
	})
	t.Run("New fails fast on typed-nil clock", func(t *testing.T) {
		c := cfg
		c.Clock = (*testClock)(nil)
		if _, err := New(c); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("New(typed-nil Clock) err = %v, want ErrInvalidConfig", err)
		}
	})
	t.Run("nil interfaces stay legal", func(t *testing.T) {
		c := cfg
		if err := c.Validate(); err != nil {
			t.Errorf("Validate(unset optionals) err = %v, want nil", err)
		}
	})
}
