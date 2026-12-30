package jwt

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cybergodev/jwt/internal"
)

// Regression tests for the SEC-001 audit hardening fixes:
//   - SEC-M1: ParseInto/RefreshInto reset the caller's claims struct on error
//   - SEC-m1: error strings cannot carry raw control characters; Extra keys reject newlines
//   - SEC-m2: duplicate "alg" header keys are rejected
//   - SEC-m3: claims array fields are capped at decode time
//   - SEC-m4: HMAC key minimums follow RFC 7518 §3.2 per hash size
//   - A4: attacker-influenced values echoed into errors are truncated
//   - SEC-m5: header structural policy — crit/duplicate-alg/depth rejected before the header map decode

// --- SEC-M1: reset-on-failure ---

// TestResetOnFailure pins the reset contract (SEC-M1/SEC-A3):
// ParseInto and RefreshInto zero the caller's struct when they fail —
// on late failures (wrong-key signature) and the earliest guard errors (empty token,
// closed processor) alike — while success preserves pre-existing fields.
// The former five same-contract functions merged.
func TestResetOnFailure(t *testing.T) {
	t.Run("ParseInto wrong-key resets claims", func(t *testing.T) {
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
	})

	t.Run("RefreshInto wrong-key resets custom claims", func(t *testing.T) {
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
	})

	t.Run("ParseInto early errors reset claims", func(t *testing.T) {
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
	})

	t.Run("RefreshInto early errors reset claims", func(t *testing.T) {
		stale := &Claims{UserID: "PREVIOUS", Role: "admin"}
		stale.ID = "tok_stale"

		p := newTestProcessorWithConfig(t, nil)
		defer func() { _ = p.Close() }() // best-effort cleanup

		if _, err := p.RefreshInto("", stale); !errors.Is(err, ErrEmptyToken) {
			t.Fatalf("RefreshInto(empty) err = %v, want ErrEmptyToken", err)
		}
		if stale.UserID != "" || stale.Role != "" || stale.ID != "" {
			t.Errorf("claims not reset after empty-token RefreshInto: %+v", *stale)
		}
	})

	t.Run("success preserves pre-existing fields", func(t *testing.T) {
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
	})
}

// --- SEC-m1: error-string hygiene ---

// TestErrorStringHygiene covers the SEC-m1 pins:
// attacker-influenced claim values echoed into validation errors carry no raw control bytes,
// and Extra map keys reject newline-carrying injection attempts outright.
func TestErrorStringHygiene(t *testing.T) {
	t.Run("validation error sanitizes control characters", func(t *testing.T) {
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
	})

	t.Run("extra key newline rejected", func(t *testing.T) {
		p := newTestProcessorWithConfig(t, nil)
		defer func() { _ = p.Close() }() // best-effort cleanup

		claims := &Claims{UserID: "u1", Username: "alice",
			Extra: map[string]any{"bad\nkey": "v"}}
		_, err := p.Create(claims)
		if err == nil || !errors.Is(err, ErrInvalidClaims) {
			t.Fatalf("Create(newline key) error = %v, want ErrInvalidClaims", err)
		}
	})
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

// --- SEC-m5: header depth policy (pre-materialization) ---

// deepHeaderJSON builds a JSON header whose "a" value carries a chain of depth object levels
// (plus the alg/typ members, so a verified walk fast-paths it); the structural walk measures
// the chain's scalars at maxDepth == depth. ~6 decoded bytes per level, so the walk/json
// agreement bound (9999) is reachable within the 64 KiB segment cap at ~60 KiB.
func deepHeaderJSON(depth int) string {
	return `{"a":` + strings.Repeat(`{"a":`, depth) + `1` + strings.Repeat(`}`, depth) + `,"alg":"HS256","typ":"JWT"}`
}

// rawToken assembles an unsigned token from raw header/payload JSON — sufficient for the depth
// policy, which fires in the pre-materialization scan before any signature work.
func rawToken(headerJSON, payloadJSON string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(headerJSON)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(payloadJSON)) + ".c2ln"
}

// TestHeaderDepthPolicy pins the header depth policy at the processor boundary:
// nesting the pre-policy parser accepted still parses — depths within the walk/json agreement
// bound take the fast path (which never materializes the header map), preserving the behavior of
// headers the structural walk formerly could not verify — while nesting beyond the bound is
// rejected outright (ErrHeaderTooDeep under ErrInvalidToken) instead of reaching encoding/json's
// own depth error, which fired only after allocating the nested maps (a pre-verification
// amplification vector: ~60 KiB of header decoding into ~10k nested maps). Crit precedence over
// the depth rejection is preserved for crit members the walk observed before abandoning depth.
func TestHeaderDepthPolicy(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	// Accepted: 150 levels — beyond the walk's FORMER 100-level bound, within the agreement bound.
	shallow := signTestToken(t, deepHeaderJSON(150), hardeningPayload, testSecretKey)
	claims, err := p.Parse(shallow)
	if err != nil {
		t.Fatalf("Parse(150-level header) error = %v, want success", err)
	}
	if claims.UserID != "u1" {
		t.Errorf("UserID = %q, want u1", claims.UserID)
	}
	if err := p.ParseUnverified(rawToken(deepHeaderJSON(150), `{}`), &Claims{}); err != nil {
		t.Errorf("ParseUnverified(150-level header) error = %v, want accepted", err)
	}

	// Rejected: one level beyond the walk/json agreement bound (10000 chain levels; the walk
	// caps member-value depth at 9999 — json's own depth error used to reject these after
	// materializing the maps — same verdict, no allocation now).
	overDeep := deepHeaderJSON(10000)
	overTok := rawToken(overDeep, `{}`)
	if _, err := p.Parse(overTok); !errors.Is(err, ErrInvalidToken) || !errors.Is(err, internal.ErrHeaderTooDeep) {
		t.Errorf("Parse(10000-level header) error = %v, want ErrHeaderTooDeep under ErrInvalidToken", err)
	}
	if err := p.ParseUnverified(overTok, &Claims{}); !errors.Is(err, internal.ErrHeaderTooDeep) {
		t.Errorf("ParseUnverified(over-deep header) error = %v, want ErrHeaderTooDeep", err)
	}

	// Precedence: crit observed before the over-deep value reports the crit rejection.
	critTok := rawToken(`{"crit":["b64"],"x":`+overDeep+`}`, `{}`)
	if _, err := p.Parse(critTok); !errors.Is(err, ErrCritHeaderUnsupported) {
		t.Errorf("Parse(crit + over-deep) error = %v, want ErrCritHeaderUnsupported (crit precedence)", err)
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
	// Pins the DecodeSegment hard-rejection contract:
	// the cap is authoritative through the verified Parse path too — no fallback re-decode,
	// and the public sentinel stays errors.Is-reachable end to end.
	if err == nil || !errors.Is(err, ErrClaimsArrayTooLarge) {
		t.Errorf("Parse(%d-element permissions) error = %v, want ErrClaimsArrayTooLarge", len(perms), err)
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

// TestParseUnverifiedEmptySignature pins structural parity between the inspection and verified paths:
// a token whose signature segment is empty is not a JWT (RFC 7519 requires three parts),
// so ParseUnverified — which shares the header policy with the verified paths —
// rejects it too instead of decoding claims for a shape Parse would refuse outright.
func TestParseUnverifiedEmptySignature(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	if _, err := p.Parse("a.b."); err == nil {
		t.Fatal("Parse(a.b.) must fail")
	}
	var c Claims
	if err := p.ParseUnverified("a.b.", &c); err == nil {
		t.Fatal("ParseUnverified(a.b.) must fail: empty signature segment")
	}
	if err := p.ParseUnverified("a.b", &c); err == nil {
		t.Fatal("ParseUnverified(a.b) must fail: two-part token")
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

// escU builds a literal \uXXXX escape sequence. The backslash is constructed via rune(92),
// so no source- or transport-level escape processing can rewrite the payload bytes.
// A literal backslash-u sequence in a raw string has been silently normalized to its codepoint before.
func escU(hex string) string {
	return string(rune(92)) + "u" + hex
}

// TestDecodedArrayLimitCoversDeclinedShapes pins the three bypass faces,
// where a declined field or key used to let an oversized array reach the encoding/json fallback decode unbounded:
// (R1) an array whose elements themselves decline the fast scanner,
// (R2) an oversized array positioned behind an earlier field-level decline —
// the fast scan must keep going so the cap still fires —
// and (R5) an oversized array behind an ESCAPED key,
// whose raw length hides the field-name match from the dispatch pre-check.
func TestDecodedArrayLimitCoversDeclinedShapes(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	// R1: escaped elements decline the per-element scan;
	// the cap must reject at fastStringArray's entry instead of letting the fallback allocate.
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

	// R2: oversized extra array behind a declined (escaped) user_id —
	// the continued fast scan must reach the extra gate,
	// not leave it to the fallback reflection decode.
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

	// R5: an ESCAPED key unescapes to "permissions" (16 raw bytes, 11 unescaped);
	// the fast path must dispatch it so its value pays the element cap instead of reaching the fallback unbounded.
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
		`{"user_id":"u1","iss":"jwt-service","permissions":[`+esc(maxDecodedArrayItems)+`],"exp":9999999999,"jti":"arrcap-ok-jti"}`,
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
			strings.Join(nums[:maxDecodedArrayItems], ",")+`]},"exp":9999999999,"jti":"arrcap-ok2-jti"}`,
		testSecretKey)
	claims2, err := p.Parse(okR2)
	if err != nil {
		t.Fatalf("Parse(declined user_id + %d-element extra array) error = %v, want success", maxDecodedArrayItems, err)
	}
	if got := claims2.Extra["nums"].([]any); len(got) != maxDecodedArrayItems {
		t.Errorf("decoded extra nums len = %d, want %d", len(got), maxDecodedArrayItems)
	}

	okR5 := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{`+escPermKey+`:[`+esc(maxDecodedArrayItems)+`],"user_id":"u1","iss":"jwt-service","exp":9999999999,"jti":"arrcap-ok5-jti"}`,
		testSecretKey)
	claims3, err := p.Parse(okR5)
	if err != nil {
		t.Fatalf("Parse(escaped permissions key + %d elements) error = %v, want success", maxDecodedArrayItems, err)
	}
	if len(claims3.Permissions) != maxDecodedArrayItems {
		t.Errorf("decoded permissions len = %d, want %d", len(claims3.Permissions), maxDecodedArrayItems)
	}
}

// --- A6 companion: opt-in typ header gate (RFC 8725 §3.11) ---

// TestTypHeaderGate covers the opt-in typ header gate (RFC 8725 §3.11) across every header shape it dispatches on,
// in both flag states,
// plus the refresh-path coverage and the revocation interplay (the former three overlapping functions merged).
func TestTypHeaderGate(t *testing.T) {
	headers := []struct {
		name   string
		header string
	}{
		{"absent", `{"alg":"HS256"}`},
		{"exact JWT", `{"alg":"HS256","typ":"JWT"}`},
		{"foreign media type", `{"alg":"HS256","typ":"at+jwt"}`},
		{"non-string", `{"alg":"HS256","typ":123}`},
		{"empty string", `{"alg":"HS256","typ":""}`},
	}

	t.Run("gate off accepts every shape", func(t *testing.T) {
		// Opt-out path:
		// RejectTypMismatch = false restores the historical acceptance of every typ shape.
		// External issuers use RFC 9068-style typ values ("at+jwt");
		// deployments consuming such tokens disable the gate explicitly.
		p := newTestProcessorWithConfig(t, func(c *Config) { c.RejectTypMismatch = false })
		defer func() { _ = p.Close() }() // best-effort cleanup

		for _, h := range headers {
			token := signTestToken(t, h.header, typPayload, testSecretKey)
			if _, err := p.Parse(token); err != nil {
				t.Errorf("gate off: Parse(%s typ) err = %v, want accepted", h.name, err)
			}
		}
	})

	t.Run("gate on dispatches by shape", func(t *testing.T) {
		// Flag on: any present-but-not-JWT typ — non-string, empty string,
		// or a foreign media type — is rejected;
		// a genuinely absent typ and the exact "JWT" are accepted (external issuers commonly omit typ).
		p := newTestProcessorWithConfig(t, func(c *Config) { c.RejectTypMismatch = true })
		defer func() { _ = p.Close() }() // best-effort cleanup

		for _, h := range headers {
			token := signTestToken(t, h.header, typPayload, testSecretKey)
			_, err := p.Parse(token)
			switch h.name {
			case "absent", "exact JWT":
				if err != nil {
					t.Errorf("gate on: Parse(%s typ) err = %v, want accepted", h.name, err)
				}
			default:
				if !errors.Is(err, ErrTypHeaderMismatch) {
					t.Errorf("gate on: Parse(%s typ) err = %v, want ErrTypHeaderMismatch", h.name, err)
				}
			}
		}

		// The fast path (unique alg,
		// verifiable header) and the slow path must reject the same shapes:
		// an escaped alg key stays on the fast path (the walker unescapes keys),
		// while a header nested beyond maxHeaderWalkDepth forces the encoding/json slow path.
		escaped := signTestToken(t, `{"typ":123,"a\u006Cg":"HS256"}`, typPayload, testSecretKey)
		if _, err := p.Parse(escaped); !errors.Is(err, ErrTypHeaderMismatch) {
			t.Errorf("gate on: Parse(escaped-key non-string typ) err = %v, want ErrTypHeaderMismatch", err)
		}
		deep := strings.Repeat("[", 150) + strings.Repeat("]", 150)
		deepForeign := `{"typ":123,"a":` + deep + `,"alg":"HS256"}`
		if _, err := p.Parse(signTestToken(t, deepForeign, typPayload, testSecretKey)); !errors.Is(err, ErrTypHeaderMismatch) {
			t.Errorf("gate on: Parse(deep-nested header, slow path) err = %v, want ErrTypHeaderMismatch", err)
		}
		// Same slow-path header but with typ absent: accepted.
		deepAbsent := `{"a":` + deep + `,"alg":"HS256"}`
		if _, err := p.Parse(signTestToken(t, deepAbsent, typPayload, testSecretKey)); err != nil {
			t.Errorf("gate on: Parse(deep-nested header, typ absent) err = %v, want accepted", err)
		}
	})

	t.Run("gate covers Refresh", func(t *testing.T) {
		strict := newTestProcessorWithConfig(t, func(c *Config) { c.RejectTypMismatch = true })
		defer func() { _ = strict.Close() }() // best-effort cleanup

		refreshForeign := signTestToken(t, `{"alg":"HS256","typ":"rt+jwt"}`, typPayload, testSecretKey)
		if _, err := strict.Refresh(refreshForeign); !errors.Is(err, ErrTypHeaderMismatch) {
			t.Errorf("Refresh(foreign typ) err = %v, want ErrTypHeaderMismatch", err)
		}
	})

	t.Run("gate does not block Revoke", func(t *testing.T) {
		// Revoke/IsRevoked are deliberately unaffected by the gate.
		// The payload's exp lies far beyond MaxBlacklistTTL (30d),
		// so the entry is capped and Revoke reports ErrBlacklistTTLCapped —
		// the revocation still lands (IsRevoked below finds it), which is the point:
		// the typ gate did not block revocation.
		strict := newTestProcessorWithConfig(t, func(c *Config) { c.RejectTypMismatch = true })
		defer func() { _ = strict.Close() }() // best-effort cleanup

		refreshForeign := signTestToken(t, `{"alg":"HS256","typ":"rt+jwt"}`, typPayload, testSecretKey)
		if err := strict.Revoke(refreshForeign); !errors.Is(err, ErrBlacklistTTLCapped) {
			t.Errorf("Revoke(foreign typ) err = %v, want ErrBlacklistTTLCapped (gate must not apply)", err)
		}
		revoked, err := strict.IsRevoked(refreshForeign)
		if err != nil || !revoked {
			t.Errorf("IsRevoked(foreign typ) = (%v, %v), want (true, nil)", revoked, err)
		}
	})
}

// typPayload is a minimal valid payload for typ-gate tests: iss matches the DefaultConfig issuer,
// and exp/jti let success-path cases pass registered validation under the hardened defaults.
// (jti also lets the Revoke/IsRevoked gate-exemption cases extract a token ID.)
const typPayload = `{"user_id":"typ-user","username":"typ-user","iss":"jwt-service","jti":"typ-jti-1","exp":9999999999}`

// --- SEC-A1: out-of-range NumericDate fails closed (never-expiring credential guard) ---

// TestNumericDateOutOfRangeFailsClosed pins the end-to-end consequences of the out-of-range date contract:
// Create refuses claims whose exp cannot be represented on the wire (previously it minted "exp":null —
// a token the library reported as created but that never expires),
// and an absurd TTL is rejected at mint time for the same reason.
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
	// Note: a Config TTL cannot reach the out-of-range branch —
	// time.Duration tops out around 292 years,
	// so now+TTL stays representable for every accepted config.
	// The exposure is caller-supplied dates only, covered above.
}

// --- SEC-A2: RejectTypMismatch covers present-but-non-string/empty typ ---

// --- SEC-A3: ParseInto/RefreshInto zero the struct on early errors ---

// --- SEC-A4: Refresh re-checks deep creation constraints for built-in claims ---

func TestRefreshReValidatesDeepConstraints(t *testing.T) {
	p := newTestProcessorWithConfig(t, func(c *Config) { c.RejectRefreshAsAccess = true })
	defer func() { _ = p.Close() }()

	// Craft a refresh token whose Role violates the 256-byte creation limit (simulating a sibling service sharing the signing key,
	// or a legacy token minted before the limit existed).
	// It carries token_type refresh plus exp/jti, so the deep re-check is what fires.
	hostilePayload := `{"user_id":"u1","role":"` + strings.Repeat("x", 300) + `","token_type":"refresh","iss":"jwt-service","exp":9999999999,"jti":"hostile-jti"}`
	hostile := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, hostilePayload, testSecretKey)

	if _, err := p.Refresh(hostile); !errors.Is(err, ErrInvalidClaims) {
		t.Errorf("Refresh(hostile role) err = %v, want ErrInvalidClaims", err)
	}

	// Control: a conforming refresh token still refreshes.
	good := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{"user_id":"u1","token_type":"refresh","iss":"jwt-service","exp":9999999999,"jti":"good-jti"}`, testSecretKey)
	if _, err := p.Refresh(good); err != nil {
		t.Errorf("Refresh(conforming token) err = %v, want accepted", err)
	}

	// RefreshInto applies the same re-check on the built-in claims type.
	hostileInto := &Claims{}
	if _, err := p.RefreshInto(hostile, hostileInto); !errors.Is(err, ErrInvalidClaims) {
		t.Errorf("RefreshInto(hostile role) err = %v, want ErrInvalidClaims", err)
	}
}

// --- SEC-A4 follow-up: RefreshInto re-applies the registered-claims string sanitization to custom claims types (the Create contract),
// closing the gap where Create rejected an injected registered string,
// but RefreshInto minted it into a fresh access token from a shared-key foreign issuer. ---

func TestRefreshIntoSanitizesCustomRegisteredClaims(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }()

	injected := "<svg onload=alert(1)"

	// Contrast: the Create path rejects the same claims value.
	createIn := &TestCustomClaims{
		UserID: "u1", Email: "a@b.c",
		RegisteredClaims: RegisteredClaims{
			Subject: injected, ExpiresAt: NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	if _, err := p.Create(createIn); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("Create(injected subject) err = %v, want ErrInvalidClaims", err)
	}

	// Foreign-issuer refresh token (shared signing key,
	// matching iss) whose Subject carries the injection pattern;
	// TestCustomClaims.Validate only checks its own fields,
	// so the sanitization re-check is what must fire.
	hostilePayload := `{"user_id":"u1","email":"a@b.c","sub":"` + injected +
		`","iss":"jwt-service","token_type":"refresh","exp":9999999999,"jti":"hostile-custom-jti"}`
	hostile := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, hostilePayload, testSecretKey)

	out := &TestCustomClaims{}
	_, err := p.RefreshInto(hostile, out)
	if !errors.Is(err, ErrInvalidClaims) {
		t.Errorf("RefreshInto(injected subject) err = %v, want ErrInvalidClaims", err)
	}
	if out.Subject != "" || out.UserID != "" {
		t.Errorf("claims not reset on failed RefreshInto: %+v", *out)
	}

	// Control: a conforming custom refresh token still refreshes.
	good := signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
		`{"user_id":"u1","email":"a@b.c","sub":"alice","iss":"jwt-service","token_type":"refresh","exp":9999999999,"jti":"good-custom-jti"}`,
		testSecretKey)
	goodOut := &TestCustomClaims{}
	if _, err := p.RefreshInto(good, goodOut); err != nil {
		t.Errorf("RefreshInto(conforming token) err = %v, want accepted", err)
	} else if goodOut.Subject != "alice" {
		t.Errorf("RefreshInto(conforming) Subject = %q, want alice", goodOut.Subject)
	}
}

// --- Crit header rejection (RFC 7515 §4.1.11) ---

// TestCritHeaderRejected pins the crit policy: this package implements no critical extensions,
// so EVERY header carrying a top-level crit parameter is rejected —
// on the fast path (verifiable header, crit seen by the walk),
// the slow path (crit + duplicate alg, or shapes the walk cannot verify), and ParseUnverified.
// Tokens without crit stay accepted on both paths.
func TestCritHeaderRejected(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	payload := hardeningPayload

	// Top-level crit — rejected on every path.
	// Fast-path entries exercise the walker's crit detection;
	// the duplicate-alg entry forces the slow path (the walker reports crit and the parser rejects before adjudicating the duplicate).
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
	// only the header parameter itself is reserved (RFC 7515 §4.1.11 governs the parameter,
	// not coincidental strings inside values or nested data).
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
	t.Run("RS256 path rejects before signature work", func(t *testing.T) {
		// The crit-bearing token carries a VALID RSA signature,
		// so the rejection is attributable to the crit header alone:
		// the generic (non-HMAC) parse path applies the same RFC 7515 §4.1.11 rejection before any signature trust.
		key := testRSAKey(t, 2048)
		cfg := DefaultConfig()
		cfg.SigningKey = key
		cfg.SigningMethod = SigningMethodRS256
		rsaProc, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer func() { _ = rsaProc.Close() }() // best-effort cleanup

		sign := func(t *testing.T, headerJSON, payloadJSON string) string {
			t.Helper()
			b64 := base64.RawURLEncoding.EncodeToString
			header := b64([]byte(headerJSON))
			signing := header + "." + b64([]byte(payloadJSON))
			digest := sha256.Sum256([]byte(signing))
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatalf("rsa.SignPKCS1v15: %v", err)
			}
			return signing + "." + b64(sig)
		}

		const asymPayload = `{"user_id":"u1","iss":"jwt-service","exp":9999999999,"jti":"asym-crit-jti"}`

		critToken := sign(t, `{"alg":"RS256","typ":"JWT","crit":["b64"]}`, asymPayload)
		if _, err := rsaProc.Parse(critToken); !errors.Is(err, ErrCritHeaderUnsupported) || !errors.Is(err, ErrInvalidToken) {
			t.Errorf("Parse(RS256 crit token) err = %v, want ErrCritHeaderUnsupported (under ErrInvalidToken)", err)
		}
		if err := rsaProc.ParseUnverified(critToken, &Claims{}); !errors.Is(err, ErrCritHeaderUnsupported) {
			t.Errorf("ParseUnverified(RS256 crit token) err = %v, want ErrCritHeaderUnsupported", err)
		}

		control := sign(t, `{"alg":"RS256","typ":"JWT"}`, asymPayload)
		if _, err := rsaProc.Parse(control); err != nil {
			t.Errorf("Parse(RS256 no-crit control) err = %v, want nil", err)
		}
	})
}

// --- RequireJTI ---

// jtiLessToken hand-signs a valid HS256 access token with no jti claim (Create always stamps a jti,
// so revocation-uncovered tokens can only be simulated directly).
func jtiLessToken(t *testing.T, tokenType string) string {
	t.Helper()
	payload := `{"user_id":"u1","iss":"jwt-service","exp":9999999999,"token_type":"` + tokenType + `"}`
	return signTestToken(t, `{"alg":"HS256","typ":"JWT"}`, payload, testSecretKey)
}

func TestRequireJTI(t *testing.T) {
	t.Run("opt-out accepts jti-less token", func(t *testing.T) {
		p := newTestProcessorWithConfig(t, func(c *Config) { c.RequireJTI = false })
		defer func() { _ = p.Close() }() // best-effort cleanup

		if _, err := p.Parse(jtiLessToken(t, "access")); err != nil {
			t.Errorf("Parse(jti-less, RequireJTI=false) err = %v, want nil (historical behavior)", err)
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
		// Revoke rejects jti-less tokens regardless of the flag (revocation is keyed on the ID).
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

// TestHardenedDefaults pins the hardened default posture end to end:
// a processor built straight from DefaultConfig (no explicit flag wiring) rejects exp-less,
// jti-less, refresh-as-access, and non-JWT-typ tokens —
// including the truncated typ "JW" that tokens minted by older releases carry —
// while every processor-minted token keeps parsing and each one-line opt-out restores the historical acceptance.
func TestHardenedDefaults(t *testing.T) {
	p := newTestProcessorWithConfig(t, nil)
	defer func() { _ = p.Close() }() // best-effort cleanup

	t.Run("processor-minted tokens keep parsing", func(t *testing.T) {
		access, err := p.Create(&Claims{UserID: "hardened-user", Username: "alice"})
		if err != nil {
			t.Fatalf("Create() err = %v", err)
		}
		if _, err := p.Parse(access); err != nil {
			t.Errorf("Parse(access) err = %v, want nil (own tokens satisfy every gate)", err)
		}

		refresh, err := p.CreateRefresh(&Claims{UserID: "hardened-user", Username: "alice"})
		if err != nil {
			t.Fatalf("CreateRefresh() err = %v", err)
		}
		if _, err := p.Parse(refresh); !errors.Is(err, ErrTokenTypeMismatch) {
			t.Errorf("Parse(refresh) err = %v, want ErrTokenTypeMismatch (default rejects refresh-as-access)", err)
		}
		if _, err := p.Refresh(refresh); err != nil {
			t.Errorf("Refresh(refresh) err = %v, want nil (refresh flow unaffected)", err)
		}
	})

	t.Run("foreign shapes rejected under defaults", func(t *testing.T) {
		cases := []struct {
			name    string
			token   string
			wantErr error
		}{
			{"no exp", signTestToken(t, `{"alg":"HS256","typ":"JWT"}`,
				`{"user_id":"u1","iss":"jwt-service","jti":"no-exp-jti"}`, testSecretKey), ErrExpirationRequired},
			{"no jti", jtiLessToken(t, "access"), ErrTokenMissingID},
			{"foreign typ", signTestToken(t, `{"alg":"HS256","typ":"at+jwt"}`, typPayload, testSecretKey), ErrTypHeaderMismatch},
			{"legacy truncated typ JW", signTestToken(t, `{"alg":"HS256","typ":"JW"}`, typPayload, testSecretKey), ErrTypHeaderMismatch},
		}
		for _, tc := range cases {
			if _, err := p.Parse(tc.token); !errors.Is(err, tc.wantErr) {
				t.Errorf("Parse(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
		}
	})

	t.Run("each opt-out restores historical acceptance", func(t *testing.T) {
		noExpNoJti := jtiLessToken(t, "access")
		foreignTyp := signTestToken(t, `{"alg":"HS256","typ":"at+jwt"}`, typPayload, testSecretKey)

		optOut := newTestProcessorWithConfig(t, func(c *Config) {
			c.RequireExpiration = false
			c.RequireJTI = false
			c.RejectRefreshAsAccess = false
			c.RejectTypMismatch = false
		})
		defer func() { _ = optOut.Close() }()

		if _, err := optOut.Parse(noExpNoJti); err != nil {
			t.Errorf("opt-out Parse(no exp, no jti) err = %v, want nil", err)
		}
		refresh, err := optOut.CreateRefresh(&Claims{UserID: "optout-user", Username: "alice"})
		if err != nil {
			t.Fatalf("CreateRefresh() err = %v", err)
		}
		if _, err := optOut.Parse(refresh); err != nil {
			t.Errorf("opt-out Parse(refresh) err = %v, want nil", err)
		}
		if _, err := optOut.Parse(foreignTyp); err != nil {
			t.Errorf("opt-out Parse(foreign typ) err = %v, want nil", err)
		}
	})

	t.Run("DefaultConfig enables the hardened gates", func(t *testing.T) {
		cfg := DefaultConfig()
		if !cfg.RequireExpiration || !cfg.RequireJTI || !cfg.RejectRefreshAsAccess || !cfg.RejectTypMismatch {
			t.Errorf("hardened flags = (exp:%v jti:%v refresh:%v typ:%v), want all true",
				cfg.RequireExpiration, cfg.RequireJTI, cfg.RejectRefreshAsAccess, cfg.RejectTypMismatch)
		}
	})

}
