package jwt

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestValidationClaimsEdgeCases(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	tests := []struct {
		name      string
		claims    Claims
		wantError bool
	}{
		{"control characters in UserID", Claims{UserID: "user\x00id", Username: "testuser"}, true},
		{"tab character allowed", Claims{UserID: "user\tid", Username: "testuser"}, false},
		{"newline allowed", Claims{UserID: "user\nid", Username: "testuser"}, false},
		{"carriage return allowed", Claims{UserID: "user\rid", Username: "testuser"}, false},
		{"too many permissions", Claims{UserID: "user1", Username: "testuser", Permissions: make([]string, 101)}, true},
		{"too many scopes", Claims{UserID: "user1", Username: "testuser", Scopes: make([]string, 101)}, true},
		{"too many audience", Claims{UserID: "user1", Username: "testuser", RegisteredClaims: RegisteredClaims{Audience: make([]string, 101)}}, true},
		{"too many extra fields", Claims{UserID: "user1", Username: "testuser", Extra: makeMapWithNFields(51)}, true},
		{"max allowed extra fields", Claims{UserID: "user1", Username: "testuser", Extra: makeMapWithNFields(50)}, false},
		{"nested map in extra", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"nested": map[string]any{"key": "value"}}}, true},
		{"string array in extra", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"tags": []string{"tag1", "tag2"}}}, false},
		{"nil extra value", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"nothing": nil}}, false},
		{"int extra value", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"count": 12345}}, false},
		{"bool extra value", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"flag": true}}, false},
		{"float extra value", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"ratio": 3.14}}, false},
		{"int64 extra value", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"big": int64(1 << 40)}}, false},
		{"flat any-slice in extra", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"tags": []any{"tag1", "tag2"}}}, false},
		{"mixed scalar any-slice in extra", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"mix": []any{"a", 3.14, true, nil}}}, false},
		{"nested array in extra", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"matrix": []any{[]any{1, 2}}}}, true},
		{"map inside any-slice", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"objs": []any{map[string]any{"k": "v"}}}}, true},
		{"too many any-slice items", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"big": make([]any, 101)}}, true},
		{"too many string-slice items", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"big": make([]string, 101)}}, true},
		{"max allowed string-slice items", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"tags": make([]string, 100)}}, false},
		{"dangerous string in any-slice", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"evil": []any{"<script>alert(1)</script>"}}}, true},
		{"unsupported extra type channel", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"ch": make(chan int)}}, true},
		{"too long extra key", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{strings.Repeat("a", 257): "value"}}, true},
		{"too long extra value", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"key": strings.Repeat("a", 257)}}, true},
		{"too long permission item", Claims{UserID: "user1", Username: "testuser", Permissions: []string{strings.Repeat("a", 257)}}, true},
		{"too long scope item", Claims{UserID: "user1", Username: "testuser", Scopes: []string{strings.Repeat("a", 257)}}, true},
		{"too long audience item", Claims{UserID: "user1", Username: "testuser", RegisteredClaims: RegisteredClaims{Audience: []string{strings.Repeat("a", 257)}}}, true},
		{"dangerous permission item", Claims{UserID: "user1", Username: "testuser", Permissions: []string{"<script>alert(1)</script>"}}, true},
		{"dangerous scope item", Claims{UserID: "user1", Username: "testuser", Scopes: []string{"javascript:alert(1)"}}, true},
		{"empty UserID and Username", Claims{}, true},
		{"too long Role", Claims{UserID: "user1", Username: "testuser", Role: strings.Repeat("a", 257)}, true},
		{"too long SessionID", Claims{UserID: "user1", Username: "testuser", SessionID: strings.Repeat("a", 257)}, true},
		{"too long ClientID", Claims{UserID: "user1", Username: "testuser", ClientID: strings.Repeat("a", 257)}, true},
		{"too long item in string-slice extra", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"tags": []string{strings.Repeat("a", 257)}}}, true},
		{"unsupported element in any-slice extra", Claims{UserID: "user1", Username: "testuser", Extra: map[string]any{"weird": []any{make(chan int)}}}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := processor.Create(&tt.claims)
			if tt.wantError && err == nil {
				t.Error("Expected validation error, got nil")
			}
			if !tt.wantError && err != nil {
				t.Errorf("Expected no error, got %v", err)
			}
		})
	}
}

func TestControlCharDetection(t *testing.T) {
	tests := []struct {
		name   string
		char   byte
		isCtrl bool
	}{
		{"null byte", 0x00, true},
		{"SOH", 0x01, true},
		{"ETX", 0x02, true},
		{"US", 0x1F, true},
		{"BS", 0x08, true},
		{"RS", 0x1E, true},
		{"tab (allowed)", 0x09, false},
		{"newline (allowed)", 0x0A, false},
		{"carriage return (allowed)", 0x0D, false},
		{"space", 0x20, false},
		{"tilde", 0x7E, false},
		{"DEL", 0x7F, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if isControlChar(tt.char) != tt.isCtrl {
				t.Errorf("isControlChar(0x%02X) = %v, want %v", tt.char, !tt.isCtrl, tt.isCtrl)
			}
		})
	}
}

func TestValidateStringArray(t *testing.T) {
	tests := []struct {
		name  string
		items []string
		err   bool
	}{
		{"nil slice", nil, false},
		{"empty slice", []string{}, false},
		{"valid slice", []string{"read", "write"}, false},
		{"too many items", make([]string, 101), true},
		{"item with control char", []string{"read\x00write"}, true},
		{"item too long", []string{strings.Repeat("a", 257)}, true},
		{"item with script tag", []string{"<script>"}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateStringArray("test_field", tt.items)
			if tt.err && err == nil {
				t.Error("Expected error")
			}
			if !tt.err && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

func makeMapWithNFields(n int) map[string]any {
	m := make(map[string]any, n)
	for i := 0; i < n; i++ {
		m[fmt.Sprintf("key%d", i)] = "value"
	}
	return m
}

// TestExtraJSONScalarRoundTrip covers the Create→Parse→Create symmetry:
// the value shapes token decoding produces (float64 numbers, bools, null,
// []any arrays) are accepted by Create,
// so externally issued claims carrying them can be re-signed.
func TestExtraJSONScalarRoundTrip(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	claims := &Claims{
		UserID:   "roundtrip",
		Username: "rt",
		Extra: map[string]any{
			"count": 3.0,
			"flag":  true,
			"none":  nil,
			"tags":  []any{"a", "b"},
		},
	}
	token, err := processor.Create(claims)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	var parsed Claims
	if _, err := processor.ParseInto(token, &parsed); err != nil {
		t.Fatalf("ParseInto() error = %v", err)
	}
	// Decoding reshapes the values to encoding/json's interface{} forms;
	// verify the shapes survive before re-signing.
	if got, ok := parsed.Extra["count"].(float64); !ok || got != 3 {
		t.Errorf("Extra[count] = %#v, want float64(3)", parsed.Extra["count"])
	}
	if got, ok := parsed.Extra["tags"].([]any); !ok || len(got) != 2 {
		t.Errorf("Extra[tags] = %#v, want []any of length 2", parsed.Extra["tags"])
	}

	if _, err := processor.Create(&parsed); err != nil {
		t.Errorf("re-signing parsed claims should succeed, err = %v", err)
	}
}

// TestMaliciousStringPatterns exercises the injection-pattern detector on a string field (Username) via Create:
// hostile patterns are rejected, legitimate look-alikes pass,
// and CreateRefresh enforces the same rules.
func TestMaliciousStringPatterns(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	tests := []struct {
		name      string
		pattern   string
		wantError bool
	}{
		// Injection patterns — rejected
		{"XSS script tag", "<script>alert('xss')</script>", true},
		{"XSS script tag uppercase", "<SCRIPT>alert('xss')</SCRIPT>", true},
		{"XSS script tag mixed case", "<ScRiPt>alert(1)</sCrIpT>", true},
		{"JavaScript URI", "javascript:alert(1)", true},
		{"JavaScript URI uppercase", "JavaScript:alert(1)", true},
		{"Event handler attribute", "onerror=alert(1)", true},
		{"Event handler uppercase", "OnError=alert(1)", true},
		{"Data URI script", "data:text/html,<script>alert(1)</script>", true},
		{"eval call", "eval('alert(1)')", true},
		{"Path traversal", "../../../etc/passwd", true},
		{"SQL injection", "1=1 union select password", true},
		{"File URI", "file:///etc/passwd", true},
		{"File URI uppercase", "FILE:///etc/passwd", true},
		{"VBScript", "vbscript:msgbox(1)", true},
		{"too long field", strings.Repeat("a", 1000), true},
		// Acceptable look-alikes
		{"Email address", "user@example.com", false},
		{"HTTPS URL", "https://example.com/profile", false},
		{"Name with apostrophe", "John O'Brien", false},
		// Boundary: "javascript" without the colon is a plain word;
		// the pattern only matches with its full "javascript:" length.
		{"javascript without colon", "javascript", false},
		// Boundary: exactly maxStringLength (256) is allowed, 257 is not.
		{"exactly max length", strings.Repeat("a", 256), false},
		{"over max length", strings.Repeat("a", 257), true},
		// The length limit counts bytes (len), not runes:
		// a 100-character multibyte string is 300 bytes and exceeds the cap.
		{"100 multibyte chars (300 bytes)", strings.Repeat("世", 100), true},
		{"85 multibyte chars (255 bytes)", strings.Repeat("世", 85), false},
		// The pattern detector is byte-based ASCII matching:
		// visually similar non-ASCII sequences are NOT the ASCII attack patterns and pass (no unicode normalization or folding happens either way).
		// The rows must not embed real ASCII patterns — "alert(" alone is dangerous.
		{"fullwidth script tag", "＜script＞ページ", false},
		{"cyrillic homoglyph javascript URI", "javasсript:страница", false},
		{"NFD decomposed text", "café@example.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := Claims{UserID: "user123", Username: tt.pattern}
			_, err := processor.Create(&claims)
			if tt.wantError && err == nil {
				t.Errorf("Should reject: %s", tt.name)
			}
			if !tt.wantError && err != nil {
				t.Errorf("Should accept %s: %v", tt.name, err)
			}
		})
	}

	// CreateRefresh routes through the same sanitizer and must reject dangerous patterns identically.
	claims := &Claims{UserID: "<script>alert('xss')</script>", Username: "test"}
	if _, err := processor.CreateRefresh(claims); err == nil {
		t.Error("CreateRefresh should reject dangerous patterns")
	}
}

// TestAllDangerousPatternsDetected walks every dangerousPatterns entry through matchPatternsAt's mask routing directly:
// a pattern that its own first-byte mask fails to route to a match means the init derivation of patternMask dropped it —
// a silent detection hole the end-to-end table above (representative patterns only) would not necessarily catch.
// The second half pins the common false-positive shape ("permission" embeds "on") as non-matching.
func TestAllDangerousPatternsDetected(t *testing.T) {
	for i, pattern := range dangerousPatterns {
		if !matchPatternsAt(pattern, 0, patternMask[pattern[0]]) {
			t.Errorf("dangerousPatterns[%d] %q: not matched at position 0 — mask or pre-filter derivation dropped it", i, pattern)
		}
	}
	if matchPatternsAt("permission", 8, patternMask['o']) {
		t.Error(`matchPatternsAt("permission", 8) matched: "on" prefix must not false-positive`)
	}
}

// TestValidateRegisteredClaimsStrings exercises the registered-claims string sanitizer directly:
// length limits and injection patterns on Issuer, Subject, ID and Audience.
func TestValidateRegisteredClaimsStrings(t *testing.T) {
	tests := []struct {
		name      string
		rc        RegisteredClaims
		wantError bool
	}{
		{"ValidDefaults", RegisteredClaims{}, false},
		{"ValidIssuer", RegisteredClaims{Issuer: "my-service"}, false},
		{"TooLongIssuer", RegisteredClaims{Issuer: strings.Repeat("a", 257)}, true},
		{"TooLongSubject", RegisteredClaims{Subject: strings.Repeat("a", 257)}, true},
		{"TooLongID", RegisteredClaims{ID: strings.Repeat("a", 257)}, true},
		{"TooLongTokenType", RegisteredClaims{TokenType: strings.Repeat("a", 257)}, true},
		{"TooManyAudience", RegisteredClaims{Audience: make([]string, 101)}, true},
		{"DangerousIssuer", RegisteredClaims{Issuer: "<script>alert(1)</script>"}, true},
		{"DangerousSubject", RegisteredClaims{Subject: "javascript:alert(1)"}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRegisteredClaimsStrings(&tt.rc)
			if tt.wantError && err == nil {
				t.Error("Expected error")
			}
			if !tt.wantError && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

// --- Clock gates (moved from processor_test.go: timing is validation) ---

// TestClockSkew covers the Config.ClockSkew leeway applied to exp and nbf.
// A zero ClockSkew preserves the historical strict timing checks (regression guard);
// a positive ClockSkew widens the acceptance window symmetrically.
func TestClockSkew(t *testing.T) {
	now := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)

	// issue signs a token whose ExpiresAt = now+expOff and NotBefore = now+nbfOff.
	// Create does not run timing checks, so past/future timestamps are accepted at issuance;
	// timing is enforced on the Parse path.
	issue := func(t *testing.T, p *Processor, expOff, nbfOff time.Duration) string {
		t.Helper()
		c := &Claims{UserID: "skew-user", Username: "test"}
		c.ExpiresAt = NewNumericDate(now.Add(expOff))
		c.NotBefore = NewNumericDate(now.Add(nbfOff))
		tok, err := p.Create(c)
		if err != nil {
			t.Fatalf("Create failed: %v", err)
		}
		return tok
	}

	const skew = 30 * time.Second
	cases := []struct {
		name      string
		clockSkew time.Duration
		expOff    time.Duration
		nbfOff    time.Duration
		wantErr   error // nil == token accepted
	}{
		{"exp just past, no skew -> expired", 0, -10 * time.Second, 0, ErrTokenExpired},
		{"exp just past, within skew -> valid", skew, -10 * time.Second, 0, nil},
		{"exp past beyond skew -> expired", skew, -40 * time.Second, 0, ErrTokenExpired},
		// Exact boundary: expiry is now.After(exp+skew),
		// so exp == now (with zero skew) is the last instant the token is still accepted.
		{"exp exactly now, no skew -> still valid", 0, 0, 0, nil},
		{"nbf just future, no skew -> not valid yet", 0, time.Hour, 10 * time.Second, ErrTokenNotValidYet},
		{"nbf just future, within skew -> valid", skew, time.Hour, 10 * time.Second, nil},
		{"nbf future beyond skew -> not valid yet", skew, time.Hour, 40 * time.Second, ErrTokenNotValidYet},
		{"zero skew, valid token still valid", 0, time.Hour, 0, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestProcessorWithConfig(t, func(c *Config) {
				c.Clock = FixedClock{T: now}
				c.ClockSkew = tc.clockSkew
			})
			t.Cleanup(func() { _ = p.Close() })

			tok := issue(t, p, tc.expOff, tc.nbfOff)
			_, err := p.Parse(tok)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("expected valid token, got err=%v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
		})
	}

	t.Run("negative skew rejected at construction", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.SecretKey = testSecretKey
		cfg.ClockSkew = -1 * time.Second
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("expected ErrInvalidConfig for negative skew, got %v", err)
		}
	})

	t.Run("skew above the one-hour bound rejected at construction", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.SecretKey = testSecretKey
		cfg.ClockSkew = time.Hour + time.Nanosecond
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("expected ErrInvalidConfig for skew > 1h, got %v", err)
		}
	})

	t.Run("skew exactly at the bound accepted", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.SecretKey = testSecretKey
		cfg.ClockSkew = time.Hour
		p, err := New(cfg)
		if err != nil {
			t.Fatalf("expected skew == 1h to be accepted, got %v", err)
		}
		_ = p.Close()
	})
}

func TestClockProviders(t *testing.T) {
	t.Run("SystemClock", func(t *testing.T) {
		clock := SystemClock{}
		now := clock.Now()
		if now.IsZero() {
			t.Error("SystemClock.Now() should not return zero time")
		}
		if diff := time.Since(now); diff < 0 || diff > time.Second {
			t.Errorf("SystemClock.Now() unexpected time difference: %v", diff)
		}
	})

	t.Run("FixedClock", func(t *testing.T) {
		fixedTime := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
		clock := FixedClock{T: fixedTime}

		if !clock.Now().Equal(fixedTime) {
			t.Errorf("FixedClock.Now() = %v, want %v", clock.Now(), fixedTime)
		}
		if !clock.Now().Equal(clock.Now()) {
			t.Error("FixedClock.Now() should return same time on multiple calls")
		}
	})

	// End-to-end: the injected clock drives the IssuedAt default, not the system clock.
	t.Run("injected clock drives IssuedAt", func(t *testing.T) {
		fixedTime := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
		p := newTestProcessorWithConfig(t, func(c *Config) { c.Clock = FixedClock{T: fixedTime} })
		defer func() { _ = p.Close() }() // best-effort cleanup

		token, err := p.Create(&Claims{UserID: "clock-user", Username: "test"})
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}

		parsed, err := p.Parse(token)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if !parsed.IssuedAt.Equal(fixedTime) {
			t.Errorf("IssuedAt = %v, want %v", parsed.IssuedAt, fixedTime)
		}
	})
}
