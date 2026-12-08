package jwt

import (
	"encoding/json"
	"errors"
	"testing"
)

// nilRegisteredClaimsClaims is a deliberately broken CustomClaims
// implementation: GetRegisteredClaims returns nil, which every Processor path
// that dereferences the result must convert to a returned error.
type nilRegisteredClaimsClaims struct {
	RegisteredClaims
}

func (c *nilRegisteredClaimsClaims) GetRegisteredClaims() *RegisteredClaims { return nil }
func (c *nilRegisteredClaimsClaims) Validate() error                        { return nil }

// flakyRegisteredClaims returns nil on every even call, so the nil return
// surfaces at varying consumption points across an operation. Every
// GetRegisteredClaims consumption site routes through requireRegisteredClaims,
// so no interleaving may panic regardless of where the nil lands.
type flakyRegisteredClaims struct {
	RegisteredClaims
	calls int
}

func (c *flakyRegisteredClaims) GetRegisteredClaims() *RegisteredClaims {
	c.calls++
	if c.calls%2 == 0 {
		return nil
	}
	return &c.RegisteredClaims
}

func (c *flakyRegisteredClaims) Validate() error { return nil }

// mustNotPanic runs f, reporting a panic as a test error.
func mustNotPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked instead of returning an error: %v", name, r)
		}
	}()
	f()
}

// TestNilProcessorNoPanic guards nil-receiver safety on the whole Processor
// surface: every method reports ErrProcessorClosed (IsClosed reports true)
// instead of dereferencing the nil receiver.
func TestNilProcessorNoPanic(t *testing.T) {
	var p *Processor

	cases := []struct {
		name string
		run  func() error
	}{
		{"Create", func() error { _, err := p.Create(&Claims{UserID: "u"}); return err }},
		{"CreateRefresh", func() error { _, err := p.CreateRefresh(&Claims{UserID: "u"}); return err }},
		{"Parse", func() error { _, err := p.Parse("a.b.c"); return err }},
		{"Refresh", func() error { _, err := p.Refresh("a.b.c"); return err }},
		{"Revoke", func() error { return p.Revoke("a.b.c") }},
		{"IsRevoked", func() error { _, err := p.IsRevoked("a.b.c"); return err }},
		{"ParseUnverified", func() error { return p.ParseUnverified("a.b.c", &Claims{}) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got error
			mustNotPanic(t, c.name, func() { got = c.run() })
			if !errors.Is(got, ErrProcessorClosed) {
				t.Errorf("%s: want ErrProcessorClosed, got %v", c.name, got)
			}
		})
	}

	t.Run("ParseInto", func(t *testing.T) {
		mustNotPanic(t, "ParseInto", func() { _, _ = p.ParseInto("a.b.c", &Claims{}) })
	})
	t.Run("RefreshInto", func(t *testing.T) {
		mustNotPanic(t, "RefreshInto", func() { _, _ = p.RefreshInto("a.b.c", &Claims{}) })
	})
	t.Run("Close", func(t *testing.T) {
		mustNotPanic(t, "Close", func() {
			if err := p.Close(); !errors.Is(err, ErrProcessorClosed) {
				t.Errorf("Close: want ErrProcessorClosed, got %v", err)
			}
		})
	})
	t.Run("IsClosed", func(t *testing.T) {
		mustNotPanic(t, "IsClosed", func() {
			if !p.IsClosed() {
				t.Error("IsClosed on nil processor: want true")
			}
		})
	})
}

// TestNilRateLimiterNoPanic guards nil-receiver safety on RateLimiter: Allow
// and AllowN deny (fail-closed), Reset and Close are no-ops.
func TestNilRateLimiterNoPanic(t *testing.T) {
	var rl *RateLimiter

	mustNotPanic(t, "Allow", func() {
		if rl.Allow("key") {
			t.Error("Allow on nil limiter: want denial")
		}
	})
	mustNotPanic(t, "AllowN", func() {
		if rl.AllowN("key", 1) {
			t.Error("AllowN on nil limiter: want denial")
		}
	})
	mustNotPanic(t, "Reset", func() { rl.Reset("key") })
	mustNotPanic(t, "Close", func() { rl.Close() })

	// A typed-nil *RateLimiter injected through Config.RateLimiter reaches the
	// same guards via the Processor: the limiter interface is non-nil, so
	// checkRateLimit calls through to the nil receiver and must fail closed
	// (ErrRateLimitExceeded), not panic.
	cfg := DefaultConfig()
	cfg.SecretKey = testSecretKey
	cfg.RateLimiter = rl
	processor, err := New(cfg)
	if err != nil {
		t.Fatalf("New with typed-nil limiter: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	mustNotPanic(t, "Create via typed-nil limiter", func() {
		_, err := processor.Create(&Claims{UserID: "rate-limited"})
		if !errors.Is(err, ErrRateLimitExceeded) {
			t.Errorf("Create with nil limiter: want ErrRateLimitExceeded, got %v", err)
		}
	})
}

// TestTypedNilClaimsNoPanic guards the typed-nil seam: a (*Claims)(nil) boxed
// in a CustomClaims or any parameter passes every interface non-nil check,
// yet has a nil pointer receiver — and *Claims implements FastUnmarshaler, so
// the parse fast path would call methods on the nil receiver before
// encoding/json ever gets the chance to reject the nil destination with
// InvalidUnmarshalError. Every entry point must return an error instead.
func TestTypedNilClaimsNoPanic(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("newTestProcessor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	access, err := processor.Create(&Claims{UserID: "typed-nil"})
	if err != nil {
		t.Fatalf("setup Create failed: %v", err)
	}
	refresh, err := processor.CreateRefresh(&Claims{UserID: "typed-nil"})
	if err != nil {
		t.Fatalf("setup CreateRefresh failed: %v", err)
	}

	var typedNil *Claims
	// invalidClaims entries must return ErrInvalidClaims, matching the
	// Create-path behavior for the same input (validateCustomClaims).
	invalidClaims := []struct {
		name string
		run  func() error
	}{
		{"Create", func() error { _, err := processor.Create(typedNil); return err }},
		{"CreateRefresh", func() error { _, err := processor.CreateRefresh(typedNil); return err }},
		{"ParseInto", func() error { _, err := processor.ParseInto(access, typedNil); return err }},
		{"RefreshInto", func() error { _, err := processor.RefreshInto(refresh, typedNil); return err }},
	}
	for _, tc := range invalidClaims {
		t.Run(tc.name, func(t *testing.T) {
			var got error
			mustNotPanic(t, tc.name, func() { got = tc.run() })
			if !errors.Is(got, ErrInvalidClaims) {
				t.Errorf("%s: want ErrInvalidClaims, got %v", tc.name, got)
			}
		})
	}

	// A nil CustomClaims interface (as opposed to a typed nil) passes no
	// non-nil check at all: requireNonNilClaims rejects it on the create
	// paths and the *Into parse paths alike.
	nilInterface := []struct {
		name string
		run  func() error
	}{
		{"Create nil interface", func() error { _, err := processor.Create(nil); return err }},
		{"CreateRefresh nil interface", func() error { _, err := processor.CreateRefresh(nil); return err }},
		{"ParseInto nil interface", func() error { _, err := processor.ParseInto(access, nil); return err }},
		{"RefreshInto nil interface", func() error { _, err := processor.RefreshInto(refresh, nil); return err }},
	}
	for _, tc := range nilInterface {
		t.Run(tc.name, func(t *testing.T) {
			var got error
			mustNotPanic(t, tc.name, func() { got = tc.run() })
			if !errors.Is(got, ErrInvalidClaims) {
				t.Errorf("%s: want ErrInvalidClaims, got %v", tc.name, got)
			}
		})
	}

	// ParseUnverified takes any, so it rejects the nil destination lower in
	// the stack (encoding/json's InvalidUnmarshalError) — an error, not a panic.
	t.Run("ParseUnverified", func(t *testing.T) {
		var got error
		mustNotPanic(t, "ParseUnverified", func() { got = processor.ParseUnverified(access, typedNil) })
		if got == nil {
			t.Error("ParseUnverified with typed-nil claims: want an error")
		}
	})

	// A typed-nil custom type is rejected by the shared requireNonNilClaims
	// guard before any pointer-receiver method call, so every claims-taking
	// entry point reports ErrInvalidClaims. The create paths are the sharp
	// edge: they invoke Validate()/GetRegisteredClaims() directly, which on a
	// nil receiver panics at the first field access.
	var typedNilCustom *TestCustomClaims
	customCases := []struct {
		name string
		run  func() error
	}{
		{"ParseInto custom", func() error { _, err := processor.ParseInto(access, typedNilCustom); return err }},
		{"RefreshInto custom", func() error { _, err := processor.RefreshInto(refresh, typedNilCustom); return err }},
		{"Create custom", func() error { _, err := processor.Create(typedNilCustom); return err }},
		{"CreateRefresh custom", func() error { _, err := processor.CreateRefresh(typedNilCustom); return err }},
	}
	for _, tc := range customCases {
		t.Run(tc.name, func(t *testing.T) {
			var got error
			mustNotPanic(t, tc.name, func() { got = tc.run() })
			if !errors.Is(got, ErrInvalidClaims) {
				t.Errorf("%s with typed-nil custom claims: want ErrInvalidClaims, got %v", tc.name, got)
			}
		})
	}

	// ParseUnverified takes any (not CustomClaims), so requireNonNilClaims
	// does not apply; the nil destination is rejected lower in the stack by
	// encoding/json's InvalidUnmarshalError — an error, not a panic.
	t.Run("ParseUnverified custom", func(t *testing.T) {
		var got error
		mustNotPanic(t, "ParseUnverified custom", func() { got = processor.ParseUnverified(access, typedNilCustom) })
		if got == nil {
			t.Error("ParseUnverified with typed-nil custom claims: want an error")
		}
	})
}

// TestNilGetRegisteredClaimsNoPanic guards the requireRegisteredClaims choke
// points: a CustomClaims implementation whose GetRegisteredClaims returns nil
// must surface ErrInvalidClaims from every entry point that consumes custom
// claims, never a nil-pointer panic.
func TestNilGetRegisteredClaimsNoPanic(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("newTestProcessor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	// A real, signed token so the nil-rc claims actually reach the field
	// consumption steps after a successful parse.
	token, err := processor.CreateRefresh(&Claims{UserID: "user123"})
	if err != nil {
		t.Fatalf("setup CreateRefresh failed: %v", err)
	}

	c := &nilRegisteredClaimsClaims{}
	cases := []struct {
		name string
		run  func() error
	}{
		{"Create", func() error { _, err := processor.Create(c); return err }},
		{"CreateRefresh", func() error { _, err := processor.CreateRefresh(c); return err }},
		{"ParseInto", func() error { _, err := processor.ParseInto(token, c); return err }},
		{"RefreshInto", func() error { _, err := processor.RefreshInto(token, c); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got error
			mustNotPanic(t, tc.name, func() { got = tc.run() })
			if !errors.Is(got, ErrInvalidClaims) {
				t.Errorf("%s: want ErrInvalidClaims, got %v", tc.name, got)
			}
		})
	}

	// The flaky variant must never panic no matter which consumption site the
	// nil return lands on; the error is still ErrInvalidClaims because a valid
	// token passes every other check.
	t.Run("flaky", func(t *testing.T) {
		flaky := func(name string, run func() error) {
			t.Run(name, func(t *testing.T) {
				var got error
				mustNotPanic(t, name, func() { got = run() })
				if !errors.Is(got, ErrInvalidClaims) {
					t.Errorf("%s: want ErrInvalidClaims, got %v", name, got)
				}
			})
		}
		flaky("Create", func() error { _, err := processor.Create(&flakyRegisteredClaims{}); return err })
		flaky("CreateRefresh", func() error { _, err := processor.CreateRefresh(&flakyRegisteredClaims{}); return err })
		flaky("ParseInto", func() error { _, err := processor.ParseInto(token, &flakyRegisteredClaims{}); return err })
		flaky("RefreshInto", func() error { _, err := processor.RefreshInto(token, &flakyRegisteredClaims{}); return err })
	})
}

// TestZeroValueProcessorNoPanic guards the zero-value seam: a Processor
// constructed as a zero value (bypassing New) has a nil clock, which the
// signing paths would dereference. Every operation must report
// ErrProcessorNotInitialized instead of panicking. Close still succeeds (it
// is the closer, not an operation); after that, the closed state takes
// precedence and operations report ErrProcessorClosed.
func TestZeroValueProcessorNoPanic(t *testing.T) {
	var zero Processor

	if zero.IsClosed() {
		t.Error("IsClosed on zero-value processor before Close: want false")
	}

	cases := []struct {
		name string
		run  func() error
	}{
		{"Create", func() error { _, err := zero.Create(&Claims{UserID: "u"}); return err }},
		{"CreateRefresh", func() error { _, err := zero.CreateRefresh(&Claims{UserID: "u"}); return err }},
		{"Parse", func() error { _, err := zero.Parse("a.b.c"); return err }},
		{"Refresh", func() error { _, err := zero.Refresh("a.b.c"); return err }},
		{"RefreshInto", func() error { _, err := zero.RefreshInto("a.b.c", &Claims{}); return err }},
		{"ParseInto", func() error { _, err := zero.ParseInto("a.b.c", &Claims{}); return err }},
		{"Revoke", func() error { return zero.Revoke("a.b.c") }},
		{"IsRevoked", func() error { _, err := zero.IsRevoked("a.b.c"); return err }},
		{"ParseUnverified", func() error { return zero.ParseUnverified("a.b.c", &Claims{}) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got error
			mustNotPanic(t, c.name, func() { got = c.run() })
			if !errors.Is(got, ErrProcessorNotInitialized) {
				t.Errorf("%s: want ErrProcessorNotInitialized, got %v", c.name, got)
			}
		})
	}

	t.Run("Close", func(t *testing.T) {
		mustNotPanic(t, "Close", func() {
			if err := zero.Close(); err != nil {
				t.Errorf("Close on zero-value processor: want nil, got %v", err)
			}
		})
	})
	t.Run("IsClosed after Close", func(t *testing.T) {
		mustNotPanic(t, "IsClosed", func() {
			if !zero.IsClosed() {
				t.Error("IsClosed after Close: want true")
			}
		})
	})
	t.Run("Create after Close", func(t *testing.T) {
		var got error
		mustNotPanic(t, "Create after Close", func() {
			_, got = zero.Create(&Claims{UserID: "u"})
		})
		if !errors.Is(got, ErrProcessorClosed) {
			t.Errorf("Create after Close: want ErrProcessorClosed, got %v", got)
		}
	})
}

// TestNilClaimsJSONMethodsNoPanic guards the (*Claims)(nil) JSON seam:
// AppendJSON and MarshalJSON are pointer-receiver methods a caller can invoke
// directly on a typed nil, and both must behave like json.Marshal of a nil
// pointer — emitting "null", never panicking. (UnmarshalFastJSON already
// declines a nil receiver; this closes the marshal-direction counterpart.)
func TestNilClaimsJSONMethodsNoPanic(t *testing.T) {
	var c *Claims

	var appended []byte
	var err error
	mustNotPanic(t, "AppendJSON", func() { appended, err = c.AppendJSON(nil) })
	if err != nil {
		t.Errorf("AppendJSON: want nil error, got %v", err)
	}
	if string(appended) != "null" {
		t.Errorf("AppendJSON on nil receiver: want \"null\", got %q", appended)
	}

	var marshaled []byte
	mustNotPanic(t, "MarshalJSON", func() { marshaled, err = c.MarshalJSON() })
	if err != nil {
		t.Errorf("MarshalJSON: want nil error, got %v", err)
	}
	if string(marshaled) != "null" {
		t.Errorf("MarshalJSON on nil receiver: want \"null\", got %q", marshaled)
	}

	// Byte-for-byte equivalence with encoding/json's pointer-nil behavior,
	// per the AppendJSON contract.
	var std []byte
	mustNotPanic(t, "json.Marshal", func() { std, err = json.Marshal(c) })
	if err != nil {
		t.Errorf("json.Marshal((*Claims)(nil)): want nil error, got %v", err)
	}
	if string(std) != string(appended) {
		t.Errorf("AppendJSON nil output %q diverges from json.Marshal %q", appended, std)
	}
}

// TestProcessorCloseLifecycle covers the close transition on a live
// processor: IsClosed flips false→true at Close, and a second Close reports
// ErrProcessorClosed (idempotent, no panic).
func TestProcessorCloseLifecycle(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}

	if processor.IsClosed() {
		t.Error("Processor should not be closed initially")
	}
	if err := processor.Close(); err != nil {
		t.Fatalf("First Close failed: %v", err)
	}
	if !processor.IsClosed() {
		t.Error("Processor should be closed after Close()")
	}
	if err := processor.Close(); !errors.Is(err, ErrProcessorClosed) {
		t.Errorf("Second Close should return ErrProcessorClosed, got: %v", err)
	}
}

// TestClosedProcessorOperations verifies the closed-receiver contract: after
// Close, every operation reports ErrProcessorClosed. (The nil- and
// zero-receiver counterparts are the tables above.)
func TestClosedProcessorOperations(t *testing.T) {
	processor, err := newTestProcessor(testSecretKey)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	if err := processor.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	claims := Claims{UserID: "user1", Username: "test"}

	tests := []struct {
		name string
		fn   func() error
	}{
		{"Create", func() error { _, e := processor.Create(&claims); return e }},
		{"Parse", func() error { _, e := processor.Parse("a.b.c"); return e }},
		{"CreateRefresh", func() error { _, e := processor.CreateRefresh(&claims); return e }},
		{"Refresh", func() error { _, e := processor.Refresh("a.b.c"); return e }},
		{"Revoke", func() error { return processor.Revoke("a.b.c") }},
		{"IsRevoked", func() error { _, e := processor.IsRevoked("a.b.c"); return e }},
		{"ParseUnverified", func() error { return processor.ParseUnverified("a.b.c", &Claims{}) }},
		{"ParseInto", func() error { _, e := processor.ParseInto("a.b.c", &claims); return e }},
		{"RefreshInto", func() error { _, e := processor.RefreshInto("a.b.c", &claims); return e }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.fn(); !errors.Is(err, ErrProcessorClosed) {
				t.Errorf("Expected ErrProcessorClosed, got %v", err)
			}
		})
	}
}
