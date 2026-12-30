package jwt

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Size-boundary regression tests (see changes.log: Create/Parse round-trip consistency).
//
// Two invariants are pinned here:
//  1. Every claims value Create accepts produces a token Parse accepts — the documented
//     per-field maxima (100 permissions + 100 scopes + 100 audience entries + 50 extra
//     pairs of 256-byte strings, ≈105 KB of decoded JSON) must round-trip, so the parse-side
//     segment bounds (maxTokenLength / maxSegmentLength / maxDecodedSize in internal/) are
//     sized above that worst case.
//  2. Claims whose JSON encoding exceeds the signing-side cap (escape-heavy strings expand
//     up to 3x in JSON — e.g. runs of \t or invalid UTF-8) fail at Create with
//     ErrClaimsTooLarge instead of minting a token Parse would reject as oversized.

const sizeTestSecret = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"

func newSizeTestProcessor(t *testing.T) *Processor {
	t.Helper()
	cfg := DefaultConfig()
	cfg.SecretKey = sizeTestSecret
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// TestRoundTripDocumentedMaxClaims pins invariant 1: a claims value built from the
// documented per-field maxima — every array full, every string exactly maxStringLength
// bytes — must round-trip through Create and Parse. This was the failure mode the old
// parse bounds (128 KiB token / 64 KiB decoded segment) shipped with: Create minted a
// ~139 KB token that Parse rejected as "token too large".
func TestRoundTripDocumentedMaxClaims(t *testing.T) {
	p := newSizeTestProcessor(t)

	s := strings.Repeat("a", maxStringLength)
	c := &Claims{
		UserID:      s,
		Username:    s,
		Role:        s,
		SessionID:   s,
		ClientID:    s,
		Permissions: make([]string, maxArraySize),
		Scopes:      make([]string, maxArraySize),
		Extra:       make(map[string]any, maxExtraSize),
	}
	c.Subject = s
	for i := range c.Permissions {
		c.Permissions[i] = s
		c.Scopes[i] = s
	}
	c.Audience = make(StringOrSlice, maxArraySize)
	for i := range c.Audience {
		c.Audience[i] = s
	}
	for i := range maxExtraSize {
		// Key + value both at the 256-byte cap (4 digits distinguish the keys).
		c.Extra[fmt.Sprintf("k%03d%s", i, s[:252])] = s
	}

	token, err := p.Create(c)
	if err != nil {
		t.Fatalf("Create rejected the documented-max claims: %v", err)
	}
	t.Logf("documented-max token length: %d", len(token))

	got, err := p.Parse(token)
	if err != nil {
		t.Fatalf("Parse rejected Create's own token (%d chars): %v", len(token), err)
	}
	if got.UserID != s || len(got.Permissions) != maxArraySize || len(got.Extra) != maxExtraSize {
		t.Fatal("round-trip claims mismatch")
	}
}

// TestCreateRejectsOversizedClaimsPayload pins invariant 2: tab-only strings pass every
// per-field check (tab is an allowed character, 256 bytes is the allowed length) but
// expand 2x in JSON (each \t escapes to two bytes). A payload of them crosses the signing
// cap, and Create must fail closed with ErrClaimsTooLarge instead of minting a token
// Parse would reject.
func TestCreateRejectsOversizedClaimsPayload(t *testing.T) {
	p := newSizeTestProcessor(t)

	tabs := strings.Repeat("\t", maxStringLength)
	c := &Claims{UserID: "size-cap"}
	c.Permissions = make([]string, maxArraySize)
	c.Scopes = make([]string, maxArraySize)
	for i := range c.Permissions {
		c.Permissions[i] = tabs
		c.Scopes[i] = tabs
	}
	c.Audience = make(StringOrSlice, maxArraySize)
	for i := range c.Audience {
		c.Audience[i] = tabs
	}

	token, err := p.Create(c)
	if err == nil {
		t.Fatalf("Create signed a %d-char token whose claims exceed the signing cap", len(token))
	}
	if !errors.Is(err, ErrClaimsTooLarge) {
		t.Fatalf("expected ErrClaimsTooLarge, got: %v", err)
	}
	if token != "" {
		t.Fatal("no token may be returned on the size-cap rejection")
	}

	// The same claims minus the expansion-heavy arrays must still be signable:
	// the cap bounds the ENCODED payload, not the field count.
	c.Permissions = nil
	c.Scopes = nil
	c.Audience = nil
	if _, err := p.Create(c); err != nil {
		t.Fatalf("Create rejected ordinary claims after the cap rejection: %v", err)
	}
}

// TestExtraStringSliceCapIsRoundTripSafe double-checks the []string extra cap end-to-end:
// at the cap the token must round-trip, and one element beyond the cap must fail Create.
func TestExtraStringSliceCapIsRoundTripSafe(t *testing.T) {
	p := newSizeTestProcessor(t)

	s := strings.Repeat("b", maxStringLength)
	mk := func(n int) *Claims {
		c := &Claims{UserID: "extra-cap"}
		c.Extra = map[string]any{"tags": make([]string, n)}
		for i := range n {
			c.Extra["tags"].([]string)[i] = s
		}
		return c
	}

	token, err := p.Create(mk(maxArraySize))
	if err != nil {
		t.Fatalf("Create rejected a cap-sized []string extra: %v", err)
	}
	if _, err := p.Parse(token); err != nil {
		t.Fatalf("cap-sized []string extra token does not round-trip: %v", err)
	}

	if _, err := p.Create(mk(maxArraySize + 1)); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("expected ErrInvalidClaims for an over-cap []string extra, got: %v", err)
	}
}
