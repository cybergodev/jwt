package jwt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"unsafe"

	"github.com/cybergodev/jwt/internal"
)

// This file provides specialized JSON encoding and decoding for the built-in Claims type:
// encoding/json's reflection-based machinery dominated both hot paths and every allocation on the parse path.
//
// Safety contract:
// both directions defer to encoding/json for anything they cannot reproduce byte-for-byte.
//
//   - Encoding: the fast appender writes fields directly only when their content provably needs no JSON escaping;
//     anything else (non-ASCII, quotes, backslashes, HTML-significant bytes,
//     non-string Extra values) is delegated to encoding/json per value.
//   - Decoding: the object scanner validates JSON structure strictly and bails out —
//     falling back to a full encoding/json decode —
//     on every form it does not fully understand (escaped keys or string values,
//     non-string scalars where a type error is required, unusual numbers,
//     nesting past encoding/json's depth limit, trailing garbage, ...).
//     The fallback re-derives the authoritative result,
//     so observable behavior (decoded values AND error values) stays identical to encoding/json's —
//     with one exception: the decode caps (ErrClaimsArrayTooLarge;
//     coverage enumerated in errors.go) are hard rejections on both decode paths,
//     because the fallback would allocate the very structure the caps exist to bound.
//     Differential tests and a fuzz target in encoding_test.go and fuzz_test.go pin this equivalence.
//
// The append-style entry point (AppendJSON) additionally lets the signing pipeline encode claims straight into its pooled buffer,
// skipping the marshal-then-copy pass the json.Encoder performs.
//
// Decoded strings are copied into per-structure "slabs" (see slabString):
// one shared allocation replaces one per string,
// and the copies are just as private as individually allocated strings —
// the source bytes live in pooled buffers that are reused after the decode.

// errClaimsJSONFallback tells UnmarshalJSON that the fast scanner could not handle the input and the fallback decode should run.
// The one exception is ErrClaimsArrayTooLarge (aliased from internal):
// a hard decode rejection on both paths — the fallback must not re-run,
// or it would allocate the very structure the element cap exists to prevent.
var errClaimsJSONFallback = errors.New("claims JSON fast path inapplicable")

// maxDecodedArrayItems caps the element count of any single claims array field at decode time,
// and (as the same pre-verification DoS guard) the entry count of the merged "extra" map,
// and the whole-segment string-token count of a declined extra segment:
// quote-dense payloads otherwise amplify ~12x —
// a 64KB payload decoding into ~760KB of []string/[]any/map/slab allocations —
// before the signature is even checked.
// Creation enforces maxArraySize (100 arrays) and maxExtraSize (50 map entries);
// the decode cap allows 10x headroom for tokens from other issuers.
const maxDecodedArrayItems = 1000

// jsonArrayOverLimit reports whether the JSON array v carries more than maxDecodedArrayItems top-level elements.
// Two cheap estimates gate the exact structural walk:
// quotes/2 bounds string-element arrays and commas+1 bounds scalar/number-only arrays (which quotes alone would miss).
// Both estimates can only OVERSHOOT (nested containers, commas inside strings), never undershoot,
// so an estimate within the cap is conclusive and plain arrays — the overwhelming case —
// never pay the exact walk; an over-cap estimate is decided by the exact count,
// so the limit cannot false-positive.
func jsonArrayOverLimit(v []byte) bool {
	if len(v) == 0 || v[0] != '[' {
		return false
	}
	estimate := max(bytes.Count(v, []byte{'"'})/2, bytes.Count(v, []byte{','})+1)
	if estimate <= maxDecodedArrayItems {
		return false
	}
	return countJSONArrayElements(v) > maxDecodedArrayItems
}

// jsonDeepOverLimit reports whether the JSON value v carries more than maxDecodedArrayItems string tokens across ALL nesting levels,
// map keys included — the fallback materializes each as a key or a copied string.
// It guards the extra-map values the fast scanner declines:
// the encoding/json fallback materializes nested containers into []any / map[string]any,
// so a declined shape must obey the same decode cap as accepted ones.
// The quote-pair estimate gates the exact walk exactly like jsonArrayOverLimit:
// it can only overshoot, so values within the cap never pay the walk,
// and an over-cap estimate is decided by the exact deep count,
// so the limit cannot false-positive on escaped-quote-dense but small inputs.
func jsonDeepOverLimit(v []byte) bool {
	if bytes.Count(v, []byte{'"'})/2 <= maxDecodedArrayItems {
		return false
	}
	return countJSONStringsDeep(v) > maxDecodedArrayItems
}

// countJSONStringsDeep returns the exact number of JSON string tokens in v at every nesting level,
// or 0 when v cannot be fully verified (callers treat 0 as "unknown" and skip the limit —
// the encoding/json fallback then owns any error).
// Escaped quotes inside strings are consumed by scanJSONString and therefore never inflate the count.
func countJSONStringsDeep(v []byte) int {
	count, _, ok := countJSONStringsValue(v, internal.SkipJSONSpace(v, 0), 0)
	if !ok {
		return 0
	}
	return count
}

// countJSONStringsValue counts the string tokens of the JSON value starting at data[i] and returns the index just past it.
// Mirrors scanJSONValue's grammar walk (same strictness, same depth bound);
// any unverifiable input reports ok=false.
func countJSONStringsValue(data []byte, i, depth int) (count, end int, ok bool) {
	if depth > maxJSONDepth {
		return 0, 0, false
	}
	if i >= len(data) {
		return 0, 0, false
	}
	switch c := data[i]; {
	case c == '"':
		e, _, err := scanJSONString(data, i)
		if err != nil {
			return 0, 0, false
		}
		return 1, e, true
	case c == '{':
		i = internal.SkipJSONSpace(data, i+1)
		if i >= len(data) {
			return 0, 0, false
		}
		if data[i] == '}' {
			return 0, i + 1, true
		}
		total := 0
		for {
			if i >= len(data) || data[i] != '"' {
				return 0, 0, false
			}
			e, _, err := scanJSONString(data, i)
			if err != nil {
				return 0, 0, false
			}
			total++ // the key is a string token too
			i = internal.SkipJSONSpace(data, e)
			if i >= len(data) || data[i] != ':' {
				return 0, 0, false
			}
			i = internal.SkipJSONSpace(data, i+1)
			sub, e2, ok2 := countJSONStringsValue(data, i, depth+1)
			if !ok2 {
				return 0, 0, false
			}
			total += sub
			i = internal.SkipJSONSpace(data, e2)
			if i >= len(data) {
				return 0, 0, false
			}
			switch data[i] {
			case ',':
				i = internal.SkipJSONSpace(data, i+1)
			case '}':
				return total, i + 1, true
			default:
				return 0, 0, false
			}
		}
	case c == '[':
		i = internal.SkipJSONSpace(data, i+1)
		if i >= len(data) {
			return 0, 0, false
		}
		if data[i] == ']' {
			return 0, i + 1, true
		}
		total := 0
		for {
			sub, e2, ok2 := countJSONStringsValue(data, i, depth+1)
			if !ok2 {
				return 0, 0, false
			}
			total += sub
			i = internal.SkipJSONSpace(data, e2)
			if i >= len(data) {
				return 0, 0, false
			}
			switch data[i] {
			case ',':
				i = internal.SkipJSONSpace(data, i+1)
			case ']':
				return total, i + 1, true
			default:
				return 0, 0, false
			}
		}
	case c == 't' || c == 'f' || c == 'n':
		e, _, err := scanJSONBoolOrNull(data, i)
		if err != nil {
			return 0, 0, false
		}
		return 0, e, true
	case c == '-' || (c >= '0' && c <= '9'):
		e, err := scanJSONNumber(data, i)
		if err != nil {
			return 0, 0, false
		}
		return 0, e, true
	}
	return 0, 0, false
}

// countJSONArrayElements returns the exact number of top-level elements in the JSON array v,
// or 0 when the structure cannot be fully verified (callers treat 0 as "unknown" and skip the limit —
// the encoding/json fallback then owns any error).
func countJSONArrayElements(v []byte) int {
	if len(v) == 0 || v[0] != '[' {
		return 0
	}
	i := internal.SkipJSONSpace(v, 1)
	if i < len(v) && v[i] == ']' {
		return 0
	}
	count := 0
	for {
		if i >= len(v) {
			return 0
		}
		end, err := scanJSONValue(v, i, 0)
		if err != nil {
			return 0
		}
		count++
		i = internal.SkipJSONSpace(v, end)
		if i >= len(v) {
			return 0
		}
		switch v[i] {
		case ',':
			i = internal.SkipJSONSpace(v, i+1)
		case ']':
			return count
		default:
			return 0
		}
	}
}

// AppendJSON appends the JSON encoding of the claims to dst and returns the extended slice.
// The output is byte-for-byte identical to json.Marshal(*Claims);
// the method exists so the signing pipeline, and other allocation-sensitive callers,
// can encode into a reusable buffer instead of allocating a fresh one per token.
// The result is only appended to; existing bytes in dst are never rewritten.
// A nil receiver appends "null", matching json.Marshal of a nil pointer;
// encoding/json itself never invokes the method on one.
//
// Advanced API: most callers should rely on MarshalJSON (used automatically by encoding/json) and never call this method directly.
func (c *Claims) AppendJSON(dst []byte) ([]byte, error) {
	if c == nil {
		return append(dst, `null`...), nil
	}
	dst = append(dst, '{')

	// str emits `,"key":"value"` for a non-empty string field. Both captured variables (dst,
	// first) are closed over by reference,
	// so the writes are visible to the code after the closure.
	first := true
	str := func(key, value string) {
		if value == "" {
			return
		}
		if !first {
			dst = append(dst, ',')
		}
		first = false
		dst = append(dst, '"')
		dst = append(dst, key...)
		dst = append(dst, `":`...)
		dst = appendJSONString(dst, value)
	}

	// Field order matches encoding/json: declaration order,
	// with the embedded RegisteredClaims inline at its declaration position.
	str("user_id", c.UserID)
	str("username", c.Username)
	str("role", c.Role)

	if len(c.Permissions) > 0 {
		if !first {
			dst = append(dst, ',')
		}
		first = false
		dst = append(dst, `"permissions":[`...)
		dst = appendJSONStringSlice(dst, c.Permissions)
		dst = append(dst, ']')
	}
	if len(c.Scopes) > 0 {
		if !first {
			dst = append(dst, ',')
		}
		first = false
		dst = append(dst, `"scopes":[`...)
		dst = appendJSONStringSlice(dst, c.Scopes)
		dst = append(dst, ']')
	}
	if len(c.Extra) > 0 {
		if !first {
			dst = append(dst, ',')
		}
		first = false
		var err error
		dst, err = appendExtra(dst, c.Extra)
		if err != nil {
			return dst, err
		}
	}

	str("session_id", c.SessionID)
	str("client_id", c.ClientID)
	str("iss", c.Issuer)
	str("sub", c.Subject)

	switch len(c.Audience) {
	case 0:
		// omitempty: nothing to emit.
	case 1:
		// RFC 7519 §4.1.3: a single audience serializes as a bare string.
		if !first {
			dst = append(dst, ',')
		}
		first = false
		dst = append(dst, `"aud":`...)
		dst = appendJSONString(dst, c.Audience[0])
	default:
		if !first {
			dst = append(dst, ',')
		}
		first = false
		dst = append(dst, `"aud":[`...)
		dst = appendJSONStringSlice(dst, c.Audience)
		dst = append(dst, ']')
	}

	// exp/nbf/iat have no omitempty: encoding/json always emits them (as null for the zero time),
	// so the wire format stays unchanged. exp is therefore always present,
	// and everything after it takes a comma. A non-zero out-of-range date is a marshal error,
	// not a silent null (see appendNumericDate).
	var dateErr error
	if !first {
		dst = append(dst, ',')
	}
	first = false
	dst = append(dst, `"exp":`...)
	if dst, dateErr = appendNumericDate(dst, c.ExpiresAt); dateErr != nil {
		return dst, dateErr
	}
	dst = append(dst, `,"nbf":`...)
	if dst, dateErr = appendNumericDate(dst, c.NotBefore); dateErr != nil {
		return dst, dateErr
	}
	dst = append(dst, `,"iat":`...)
	if dst, dateErr = appendNumericDate(dst, c.IssuedAt); dateErr != nil {
		return dst, dateErr
	}

	str("jti", c.ID)
	str("token_type", c.TokenType)

	return append(dst, '}'), nil
}

// MarshalJSON implements json.Marshaler.
// The output is byte-for-byte identical to encoding/json's reflection path (verified by differential tests),
// including field order, omitempty behavior, map-key sorting, and string escaping.
//
// The receiver is a pointer: the signing pipeline always marshals through pointers.
// Marshaling a non-addressable Claims value falls back to encoding/json's reflection path,
// whose output is the same.
func (c *Claims) MarshalJSON() ([]byte, error) {
	return c.AppendJSON(make([]byte, 0, 256))
}

// UnmarshalJSON implements json.Unmarshaler. It scans the payload with a strict,
// allocation-light object scanner and fills the known fields directly;
// any input the scanner cannot fully verify is re-decoded by encoding/json,
// which owns the authoritative semantics (exact decoded values and exact error values).
func (c *Claims) UnmarshalJSON(data []byte) error {
	if err := c.unmarshalFast(data); err != nil {
		if errors.Is(err, ErrClaimsArrayTooLarge) {
			return err
		}
		// Fast path declined (structural doubt or a field-level error):
		// re-derive everything via encoding/json. claimsAlias has no methods,
		// so the decode is pure reflection and cannot recurse into UnmarshalJSON.
		// Fields the fast path already set are re-set identically by this pass,
		// so the partial mutation is harmless.
		//
		// Note: outside the too-large rejection, the fast path returns no errors of its own —
		// every failure routes here —
		// so UnmarshalJSON's observable errors are always encoding/json's.
		type claimsAlias Claims
		if err := json.Unmarshal(data, (*claimsAlias)(c)); err != nil {
			return err
		}
		// The reflection path enforces no element cap of its own — encoding/json's
		// Unicode field folding ('ſcopes' → Scopes) reaches the []string fields here, and
		// duplicate "extra" occurrences merge into one map with no bound: a declined
		// occurrence applies zero entries during the scan, so setExtraMap's cumulative
		// entry bound never fires and nothing else counted the merged total. Keep the cap
		// authoritative over everything the fallback materialized (the fast path already
		// enforces it for the shapes it accepts — see setExtraMap).
		if len(c.Scopes) > maxDecodedArrayItems || len(c.Permissions) > maxDecodedArrayItems || len(c.Extra) > maxDecodedArrayItems {
			return fmt.Errorf("%w: limit %d", ErrClaimsArrayTooLarge, maxDecodedArrayItems)
		}
		return nil
	}
	return nil
}

// UnmarshalFastJSON runs the strict fast scanner directly on a decoded JWT payload.
// It implements the internal decode hook (FastUnmarshaler),
// so the parse pipeline can call the scanner without encoding/json's validity pre-scan and literal-skip pass around it.
//
// Contract: any non-nil error (most commonly the internal fallback sentinel) obligates the caller to re-derive the result with encoding/json,
// whose semantics are authoritative; the receiver's contents are then unspecified.
//
// Advanced API: most callers should rely on UnmarshalJSON —
// which enforces exactly this fast-then-fallback sequence — and never call this method directly.
func (c *Claims) UnmarshalFastJSON(data []byte) error {
	return c.unmarshalFast(data)
}

// extraKeysPool holds scratch slices for appendExtra's sorted-key iteration,
// replacing one allocation per Create (and MarshalJSON) call that carries an Extra map.
var extraKeysPool = sync.Pool{
	New: func() any {
		s := make([]string, 0, maxExtraSize)
		return &s
	},
}

// appendExtra appends the "extra" object.
// Keys are sorted (matching encoding/json's deterministic map encoding);
// values take a fast path for the types the library documents for Extra (string,
// string slice) plus the trivial scalars,
// and defer to json.Marshal for everything else so their encoding stays exactly the standard library's.
func appendExtra(dst []byte, extra map[string]any) ([]byte, error) {
	dst = append(dst, `"extra":{`...)
	// Exact-capacity key collection: an iterator (maps.Keys) cannot size its destination slice,
	// so slices.Sorted grows it;
	// collecting into a pooled scratch slice allocates nothing for validated maps (≤ maxExtraSize keys).
	keysPtr := extraKeysPool.Get().(*[]string)
	keys := (*keysPtr)[:0]
	for k := range extra {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	// Oversized slices (an unvalidated Extra beyond maxExtraSize,
	// possible via direct json.Marshal use) are dropped rather than pinned in the pool.
	if cap(keys) <= maxExtraSize*2 {
		defer func() {
			*keysPtr = keys[:0]
			extraKeysPool.Put(keysPtr)
		}()
	}
	first := true
	for _, k := range keys {
		if !first {
			dst = append(dst, ',')
		}
		first = false
		dst = appendJSONString(dst, k)
		dst = append(dst, ':')
		switch v := extra[k].(type) {
		case nil:
			dst = append(dst, `null`...)
		case bool:
			dst = strconv.AppendBool(dst, v)
		case string:
			dst = appendJSONString(dst, v)
		case []string:
			if v == nil {
				dst = append(dst, `null`...)
			} else {
				dst = append(dst, '[')
				dst = appendJSONStringSlice(dst, v)
				dst = append(dst, ']')
			}
		case int:
			dst = strconv.AppendInt(dst, int64(v), 10)
		case int64:
			dst = strconv.AppendInt(dst, v, 10)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				return dst, err
			}
			dst = append(dst, b...)
		}
	}
	return append(dst, '}'), nil
}

// appendJSONStringSlice appends the elements of items as a JSON array body (no enclosing brackets).
func appendJSONStringSlice(dst []byte, items []string) []byte {
	for i, item := range items {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = appendJSONString(dst, item)
	}
	return dst
}

// jsonSafeASCII marks the single bytes encoding/json copies through verbatim inside a string literal:
// printable ASCII (0x20-0x7e) outside " \ < > &. Everything else — control bytes (incl. 0x7f,
// which encoding/json escapes as \u007f), non-ASCII that might need \uXXXX escaping,
// quote/backslash, and the HTML-significant trio — defers to json.Marshal.
// A single table load replaces the seven-way comparison chain per byte.
var jsonSafeASCII = func() [256]bool {
	var t [256]bool
	for c := 0x20; c < 0x7f; c++ {
		t[c] = true
	}
	t['"'] = false
	t['\\'] = false
	t['<'] = false
	t['>'] = false
	t['&'] = false
	return t
}()

// appendJSONString appends s as a quoted JSON string.
// The fast path appends directly when s contains only printable ASCII outside " \ < > & —
// bytes encoding/json would copy through verbatim. Any other content (control bytes,
// non-ASCII that might need \uXXXX escaping, quote/backslash,
// the HTML-significant trio) defers to json.Marshal so escaping stays byte-for-byte identical to the standard library's.
func appendJSONString(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		if !jsonSafeASCII[s[i]] {
			// json.Marshal on a string cannot fail (the only marshal errors come from channels,
			// cycles, and NaN/Inf, none representable in a string);
			// the error is therefore deliberately not surfaced.
			b, _ := json.Marshal(s)
			return append(dst, b...)
		}
	}
	dst = append(dst, '"')
	dst = append(dst, s...)
	return append(dst, '"')
}

// appendNumericDate appends d's JSON form: the Unix timestamp for in-range values,
// null for the zero time (a legitimately absent exp/nbf/iat — the struct tags carry no omitempty),
// and an ERROR for a non-zero out-of-range value (pre-1970 or beyond year 9999).
// The error is deliberate: null would decode back to the zero time,
// silently turning a timestamped claim into an absent one —
// for exp that means a token the library reported as created is a credential that never expires.
// Failing the marshal keeps the round-trip guarantee and fails closed on the creation paths.
func appendNumericDate(dst []byte, d NumericDate) ([]byte, error) {
	if d.IsZero() {
		return append(dst, `null`...), nil
	}
	unix := d.Unix()
	if unix < 0 || unix > maxValidTimestamp {
		return dst, fmt.Errorf("numeric date out of representable range: %d", unix)
	}
	return strconv.AppendInt(dst, unix, 10), nil
}

// claimKeyBufSize is the length of the longest Claims JSON key ("permissions").
// Longer object keys cannot name a Claims field.
const claimKeyBufSize = len("permissions")

// maxJSONDepth mirrors encoding/json's nesting limit (10000); deeper input errors there,
// so the scanner declines and lets the fallback produce that error rather than recursing further itself.
const maxJSONDepth = 10000

// unmarshalFast scans data as a flat JSON object and fills c's known fields.
// It returns nil only when the whole document was consumed and every field assignment succeeded;
// every other outcome returns a non-nil error (typically errClaimsJSONFallback) telling the caller to fall back.
func (c *Claims) unmarshalFast(data []byte) error {
	if c == nil {
		// A typed-nil *Claims boxes as a non-nil FastUnmarshaler interface,
		// so DecodeSegment reaches this method instead of declining the assertion. Decline here:
		// the fallback's json.Unmarshal then produces its canonical InvalidUnmarshalError rather than a nil-deref panic.
		return errClaimsJSONFallback
	}

	i := internal.SkipJSONSpace(data, 0)
	if i >= len(data) || data[i] != '{' {
		return errClaimsJSONFallback
	}
	i = internal.SkipJSONSpace(data, i+1)
	if i < len(data) && data[i] == '}' {
		return jsonTailIsSpace(data, i+1)
	}

	// slab packs the decoded scalar string fields into one shared allocation (see slabString).
	// Initialized lazily inside slabString, so payloads with no string fields allocate nothing.
	var slab []byte

	// declined records a field-level decline (an escaped/non-ASCII key,
	// or a value shape the field scanners do not handle).
	// The scan CONTINUES past it so every matchKey array field still pays the element-cap check:
	// an oversized array must hard-reject even when an earlier field declined,
	// or the encoding/json fallback would allocate it unbounded.
	// Continuing is safe because a payload that reaches the fallback at all is structurally valid —
	// an invalid document fails encoding/json's validity pre-scan before allocating anything,
	// so structural breaks return immediately.
	// Fields set during the continued scan are re-set identically by the fallback (see UnmarshalJSON),
	// so the partial mutation stays harmless.
	declined := false
	// declinedKeyed marks a KEY-level decline (unverifiable or non-matching escaped/non-ASCII key):
	// the value under it was never dispatched, so no setter cap has bounded it yet.
	declinedKeyed := false

	for {
		if i >= len(data) || data[i] != '"' {
			return errClaimsJSONFallback
		}
		keyStart := i + 1
		keyEnd, plainKey, err := scanJSONString(data, i)
		if err != nil {
			return errClaimsJSONFallback
		}
		key := data[keyStart : keyEnd-1]

		// Key preprocessing. encoding/json matches object keys to field names exactly first,
		// then case-insensitively (bytes.EqualFold). Known Claims keys are all lowercase ASCII,
		// so ASCII-folding the key reproduces both forms.
		//
		// plainKey comes from scanJSONString's single classified pass:
		// it is false exactly when the key contains an escape or a non-ASCII byte,
		// the same predicate the dedicated pre-scan loop used before the scanner reported it.
		//
		// A key containing escapes must be UNESCAPED before its length can even name a field:
		// the escaped spelling of "permissions" is 16 raw bytes but 11 unescaped,
		// so a raw-length pre-check silently drops the match and lets an oversized array behind such a key reach the fallback reflection decode unbounded.
		// Dispatch when the unescaped key resolves to a field name so its value pays the same checks (the element cap included) as a plain-key field;
		// otherwise record the decline —
		// encoding/json owns the fallback's Unicode EqualFold semantics (non-ASCII corner cases like 'ſ'→'s' are deliberately not reproduced here).
		// Plain keys longer than the longest field key cannot name a field and are scanned but not dispatched.
		var folded [claimKeyBufSize]byte
		matchKey := false
		// matchLen is folded's valid length (len(key) plain, len(u) escaped);
		// the dispatch slice must use it — raw len(key) can exceed claimKeyBufSize.
		matchLen := 0
		if plainKey {
			if len(key) <= claimKeyBufSize {
				matchKey = true
				matchLen = len(key)
				for j, b := range key {
					if b >= 'A' && b <= 'Z' {
						b += 32
					}
					folded[j] = b
				}
			}
		} else if u, _, uOK := internal.UnescapedJSONString(data, i); uOK && len(u) <= claimKeyBufSize {
			matchKey = true
			matchLen = len(u)
			for j := 0; j < len(u); j++ {
				b := u[j]
				if b >= 0x80 {
					matchKey = false
					break
				}
				if b >= 'A' && b <= 'Z' {
					b += 32
				}
				folded[j] = b
			}
		}
		keyDeclined := !matchKey && !plainKey
		if keyDeclined {
			declined = true      // unverifiable or non-matching escaped key: fall back
			declinedKeyed = true // its value never reaches a capped setter — the exit cap owns it
		}

		i = internal.SkipJSONSpace(data, keyEnd)
		if i >= len(data) || data[i] != ':' {
			return errClaimsJSONFallback
		}
		i = internal.SkipJSONSpace(data, i+1)
		if i >= len(data) {
			return errClaimsJSONFallback
		}
		valStart := i
		// String values under a matching key take the classified scan:
		// one pass validates the string (identical to scanJSONValue's string branch) AND reports the plain flag the field setters below consume —
		// without it each string field would re-scan its value a second time.
		// Every other shape (non-string values, unknown keys) keeps the generic value scan,
		// and the flag stays false so a declined value behaves exactly as before.
		var valPlain bool
		var valEnd int
		if matchKey && data[i] == '"' {
			e, plain, serr := scanJSONString(data, i)
			if serr != nil {
				return errClaimsJSONFallback
			}
			valEnd, valPlain = e, plain
		} else {
			e, verr := scanJSONValue(data, i, 0)
			if verr != nil {
				return errClaimsJSONFallback
			}
			valEnd = e
		}
		if matchKey {
			if err := c.setClaimField(folded[:matchLen], data[valStart:valEnd], &slab, valPlain); err != nil {
				if errors.Is(err, ErrClaimsArrayTooLarge) {
					return err // hard rejection; the fallback must not run
				}
				declined = true // field-level decline: keep scanning for array caps
			}
		} else if keyDeclined && data[valStart] == '[' && jsonArrayOverLimit(data[valStart:valEnd]) {
			// A declined key's own array value (the Unicode-fold vector: 'ſcopes' → Scopes with
			// a numeric array — the string-token exit cap is blind to arrays without string
			// tokens, and the fallback would materialize the element-count-sized slice before
			// its type error). Same authoritative element cap as the known-key setters
			// (fastStringArray); checked per key so a LATER unknown key's skipped array
			// (never materialized by the fallback) cannot trigger it via a stale flag.
			return fmt.Errorf("%w: limit %d", ErrClaimsArrayTooLarge, maxDecodedArrayItems)
		}

		i = internal.SkipJSONSpace(data, valEnd)
		if i >= len(data) {
			return errClaimsJSONFallback
		}
		switch data[i] {
		case ',':
			i = internal.SkipJSONSpace(data, i+1)
		case '}':
			if declined {
				// Only a KEY-level decline leaves a value that never reached a capped setter — the fallback
				// would materialize it unbounded (fold aliases included), so apply the declined-segment cap as in setExtraMap;
				// value-level declines sit under known keys whose setters already cap elements.
				// The count spans the whole document (the fallback materializes sibling members
				// alongside the declined value), so contrived inputs can be over-rejected —
				// the conservative direction; a declined key's own ARRAY value above is already
				// element-capped precisely, before this coarser document-wide bound.
				if declinedKeyed {
					return declinedSegmentCap(data)
				}
				return errClaimsJSONFallback
			}
			return jsonTailIsSpace(data, i+1)
		default:
			return errClaimsJSONFallback
		}
	}
}

// jsonTailIsSpace reports whether data[i:] is all JSON whitespace,
// i.e. the document has no trailing content. The error result keeps call sites branch-free;
// the sentinel means "trailing garbage — fall back".
func jsonTailIsSpace(data []byte, i int) error {
	if internal.SkipJSONSpace(data, i) == len(data) {
		return nil
	}
	return errClaimsJSONFallback
}

// setClaimField assigns one decoded field. v is the raw JSON bytes of the value (numbers unquoted,
// strings with their quotes); slab receives the copies of accepted string values (see slabString).
// plain is scanJSONString's classification of the string value v (false for non-string values) —
// see setJSONString. Unknown keys are ignored,
// matching encoding/json's default (no DisallowUnknownFields).
// Every non-nil error means "fall back" — including value-level errors like a malformed exp,
// which the fallback then re-derives with encoding/json's exact error value.
func (c *Claims) setClaimField(key, v []byte, slab *[]byte, plain bool) error {
	switch string(key) {
	case "user_id":
		return setJSONString(&c.UserID, v, slab, plain)
	case "username":
		return setJSONString(&c.Username, v, slab, plain)
	case "role":
		return setJSONString(&c.Role, v, slab, plain)
	case "session_id":
		return setJSONString(&c.SessionID, v, slab, plain)
	case "client_id":
		return setJSONString(&c.ClientID, v, slab, plain)
	case "iss":
		return setJSONString(&c.Issuer, v, slab, plain)
	case "sub":
		return setJSONString(&c.Subject, v, slab, plain)
	case "jti":
		return setJSONString(&c.ID, v, slab, plain)
	case "token_type":
		// token_type only ever carries the two library constants;
		// matching them directly returns the canonical string without a copy.
		// Any other value (including escaped forms) takes the generic path.
		if string(v) == `"access"` {
			c.TokenType = TokenTypeAccess
			return nil
		}
		if string(v) == `"refresh"` {
			c.TokenType = TokenTypeRefresh
			return nil
		}
		return setJSONString(&c.TokenType, v, slab, plain)
	case "aud":
		// Plain single-string aud takes the same verbatim-slab path as the other string fields;
		// StringOrSlice.UnmarshalJSON would re-scan the same bytes and allocate a fresh copy.
		// Anything else (escaped, non-ASCII, arrays,
		// null) keeps UnmarshalJSON's authoritative handling —
		// plain=true implies v is a plain string (see unmarshalFast's classified value scan).
		if plain {
			c.Audience = StringOrSlice{slabString(slab, v[1:len(v)-1])}
			return nil
		}
		return (&c.Audience).UnmarshalJSON(v)
	case "exp":
		return (&c.ExpiresAt).UnmarshalJSON(v)
	case "nbf":
		return (&c.NotBefore).UnmarshalJSON(v)
	case "iat":
		return (&c.IssuedAt).UnmarshalJSON(v)
	case "permissions":
		items, err := fastStringArray(v)
		if err != nil {
			return err // fallback sentinel or hard too-large rejection
		}
		c.Permissions = items
		return nil
	case "scopes":
		items, err := fastStringArray(v)
		if err != nil {
			return err // fallback sentinel or hard too-large rejection
		}
		c.Scopes = items
		return nil
	case "extra":
		return setExtraMap(&c.Extra, v)
	}
	return nil
}

// slabInitialCap is the capacity slabString grants a lazily created slab.
// It covers the scalar string content of a typical token (five short fields plus the 36-byte jti ≈ 68 bytes) so the common case never regrows.
const slabInitialCap = 96

// slabString appends b to *slab and returns an immutable string view of the copied bytes.
// Packing every decoded string of a structure into one slab replaces one allocation per string with one (occasionally two,
// on regrowth) per structure. Growth may move the slab's backing array,
// but append never mutates a region after it has been published,
// so earlier views stay valid and are kept alive by the strings that reference them.
// The slab is created lazily so structures that turn out to hold no strings allocate nothing.
func slabString(slab *[]byte, b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if *slab == nil {
		*slab = make([]byte, 0, max(slabInitialCap, len(b)))
	}
	off := len(*slab)
	*slab = append(*slab, b...)
	return unsafe.String(&(*slab)[off], len(b))
}

// setJSONString assigns a JSON string value to *dst.
// plain must be scanJSONString's classification of v (threaded through setClaimField from the classified value scan in unmarshalFast):
// true means the string carries no escapes and no non-ASCII bytes, so its body is copied verbatim;
// anything else is declined — unquoting exactly is encoding/json's job (invalid UTF-8,
// for instance, must produce its "invalid character" error, not a silently mangled Go string).
// null is a no-op, matching encoding/json for string destinations.
// Any other value type is declined so the fallback produces the canonical type error.
func setJSONString(dst *string, v []byte, slab *[]byte, plain bool) error {
	if len(v) == 0 {
		return errClaimsJSONFallback
	}
	if v[0] == '"' {
		if !plain {
			return errClaimsJSONFallback
		}
		*dst = slabString(slab, v[1:len(v)-1])
		return nil
	}
	if string(v) == "null" {
		return nil
	}
	return errClaimsJSONFallback
}

// fastStringArray decodes a JSON array of plain unescaped-ASCII strings.
// Returns nil error when every element has that shape;
// errClaimsJSONFallback when the caller should decline to encoding/json (null, non-arrays,
// escaped or non-ASCII elements, malformed structure —
// encoding/json owns the authoritative result there, type errors included);
// ErrClaimsArrayTooLarge (wrapped) as a hard rejection when the element count exceeds maxDecodedArrayItems —
// enforced up front for EVERY shape, declined ones included,
// because the fallback would allocate the oversized slice regardless.
//
// Element bytes are packed into one slab (see slabString) instead of one allocation per element.
func fastStringArray(v []byte) ([]string, error) {
	if len(v) == 0 || v[0] != '[' {
		return nil, errClaimsJSONFallback
	}
	// Element cap before anything else — including the shape scan:
	// declined shapes (escaped strings, numbers) never reach the per-element count below,
	// and their encoding/json fallback would allocate unbounded.
	// The overshoot-only estimate cannot false-positive (see jsonArrayOverLimit).
	if jsonArrayOverLimit(v) {
		return nil, fmt.Errorf("%w: limit %d", ErrClaimsArrayTooLarge, maxDecodedArrayItems)
	}
	// First-element shape check before the sized allocations below:
	// a declined array (nested container, numbers, nulls —
	// shapes whose materialization the fallback owns) declines at its first non-string element,
	// so it must not pay the slab/items allocation first.
	// The element loop below re-validates in full.
	i := internal.SkipJSONSpace(v, 1)
	if i >= len(v) || (v[i] != '"' && v[i] != ']') {
		return nil, errClaimsJSONFallback
	}
	// Pre-size from the quote count:
	// every element this path accepts is an unescaped string with exactly two quotes,
	// so quotes/2 is exact for accepted input.
	// Escaped quotes inflate the estimate (such arrays are declined below),
	// so the pre-size is bounded and cannot be weaponized into a large allocation.
	quotes := bytes.Count(v, []byte{'"'})
	preCap := min(quotes/2, maxDecodedArrayItems+1)
	items := make([]string, 0, preCap)
	// Every accepted element is a string, so the slab is always used.
	// Element content (minus quotes, commas, whitespace) is strictly less than len(v),
	// so a full-length cap never regrows.
	slab := make([]byte, 0, len(v))
	if v[i] == ']' {
		return items, nil // empty array, non-nil like encoding/json's
	}
	for {
		if i >= len(v) || v[i] != '"' {
			return nil, errClaimsJSONFallback
		}
		end, plain, serr := scanJSONString(v, i)
		if serr != nil || !plain {
			// !plain: escaped or non-ASCII elements are delegated to encoding/json (see the classification in scanJSONString).
			return nil, errClaimsJSONFallback
		}
		items = append(items, slabString(&slab, v[i+1:end-1]))
		if len(items) > maxDecodedArrayItems {
			// Exact-count early exit:
			// elements can only exceed the limit with plain shapes this scanner accepts,
			// so this never false-positives.
			return nil, fmt.Errorf("%w: limit %d", ErrClaimsArrayTooLarge, maxDecodedArrayItems)
		}
		i = internal.SkipJSONSpace(v, end)
		if i >= len(v) {
			return nil, errClaimsJSONFallback
		}
		switch v[i] {
		case ',':
			i = internal.SkipJSONSpace(v, i+1)
		case ']':
			return items, nil
		default:
			return nil, errClaimsJSONFallback
		}
	}
}

// declinedSegmentCap turns a SEMANTIC decline —
// a shape this scanner cannot reproduce on an otherwise-valid document (escaped/non-ASCII key or value,
// nested container, non-string array element) —
// into a hard rejection when the segment's decoded form would carry more than maxDecodedArrayItems string tokens:
// the encoding/json fallback would materialize it wholesale,
// so it must not run (the same up-front policy fastStringArray enforces for declined array shapes).
// Everything else declines softly. A structural break needs no guard —
// an invalid document fails encoding/json's validity pre-scan before allocating anything —
// and an unverifiable segment reports count 0 ("unknown") from the exact walk,
// so it declines softly too.
//
// The count covers the whole extra segment, not just the offending value:
// sibling flat entries and container keys materialize alongside it, so they belong in the bound.
// That makes the count the precise measure of the fallback's string allocations —
// the same all-content policy as the arrays' up-front estimate —
// at the cost that a doubly-nested at-cap array behind a container key sits at N-1 elements (key + elements ≤ cap);
// directly-held arrays (fastStringArray accepts them outright,
// no decline) keep the full 1000-element boundary.
func declinedSegmentCap(v []byte) error {
	if jsonDeepOverLimit(v) {
		return fmt.Errorf("%w: limit %d", ErrClaimsArrayTooLarge, maxDecodedArrayItems)
	}
	return errClaimsJSONFallback
}

// setExtraMap decodes a flat JSON object into *dst,
// mirroring what encoding/json produces when decoding into map[string]any: strings,
// arrays of strings, float64 numbers, bools, and null.
// It decodes into an existing non-nil map (duplicate "extra" keys merge, matching encoding/json).
// Any other value shape — nested objects, mixed arrays, escaped strings or keys, non-ASCII —
// is declined to the payload-wide fallback,
// with the declined-segment cap applied first (see declinedSegmentCap).
// The flat map itself is bounded by the same cap through the entry bound in the decode loop below:
// before these guards the map's own keys/values were the one decode shape without a limit,
// so a 64KB payload of `"k":"v"` pairs — accepted or escaped-declined alike —
// materialized a multi-thousand-entry map before the signature was verified,
// the exact pre-verification amplification maxDecodedArrayItems exists to bound.
// The entry bound is cumulative across duplicate "extra" occurrences (encoding/json merges them into one map),
// so N individually under-cap segments cannot re-amplify past it jointly;
// nested shapes keep their own per-value caps,
// so an at-cap array inside a value still decodes unchanged.
//
// Keys and plain-string values are copied into one slab (see slabString) instead of one allocation per string.
func setExtraMap(dst *map[string]any, v []byte) error {
	if len(v) == 0 || v[0] != '{' {
		return errClaimsJSONFallback // null (non-object): encoding/json's call
	}
	m := *dst
	if m == nil {
		// commas+1 upper-bounds the entry count of a flat object (n entries carry exactly n-1 separating commas;
		// any further commas live inside values and only overshoot),
		// so a map sized from it never regrows for real payloads.
		// Capped so a comma-stuffed string value cannot inflate the hint into a large pre-allocation —
		// the allocation bound stays with the decode caps, not the hint.
		m = make(map[string]any, min(bytes.Count(v, []byte{','})+1, 64))
	}
	// Every entry carries a string key, so the slab is always used.
	// Keys plus string values are strictly less than len(v) (quotes/colons/commas are not copied),
	// so a full-length cap never regrows.
	slab := make([]byte, 0, len(v))
	i := internal.SkipJSONSpace(v, 1)
	if i < len(v) && v[i] == '}' {
		*dst = m // empty object keeps dst non-nil, like encoding/json
		return nil
	}
	for {
		if i >= len(v) || v[i] != '"' {
			return errClaimsJSONFallback
		}
		keyEnd, keyPlain, kerr := scanJSONString(v, i)
		if kerr != nil {
			return errClaimsJSONFallback
		}
		if !keyPlain {
			// !keyPlain: escaped or non-ASCII keys are delegated to encoding/json (see the classification in scanJSONString) —
			// which would materialize the whole segment unbounded,
			// so the declined-segment cap applies first (declinedSegmentCap).
			return declinedSegmentCap(v)
		}
		key := v[i+1 : keyEnd-1]
		i = internal.SkipJSONSpace(v, keyEnd)
		if i >= len(v) || v[i] != ':' {
			return errClaimsJSONFallback
		}
		i = internal.SkipJSONSpace(v, i+1)
		if i >= len(v) {
			return errClaimsJSONFallback
		}

		var val any
		switch c := v[i]; {
		case c == '"':
			end, plain, serr := scanJSONString(v, i)
			if serr != nil {
				return errClaimsJSONFallback
			}
			if !plain {
				// !plain: escaped or non-ASCII values are delegated to encoding/json (see the classification in scanJSONString),
				// with the same declined-segment cap as above.
				return declinedSegmentCap(v)
			}
			val = slabString(&slab, v[i+1:end-1])
			i = end
		case c == '[':
			end, serr := scanJSONValue(v, i, 0)
			if serr != nil {
				return errClaimsJSONFallback
			}
			items, ferr := fastStringArray(v[i:end])
			if ferr != nil {
				if errors.Is(ferr, ErrClaimsArrayTooLarge) {
					return ferr // hard too-large rejection from the flat scan
				}
				// Declined shape (e.g. a nested container):
				// the encoding/json fallback would materialize it into []any unbounded,
				// so the element cap applies here too.
				// Counted over the whole segment (a superset of the value:
				// sibling flat entries materialize alongside it), mirroring declinedSegmentCap.
				return declinedSegmentCap(v)
			}
			// encoding/json decodes arrays into any as []any;
			// build that type so decoded Extra values are indistinguishable from the standard library's (reflect.DeepEqual included).
			vals := make([]any, len(items))
			for k, s := range items {
				vals[k] = s
			}
			val = vals
			i = end
		case c == 't' || c == 'f' || c == 'n':
			end, lit, lerr := scanJSONBoolOrNull(v, i)
			if lerr != nil {
				return errClaimsJSONFallback
			}
			val = lit
			i = end
		case c == '-' || (c >= '0' && c <= '9'):
			end, nerr := scanJSONNumber(v, i)
			if nerr != nil {
				return errClaimsJSONFallback
			}
			// encoding/json's interface decoding parses numbers with strconv.ParseFloat;
			// a parse error (e.g. out-of-range) is delegated by declining here.
			f, perr := strconv.ParseFloat(string(v[i:end]), 64)
			if perr != nil {
				return errClaimsJSONFallback
			}
			val = f
			i = end
		case c == '{':
			// Nested object value:
			// encoding/json owns the decode (setExtraMap only handles flat key/value shapes),
			// and the fallback would materialize it into map[string]any unbounded —
			// apply the declined-segment cap first.
			// The structural walk only decides break-vs-decline;
			// the value's extent is not needed beyond that.
			if _, serr := scanJSONValue(v, i, 0); serr != nil {
				return errClaimsJSONFallback
			}
			return declinedSegmentCap(v)
		default:
			return errClaimsJSONFallback
		}

		// Entry bound on the merged map (see the function doc):
		// distinct entries are what the map holds,
		// so this is both the per-segment flat-map cap and the cumulative bound across merged duplicate "extra" occurrences.
		// Duplicate keys overwrite in place (no growth) and cannot trip it.
		if len(m) >= maxDecodedArrayItems {
			return fmt.Errorf("%w: limit %d", ErrClaimsArrayTooLarge, maxDecodedArrayItems)
		}
		m[slabString(&slab, key)] = val
		i = internal.SkipJSONSpace(v, i)
		if i >= len(v) {
			return errClaimsJSONFallback
		}
		switch v[i] {
		case ',':
			i = internal.SkipJSONSpace(v, i+1)
		case '}':
			*dst = m
			return nil
		default:
			return errClaimsJSONFallback
		}
	}
}

// scanJSONBoolOrNull scans true/false/null at i and returns the index past the literal plus its Go value (bool or nil).
func scanJSONBoolOrNull(v []byte, i int) (int, any, error) {
	switch v[i] {
	case 't':
		if end, err := scanJSONLiteral(v, i, "true"); err == nil {
			return end, true, nil
		}
	case 'f':
		if end, err := scanJSONLiteral(v, i, "false"); err == nil {
			return end, false, nil
		}
	case 'n':
		if end, err := scanJSONLiteral(v, i, "null"); err == nil {
			return end, nil, nil
		}
	}
	return 0, nil, errClaimsJSONFallback
}

// scanJSONString returns the index just past the string starting at the opening quote data[i] == '"',
// and a plain flag reporting whether the string is byte-for-byte reusable as a Go string:
// no escapes and no non-ASCII bytes —
// exactly the condition every string consumer below (setJSONString, fastStringArray, setExtraMap,
// StringOrSlice) consumes.
// Validation lives in the shared internal.ScanJSONStringAt (whose end is the closing-quote position;
// this wrapper keeps the past-the-quote convention its callers rely on);
// unverifiable input is the fallback sentinel, never an authoritative error.
func scanJSONString(data []byte, i int) (end int, plain bool, err error) {
	_, bodyEnd, _, plain, ok := internal.ScanJSONStringAt(data, i)
	if !ok {
		return 0, false, errClaimsJSONFallback
	}
	return bodyEnd + 1, plain, nil
}

// scanJSONValue returns the index just past the JSON value starting at i,
// validating structure as it goes.
// Arrays and objects are recursed into with the same strict grammar;
// any byte sequence that is not unambiguously valid JSON yields errClaimsJSONFallback,
// so the fallback decode produces the authoritative result (usually an error).
func scanJSONValue(data []byte, i, depth int) (int, error) {
	if depth > maxJSONDepth {
		return 0, errClaimsJSONFallback
	}
	switch c := data[i]; {
	case c == '"':
		end, _, err := scanJSONString(data, i)
		return end, err
	case c == '{':
		i = internal.SkipJSONSpace(data, i+1)
		if i >= len(data) {
			return 0, errClaimsJSONFallback
		}
		if data[i] == '}' {
			return i + 1, nil
		}
		for {
			if data[i] != '"' {
				return 0, errClaimsJSONFallback
			}
			var err error
			i, _, err = scanJSONString(data, i)
			if err != nil {
				return 0, err
			}
			i = internal.SkipJSONSpace(data, i)
			if i >= len(data) || data[i] != ':' {
				return 0, errClaimsJSONFallback
			}
			i = internal.SkipJSONSpace(data, i+1)
			if i >= len(data) {
				return 0, errClaimsJSONFallback
			}
			i, err = scanJSONValue(data, i, depth+1)
			if err != nil {
				return 0, err
			}
			i = internal.SkipJSONSpace(data, i)
			if i >= len(data) {
				return 0, errClaimsJSONFallback
			}
			if data[i] == ',' {
				i = internal.SkipJSONSpace(data, i+1)
				if i >= len(data) {
					return 0, errClaimsJSONFallback
				}
				continue
			}
			if data[i] == '}' {
				return i + 1, nil
			}
			return 0, errClaimsJSONFallback
		}
	case c == '[':
		i = internal.SkipJSONSpace(data, i+1)
		if i >= len(data) {
			return 0, errClaimsJSONFallback
		}
		if data[i] == ']' {
			return i + 1, nil
		}
		for {
			var err error
			i, err = scanJSONValue(data, i, depth+1)
			if err != nil {
				return 0, err
			}
			i = internal.SkipJSONSpace(data, i)
			if i >= len(data) {
				return 0, errClaimsJSONFallback
			}
			if data[i] == ',' {
				i = internal.SkipJSONSpace(data, i+1)
				if i >= len(data) {
					return 0, errClaimsJSONFallback
				}
				continue
			}
			if data[i] == ']' {
				return i + 1, nil
			}
			return 0, errClaimsJSONFallback
		}
	case c == 't':
		return scanJSONLiteral(data, i, "true")
	case c == 'f':
		return scanJSONLiteral(data, i, "false")
	case c == 'n':
		return scanJSONLiteral(data, i, "null")
	case c == '-' || (c >= '0' && c <= '9'):
		return scanJSONNumber(data, i)
	}
	return 0, errClaimsJSONFallback
}

// scanJSONLiteral matches lit at i and returns the index just past it. A mismatch (e.g.
// "tru") is a fallback, not an error: encoding/json produces the definitive syntax error.
func scanJSONLiteral(data []byte, i int, lit string) (int, error) {
	if end, ok := internal.ScanJSONLiteral(data, i, lit); ok {
		return end, nil
	}
	return 0, errClaimsJSONFallback
}

// scanJSONNumber returns the index just past the JSON number starting at i.
// Grammar enforcement lives in the shared internal.ScanJSONNumberAt;
// invalid forms fall back so encoding/json can report them,
// keeping the observable behavior identical to its own.
func scanJSONNumber(data []byte, i int) (int, error) {
	if end, ok := internal.ScanJSONNumberAt(data, i); ok {
		return end, nil
	}
	return 0, errClaimsJSONFallback
}
