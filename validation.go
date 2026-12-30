package jwt

import (
	"fmt"
	"math/bits"
	"strings"
)

const (
	maxStringLength = 256
	maxArraySize    = 100
	maxExtraSize    = 50
)

// validateBuiltinClaims deep-validates the built-in *Claims: its Validate method,
// registered-claims strings, and every application field (length limits, injection patterns,
// Extra shapes).
func validateBuiltinClaims(claims *Claims) error {
	if err := claims.Validate(); err != nil {
		return err
	}

	// Reuse registered claims string validation (Issuer, Subject, ID, TokenType, Audience)
	if err := validateRegisteredClaimsStrings(&claims.RegisteredClaims); err != nil {
		return err
	}

	if err := validateString("UserID", claims.UserID, maxStringLength); err != nil {
		return err
	}
	if err := validateString("Username", claims.Username, maxStringLength); err != nil {
		return err
	}
	if err := validateString("Role", claims.Role, maxStringLength); err != nil {
		return err
	}
	if err := validateString("SessionID", claims.SessionID, maxStringLength); err != nil {
		return err
	}
	if err := validateString("ClientID", claims.ClientID, maxStringLength); err != nil {
		return err
	}

	if err := validateStringArray("permissions", claims.Permissions); err != nil {
		return err
	}
	if err := validateStringArray("scopes", claims.Scopes); err != nil {
		return err
	}

	if len(claims.Extra) > maxExtraSize {
		return &ValidationError{
			Field:   "extra",
			Message: fmt.Sprintf("exceeds maximum of %d fields", maxExtraSize),
		}
	}

	// The extra-map loop validates each key/value with stringError and fills the Field lazily:
	// the "extra."+key concatenation is paid only on the error path,
	// not once (or per item) on the hot path.
	for key, value := range claims.Extra {
		// Keys are identifiers, not text: reject newlines outright.
		// Values keep allowing \t/\n/\r (legitimate text content); a newline inside a KEY,
		// however, forges log lines downstream once the key is rendered from claims.
		// (\x00-\x08 etc. are rejected by stringError's control check.) Two IndexByte scans beat ContainsAny here:
		// \r/\n exist only as single bytes in UTF-8 (continuation bytes are ≥ 0x80),
		// so byte-wise matching is rune-wise exact,
		// and IndexByte is SIMD-vectorized while ContainsAny decodes UTF-8 rune-by-rune for short strings.
		if strings.IndexByte(key, '\r') >= 0 || strings.IndexByte(key, '\n') >= 0 {
			return &ValidationError{
				Field:   "extra." + key,
				Message: "must not contain newline",
			}
		}
		if e := stringError(key, maxStringLength); e != nil {
			e.Field = "extra." + key
			return e
		}
		switch v := value.(type) {
		case nil:
			// JSON null: decoding produces it (setExtraMap) and appendExtra re-emits null;
			// nothing to validate.
		case bool, int, int64, float64:
			// JSON scalars: produced by decoding external tokens and serialized by appendExtra;
			// accepted so parsed claims can be re-signed via Create.
		case string:
			if e := stringError(v, maxStringLength); e != nil {
				e.Field = "extra." + key
				return e
			}
		case []string:
			// Same element cap as the []any branch below:
			// without it a caller-constructed []string extra of any length passes validation
			// and Create signs an arbitrarily large token that the decode-side 1000-element
			// cap then refuses to parse back (fail-closed: such claims never round-tripped).
			if len(v) > maxArraySize {
				return &ValidationError{
					Field:   "extra." + key,
					Message: fmt.Sprintf("exceeds maximum of %d items", maxArraySize),
				}
			}
			for _, item := range v {
				if e := stringError(item, maxStringLength); e != nil {
					e.Field = "extra." + key
					return e
				}
			}
		case []any:
			// Decoded arrays arrive as []any (encoding/json's shape for interface{} values);
			// flat scalar arrays get the same limits.
			if len(v) > maxArraySize {
				return &ValidationError{
					Field:   "extra." + key,
					Message: fmt.Sprintf("exceeds maximum of %d items", maxArraySize),
				}
			}
			for _, item := range v {
				if item == nil {
					continue
				}
				switch it := item.(type) {
				case string:
					if e := stringError(it, maxStringLength); e != nil {
						e.Field = "extra." + key
						return e
					}
				case bool, int, int64, float64:
					// scalar element
				case map[string]any:
					return &ValidationError{
						Field:   "extra." + key,
						Message: "nested maps not allowed",
					}
				case []any:
					return &ValidationError{
						Field:   "extra." + key,
						Message: "nested arrays not allowed",
					}
				default:
					return &ValidationError{
						Field:   "extra." + key,
						Message: fmt.Sprintf("unsupported element type %T", item),
					}
				}
			}
		case map[string]any:
			return &ValidationError{
				Field:   "extra." + key,
				Message: "nested maps not allowed",
			}
		default:
			return &ValidationError{
				Field:   "extra." + key,
				Message: fmt.Sprintf("unsupported type %T", value),
			}
		}
	}

	return nil
}

func validateStringArray(name string, items []string) error {
	if len(items) > maxArraySize {
		return &ValidationError{
			Field:   name,
			Message: fmt.Sprintf("exceeds maximum of %d items", maxArraySize),
		}
	}
	for _, item := range items {
		if err := validateString(name, item, maxStringLength); err != nil {
			return err
		}
	}
	return nil
}

// stringError returns a ValidationError for an invalid value with Field left empty for the caller to fill in;
// nil means the value is valid.
// Splitting the check from the field-name formatting lets the extra-map loop defer its "extra."+key concatenation to the error path,
// instead of paying it on every validated key.
func stringError(value string, maxLength int) *ValidationError {
	valueLen := len(value)
	if valueLen == 0 {
		return nil
	}

	if valueLen > maxLength {
		return &ValidationError{
			Message: fmt.Sprintf("exceeds maximum length of %d", maxLength),
		}
	}

	// Single pass: control char check + dangerous pattern detection,
	// merged into one claimByteFlags table load per byte.
	// For positions where the byte is fully safe (the common case for alphanumeric claims),
	// the pattern check is skipped entirely.
	patternEnd := valueLen - 2 // shortest pattern is 3 chars
	for i := range valueLen {
		flags := claimByteFlags[value[i]]
		if flags == 0 {
			continue
		}
		if flags&flagControl != 0 {
			return &ValidationError{
				Message: "invalid control character",
			}
		}
		// flagPatterns gates the pattern scan explicitly: control bytes never start a pattern,
		// so the flags are disjoint today —
		// keep that dependency visible instead of relying on the bare flags != 0 above.
		if flags&flagPatterns != 0 && i < patternEnd && matchPatternsAt(value, i, patternMask[value[i]]) {
			return &ValidationError{
				Message: "suspicious pattern detected",
			}
		}
	}

	return nil
}

func validateString(fieldName, value string, maxLength int) error {
	if e := stringError(value, maxLength); e != nil {
		e.Field = fieldName
		return e
	}
	return nil
}

// isControlChar checks if a byte is an invalid control character.
// Valid control characters: tab (9), newline (10), carriage return (13).
func isControlChar(c byte) bool {
	return c < 32 && c != 9 && c != 10 && c != 13
}

// dangerousPatterns contains patterns that may indicate injection attacks.
// Patterns are chosen to minimize false positives on legitimate data.
var dangerousPatterns = []string{
	"../",
	"<svg", "<img", "<map",
	"<math", "<link", "<meta", "<form", "<base",
	"<body", "<html", "<embed", "<area", "mocha:", "ondrag", "ondrop",
	"<input", "<audio", "<style", "alert(",
	"onfocus", "onblur", "<video", "<track", "<iframe", "<object", "<portal", "<source",
	"onclick", "onerror", "onload", "<textarea",
	"onchange", "onsubmit", "onkeyup", "<!doctype", "file://",
	"onkeydown", "drop table",
	"onkeypress", "<script", "vbscript:",
	"onmouseover", "union select",
	"javascript:",
	"/etc/passwd",
}

// patternMask maps each byte value to a bitmask of dangerousPatterns indices whose first character matches (case-insensitive).
// This enables O(1) filtering: for each position in the input,
// only patterns whose first byte matches the current character are checked.
// For typical alphanumeric JWT claims, almost every position has zero candidate patterns,
// reducing work from O(n·len(dangerousPatterns)) to near O(n).
var patternMask [256]uint64

// Bit flags stored in claimByteFlags.
const (
	// flagControl marks invalid control characters (see isControlChar).
	flagControl uint8 = 1
	// flagPatterns marks bytes that begin at least one dangerous pattern.
	flagPatterns uint8 = 2
)

// claimByteFlags merges the two per-byte predicates stringError applies —
// control-character rejection and pattern-candidate detection — into a single table load,
// so fully safe bytes (the common case) cost one lookup and a zero test instead of a multi-comparison control check plus a mask load.
// Derived from isControlChar and patternMask in init so the tables cannot drift.
var claimByteFlags [256]uint8

func init() {
	// Developer invariant guard — NOT a runtime panic reachable from any public API.
	// dangerousPatterns is a package-level constant,
	// so this fires only if a maintainer adds a 65th entry.
	// The cap equals the width of the uint64 bitmasks stored in patternMask: at index 64,
	// `1 << uint(64)` evaluates to 0 for a uint64,
	// so the offending pattern would receive a zero mask and never match.
	// These are XSS/SQLi/injection signatures,
	// so a silently-disabled pattern would be a security regression —
	// the panic makes the mistake loud at package load instead of weakening detection.
	// Keep as a Must-style assertion;
	// do not convert to a returned error (init cannot return one) or move to tests (which would leave the runtime mask unchecked).
	if len(dangerousPatterns) > 64 {
		panic("dangerousPatterns exceeds 64 entries; widen patternMask type")
	}
	for i, p := range dangerousPatterns {
		// Same Must-style contract as the cap above:
		// stringError's patternEnd = valueLen-2 window assumes every pattern is ≥3 bytes,
		// so a shorter entry would be silently under-detected at string tails.
		if len(p) < 3 {
			panic(fmt.Sprintf("dangerousPatterns[%d] is shorter than 3 bytes; bounds arithmetic assumes ≥3", i))
		}
		c := p[0]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		patternMask[c] |= 1 << uint(i)
		if c >= 'a' && c <= 'z' {
			patternMask[c-32] |= 1 << uint(i)
		}
	}
	for c := range claimByteFlags {
		if isControlChar(byte(c)) {
			claimByteFlags[c] |= flagControl
		}
		if patternMask[c] != 0 {
			claimByteFlags[c] |= flagPatterns
		}
	}
}

// matchPatternsAt checks all dangerous patterns whose first byte matches value[pos],
// using the precomputed bitmask.
// Returns true if any pattern matches case-insensitively at the given position.
func matchPatternsAt(value string, pos int, mask uint64) bool {
	n := len(value)
	for mask != 0 {
		bit := bits.TrailingZeros64(mask)
		pattern := dangerousPatterns[bit]
		mask &= mask - 1 // clear lowest set bit
		pl := len(pattern)
		if pos+pl > n {
			continue
		}
		// First character already matched via patternMask; check remaining.
		match := true
		for j := 1; j < pl; j++ {
			sc := value[pos+j]
			pc := pattern[j]
			if sc != pc {
				if sc >= 'A' && sc <= 'Z' {
					sc += 32
				}
				if sc != pc {
					match = false
					break
				}
			}
		}
		if match {
			return true
		}
	}
	return false
}

// validateRegisteredClaimsStrings validates string fields in RegisteredClaims for length limits and injection patterns.
// Used for custom claims types that don't go through the deep validateBuiltinClaims path.
func validateRegisteredClaimsStrings(rc *RegisteredClaims) error {
	if err := validateString("Issuer", rc.Issuer, maxStringLength); err != nil {
		return err
	}
	if err := validateString("Subject", rc.Subject, maxStringLength); err != nil {
		return err
	}
	if err := validateString("ID", rc.ID, maxStringLength); err != nil {
		return err
	}
	if err := validateString("TokenType", rc.TokenType, maxStringLength); err != nil {
		return err
	}
	return validateStringArray("audience", rc.Audience)
}
