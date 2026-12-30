package internal

import "encoding/binary"

// Shared JSON lexical primitives behind the module's two strict scanners:
// jwt/claims_json.go's claims scanner and encoding.go's header scanner.
// Both validate with the identical grammar —
// one copy per token shape keeps their fast/slow agreement from drifting —
// and adapt these primitives to their own error conventions on top.
//
// Before adding a fourth grammar walker,
// extract a shared skeleton from the existing three instead of copying one.

// SkipJSONSpace advances past JSON whitespace (space, tab, newline, CR).
func SkipJSONSpace(data []byte, i int) int {
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func isJSONHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// ScanJSONLiteral matches lit at i and returns the index just past it.
func ScanJSONLiteral(data []byte, i int, lit string) (int, bool) {
	end := i + len(lit)
	if end <= len(data) && string(data[i:end]) == lit {
		return end, true
	}
	return 0, false
}

// SWAR constants for ScanJSONStringAt's clean-window prologue, replicated per byte lane.
const (
	swarOnesWord  = 0x0101010101010101
	swarHighWord  = 0x8080808080808080
	swarSpaceWord = 0x2020202020202020 // hasless threshold: bytes below this are control bytes
	swarQuoteWord = 0x2222222222222222 // '"'
	swarSlashWord = 0x5C5C5C5C5C5C5C5C // '\'
)

// ScanJSONStringAt scans the JSON string opening at data[i] ('"') strictly and reports the body bounds (between the quotes),
// whether the body carries escapes,
// and whether it is byte-for-byte reusable as a Go string (no escapes and no non-ASCII bytes —
// the claims scanner's plain classification). Invalid escapes, raw control bytes,
// and unterminated strings report ok=false, matching encoding/json's strictness.
// The bytes alias data.
//
// A SWAR prologue advances over eight-byte windows holding only bytes the byte loop below
// would step through verbatim — printable ASCII outside '"' and '\' — replacing eight
// switch iterations with a handful of word operations. The dirty test may only over-report
// (each per-lane check can flag, never miss), so a dirty window falls into the byte loop at
// its first byte and every verdict is unchanged (differential-tested by FuzzScanJSONStringAt).
func ScanJSONStringAt(data []byte, i int) (start, end int, hasEscape, plain, ok bool) {
	i++ // opening quote
	start = i
	plain = true
	for len(data)-i >= 8 {
		w := binary.LittleEndian.Uint64(data[i:])
		quote := w ^ swarQuoteWord
		slash := w ^ swarSlashWord
		dirty := w&swarHighWord |
			(w-swarSpaceWord)&^w&swarHighWord | // any byte < 0x20
			(quote-swarOnesWord)&^quote&swarHighWord | // any '"'
			(slash-swarOnesWord)&^slash&swarHighWord // any '\'
		if dirty != 0 {
			break
		}
		i += 8
	}
	for i < len(data) {
		switch c := data[i]; {
		case c == '"':
			return start, i, hasEscape, plain && !hasEscape, true
		case c == '\\':
			hasEscape = true
			i++
			if i >= len(data) {
				return 0, 0, false, false, false // dangling backslash
			}
			switch data[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i++
			case 'u':
				i++
				for range 4 {
					if i >= len(data) || !isJSONHex(data[i]) {
						return 0, 0, false, false, false
					}
					i++
				}
			default:
				return 0, 0, false, false, false // invalid escape
			}
		case c < 0x20:
			return 0, 0, false, false, false // raw control byte
		case c >= 0x80:
			plain = false
			i++
		default:
			i++
		}
	}
	return 0, 0, false, false, false // unterminated string
}

// ScanJSONNumberAt advances past the JSON number starting at i,
// enforcing the RFC 8259 grammar (no leading zeros,
// digits required after '.' and the exponent sign). Precondition:
// the caller must have bounds-checked i < len(data) (every current caller dispatches on data[i] first) —
// the leading '-' check reads data[i] unchecked. Range validation is deliberately absent:
// the header walk layers strconv.ParseFloat on top to reproduce encoding/json's numeric-range errors,
// while the claims path validates ranges in its value setters.
func ScanJSONNumberAt(data []byte, i int) (int, bool) {
	if data[i] == '-' {
		i++
	}
	switch {
	case i >= len(data):
		return 0, false
	case data[i] == '0':
		i++
	case data[i] >= '1' && data[i] <= '9':
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	default:
		return 0, false
	}
	if i < len(data) && data[i] == '.' {
		i++
		if i >= len(data) || data[i] < '0' || data[i] > '9' {
			return 0, false
		}
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	}
	if i < len(data) && (data[i] == 'e' || data[i] == 'E') {
		i++
		if i < len(data) && (data[i] == '+' || data[i] == '-') {
			i++
		}
		if i >= len(data) || data[i] < '0' || data[i] > '9' {
			return 0, false
		}
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	}
	return i, true
}
