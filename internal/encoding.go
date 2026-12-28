package internal

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"unicode/utf8"
	"unsafe"
)

const (
	// maxDecodedSize caps the decoded size of a single JWT segment (header or
	// payload). It is a DoS guard and MUST be large enough to hold the largest
	// payload the package's own validation allows (see jwt.maxArraySize /
	// jwt.maxStringLength / jwt.maxExtraSize), otherwise tokens that pass Create
	// would be unparseable by Validate. 64 KiB covers realistic claim sets
	// (e.g. 100 permissions of 256 bytes) with headroom.
	maxDecodedSize = 65536
	// maxSegmentLength is the base64url-encoded counterpart of maxDecodedSize
	// (EncodedLen(65536) == 87382), plus a small margin.
	maxSegmentLength = 87384
)

// decodeBufPool pools byte slices for base64 decoding operations.
// JWT segments are typically small (< 512 bytes), so we use a reasonable
// initial capacity to reduce allocations while avoiding waste.
var decodeBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 0, 512)
		return &buf
	},
}

func getDecodeBuf() *[]byte {
	return decodeBufPool.Get().(*[]byte)
}

func putDecodeBuf(buf *[]byte) {
	if cap(*buf) <= 2048 {
		*buf = (*buf)[:0]
		decodeBufPool.Put(buf)
	}
}

// stringToBytes converts a string to a byte slice without allocation.
// The returned byte slice must not be modified — the underlying data is
// shared with the source string. Safe for read-only use in base64/hashing.
// Uses unsafe for zero allocation conversion.
func stringToBytes(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

// FastUnmarshaler is implemented by claims types that decode their own JSON
// with a hand-written scanner (the built-in jwt.Claims does). DecodeSegment
// tries it before encoding/json: on success the payload is scanned once
// instead of three times (encoding/json's validity pre-scan, its literal
// skip pass, and the custom decoder itself), which profiling showed was the
// dominant cost of the validate path. Any non-nil error means the
// implementation declined or failed, and DecodeSegment MUST then re-derive
// the result via encoding/json, which owns the authoritative decoded values
// and error values.
//
// Nil-receiver contract: a typed-nil pointer boxes as a non-nil interface
// value and therefore reaches UnmarshalFastJSON. Implementations with pointer
// receivers MUST return an error in that case (the built-in *Claims declines,
// letting encoding/json emit its canonical InvalidUnmarshalError) — writing
// through the receiver would panic.
type FastUnmarshaler interface {
	// UnmarshalFastJSON decodes data into the receiver. On any error the
	// receiver's contents are unspecified; the caller must re-decode with
	// encoding/json.
	UnmarshalFastJSON(data []byte) error
}

// ErrClaimsArrayTooLarge is a hard decode rejection, not a fallback: a claims
// array field (aud, permissions, scopes, extra values — nested containers
// inside an extra value included) exceeds the 1000-element decode cap — a
// pre-verification DoS guard against quote-dense payloads.
// Unlike the fast scanner's decline sentinel, this error is authoritative on
// both decode paths: DecodeSegment short-circuits it because the encoding/json
// fallback would allocate the very structure the cap exists to prevent.
// Exposed publicly as jwt.ErrClaimsArrayTooLarge.
var ErrClaimsArrayTooLarge = errors.New("claims array exceeds decoded element limit")

// decodeSegmentToBuf base64url-decodes a single JWT segment into a pooled
// buffer after the shared size guards (empty / oversized / over-decoded
// segments are rejected as a DoS guard, see maxSegmentLength / maxDecodedSize).
// The caller owns the returned pointer and MUST putDecodeBuf it when done
// reading data. Shared by DecodeSegment and headerDuplicateAlg so both paths
// enforce identical segment bounds.
func decodeSegmentToBuf(segment string) (*[]byte, []byte, error) {
	segLen := len(segment)
	if segLen == 0 {
		return nil, nil, fmt.Errorf("empty segment")
	}
	if segLen > maxSegmentLength {
		return nil, nil, fmt.Errorf("segment too large: %d bytes exceeds maximum %d", segLen, maxSegmentLength)
	}

	bufLen := base64.RawURLEncoding.DecodedLen(segLen)
	if bufLen > maxDecodedSize {
		return nil, nil, fmt.Errorf("decoded segment too large: %d bytes exceeds maximum %d", bufLen, maxDecodedSize)
	}

	bufPtr := getDecodeBuf()

	// Grow buffer if needed
	if cap(*bufPtr) < bufLen {
		*bufPtr = make([]byte, 0, bufLen)
	}

	buf := (*bufPtr)[:bufLen]
	n, err := base64.RawURLEncoding.Decode(buf, stringToBytes(segment))
	if err != nil {
		putDecodeBuf(bufPtr)
		return nil, nil, fmt.Errorf("base64 decode failed: %w", err)
	}
	return bufPtr, buf[:n], nil
}

// DecodeSegment base64url-decodes a single JWT segment (header or payload) and
// JSON-unmarshals the result into dest. Empty or oversized segments are rejected
// as a DoS guard (see maxSegmentLength / maxDecodedSize).
//
// The decoded bytes are pooled (decodeBufPool), not stack-allocated: data flows
// into the FastUnmarshaler interface call, which defeats escape analysis and
// would force a per-call heap allocation of a stack buffer (measured: one
// extra alloc and +1 KiB/op per parse when tried).
func DecodeSegment(segment string, dest any) error {
	bufPtr, data, err := decodeSegmentToBuf(segment)
	if err != nil {
		return err
	}
	defer putDecodeBuf(bufPtr)

	if fu, ok := dest.(FastUnmarshaler); ok {
		ferr := fu.UnmarshalFastJSON(data)
		if ferr == nil {
			return nil
		}
		if errors.Is(ferr, ErrClaimsArrayTooLarge) {
			// Hard decode rejection: authoritative on both decode paths —
			// the fallback must not re-run, or it would allocate the very
			// structure the cap exists to prevent.
			return ferr
		}
		// Fast decode declined: fall through to encoding/json, which re-derives
		// the authoritative result (decoded values and error values alike).
	}

	if err := json.Unmarshal(data, dest); err != nil {
		return fmt.Errorf("json unmarshal failed: %w", err)
	}

	return nil
}

// SanitizeEcho renders s safe for embedding in an error string: bytes outside
// printable ASCII (0x20-0x7e) are escaped as \xNN and the source is truncated
// to max bytes (with a ".." marker) before escaping. Attack-influenced values
// (algorithm headers, raw claim payloads, claim map keys) must pass through
// this before landing in error text, so control characters cannot forge log
// lines and oversized payloads cannot flood logs (CWE-117).
func SanitizeEcho(s string, max int) string {
	if max < 4 {
		max = 4
	}
	truncated := false
	if len(s) > max {
		s = s[:max]
		truncated = true
	}
	needsEscape := false
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e {
			needsEscape = true
			break
		}
	}
	if !needsEscape && !truncated {
		return s
	}
	const hexdig = "0123456789abcdef"
	buf := make([]byte, 0, len(s)+16)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			buf = append(buf, '\\', 'x', hexdig[c>>4], hexdig[c&0xf])
			continue
		}
		buf = append(buf, c)
	}
	if truncated {
		buf = append(buf, '.', '.')
	}
	return string(buf)
}

// headerStackBuf is the decoded-size budget for the common JWT header
// ({"alg":"HS256","typ":"JWT"} decodes to 27 bytes); headers within it are
// base64-decoded into a stack buffer, skipping two sync.Pool round-trips per
// parse. Larger (rare) headers fall back to the pooled buffer.
const headerStackBuf = 128

// DecodeHeaderAlg extracts the "alg" and "typ" fields from a base64url-encoded
// JWT header without fully decoding the header into a map. This avoids
// map[string]any allocation and interface boxing for the common case where
// only the algorithm (and the typ the Processor's optional gate reads) is
// needed.
//
// It returns the alg and typ values, whether the header carried a top-level
// typ parameter at all (including a present-but-non-string one, which typ
// maps to ""), whether the header carried a top-level "crit" parameter at
// all (any occurrence, any value — the caller rejects crit outright, so only
// presence matters), and a fastSafe flag. The extraction is a strict,
// structure-aware walk whose reading is exactly encoding/json's map
// semantics (top-level keys only, escapes unescaped, last one wins), so the
// fast parse path can never disagree with the slow path on the algorithm —
// on typ, or on crit presence. fastSafe is true only when the walk verifies
// the header as an object whose top-level "alg" key is unique; a duplicated
// alg key (RFC 8259 §8.2 makes duplicate names ambiguous — RFC 8725-style
// validation rejects them) or an unverifiable structure yields fastSafe=false,
// sending the caller to the slow path, which rejects duplicates outright and
// applies the same crit policy via the decoded header map. Duplicate typ (or
// crit) keys do not unset fastSafe (the map decode tolerates them last-wins);
// the typ capture follows the same last-wins rule and crit presence is
// sticky, so the two paths still agree.
func DecodeHeaderAlg(headerSegment string) (alg, typ string, typPresent, critPresent, fastSafe bool) {
	segLen := len(headerSegment)
	if segLen == 0 || segLen > maxSegmentLength {
		return "", "", false, false, false
	}

	bufLen := base64.RawURLEncoding.DecodedLen(segLen)
	if bufLen > maxDecodedSize {
		return "", "", false, false, false
	}

	var stack [headerStackBuf]byte
	var buf []byte
	if bufLen <= headerStackBuf {
		buf = stack[:bufLen]
	} else {
		bufPtr := getDecodeBuf()
		defer putDecodeBuf(bufPtr)

		if cap(*bufPtr) < bufLen {
			*bufPtr = make([]byte, 0, bufLen)
		}
		buf = (*bufPtr)[:bufLen]
	}

	n, err := base64.RawURLEncoding.Decode(buf, stringToBytes(headerSegment))
	if err != nil {
		return "", "", false, false, false
	}

	// algBytes/typBytes alias buf; internAlg/internTyp copy (or return
	// canonical constants) before the buffer is released.
	algBytes, typBytes, typFound, critFound, dup, ok := scanTopLevelAlg(buf[:n])
	if !ok {
		// Structure unverifiable: the slow path owns the authoritative
		// interpretation.
		return "", "", false, false, false
	}
	return internAlg(algBytes), internTyp(typBytes), typFound, critFound, !dup
}

// headerDuplicateAlg base64url-decodes a header segment (with DecodeSegment's
// size guards) and reports whether its top-level "alg" key appears more than
// once. decodeErr is the segment decode failure, if any — callers that
// separately decode the header surface that error themselves and can simply
// skip the check when it is non-nil. ok=false means the JSON structure could
// not be fully verified; callers must then skip the duplicate policy and let
// encoding/json's map decode own the interpretation.
func headerDuplicateAlg(segment string) (dup bool, ok bool, decodeErr error) {
	bufPtr, data, err := decodeSegmentToBuf(segment)
	if err != nil {
		return false, false, err
	}
	defer putDecodeBuf(bufPtr)
	_, _, _, _, dup, ok = scanTopLevelAlg(data)
	return dup, ok, nil
}

// maxHeaderWalkDepth bounds scanTopLevelAlg's nesting recursion. JWT headers
// are flat; anything deeper cannot be verified by this walk and yields
// ok=false (the caller then defers to the slow path), so the bound only
// needs to be comfortably above legitimate depth.
const maxHeaderWalkDepth = 100

// headerKeyKind classifies a top-level header key the fast walk dispatches on.
type headerKeyKind uint8

const (
	keyOther headerKeyKind = iota
	keyAlg
	keyTyp
	keyCrit
)

// scanTopLevelAlg walks a decoded JSON header object strictly and reports:
//   - alg: the top-level "alg" member's value bytes (nil when absent or not a
//     JSON string). The bytes alias data — the caller must intern or copy
//     before releasing the underlying buffer.
//   - typ: the top-level "typ" member's value bytes (nil when absent, not a
//     JSON string, or the last occurrence is non-string — matching the slow
//     path's map decode). Same aliasing caveat as alg.
//   - typFound: whether a top-level "typ" member existed at all, including a
//     present-but-non-string one (typ stays nil there) — the Processor's typ
//     gate treats presence and value independently.
//   - critFound: whether a top-level "crit" member existed at all, any value
//     — the parser rejects every crit-bearing header (RFC 7515 §4.1.11: an
//     implementation that understands none of the crit-listed extensions MUST
//     reject the token), so only presence matters, and sticky presence makes
//     the fast path agree with the slow path's map-key check.
//   - dup: true when the top-level "alg" key appears more than once.
//   - ok: false when the structure could not be verified end-to-end; callers
//     must then treat everything as unknown.
//
// The walk is structure-aware: values (strings with escapes, numbers,
// literals, nested containers) are skipped as units, so an "alg", "typ", or
// "crit" key inside a value or nested object never counts, and keys are
// unescaped before comparison (encoding/json unescapes keys, so "\u0061lg"
// names the same member as "alg").
func scanTopLevelAlg(data []byte) (alg, typ []byte, typFound, critFound bool, dup bool, ok bool) {
	i := skipSpaceJSON(data, 0)
	if i >= len(data) || data[i] != '{' {
		return nil, nil, false, false, false, false
	}
	i = skipSpaceJSON(data, i+1)
	if i < len(data) && data[i] == '}' {
		// Trailing content after the object is rejected by encoding/json's
		// segment decode — stay consistent by not verifying such input.
		if skipSpaceJSON(data, i+1) != len(data) {
			return nil, nil, false, false, false, false
		}
		return nil, nil, false, false, false, true
	}
	count := 0
	for {
		if i >= len(data) || data[i] != '"' {
			return nil, nil, false, false, false, false
		}
		next, kind, keyOK := jsonKeyKind(data, i)
		if !keyOK {
			return nil, nil, false, false, false, false
		}
		i = skipSpaceJSON(data, next)
		if i >= len(data) || data[i] != ':' {
			return nil, nil, false, false, false, false
		}
		i = skipSpaceJSON(data, i+1)
		if i >= len(data) {
			return nil, nil, false, false, false, false
		}
		if kind == keyAlg {
			count++
			if count > 1 {
				// critFound travels with the dup verdict: presence is sticky
				// across everything seen before the duplicate, so the parser
				// rejects a crit-bearing header before it even consults
				// fastSafe.
				return nil, nil, false, critFound, true, true
			}
			v, _, vOK := stringValueAt(data, i)
			if !vOK {
				return nil, nil, false, false, false, false
			}
			alg = v
			// Non-string values leave alg nil; the slow path's map decode then
			// rejects the non-string alg with its canonical error.
		}
		if kind == keyTyp {
			// Presence is sticky across occurrences; the value follows the
			// last one, mirroring the slow path's map decode: a final
			// non-string value yields nil here (stringValueAt reports
			// isString=false), the same way the map's .(string) assertion
			// fails.
			typFound = true
			v, _, vOK := stringValueAt(data, i)
			if !vOK {
				return nil, nil, false, false, false, false
			}
			typ = v
		}
		if kind == keyCrit {
			// Presence only: any crit header is rejected upstream, so the
			// value's shape is irrelevant. Sticky across occurrences —
			// duplicate crit keys still exist as one map key in the slow
			// path's decode, so the two paths agree.
			critFound = true
		}
		end, valOK := skipHeaderValue(data, i, 0)
		if !valOK {
			return nil, nil, false, false, false, false
		}
		i = skipSpaceJSON(data, end)
		if i >= len(data) {
			return nil, nil, false, false, false, false
		}
		switch data[i] {
		case ',':
			i = skipSpaceJSON(data, i+1)
		case '}':
			if skipSpaceJSON(data, i+1) != len(data) {
				return nil, nil, false, false, false, false
			}
			return alg, typ, typFound, critFound, false, true
		default:
			return nil, nil, false, false, false, false
		}
	}
}

// stringValueAt extracts the value bytes of the JSON string at i; non-string
// values report isString=false with ok=true (the caller treats them as
// absent), and any unverifiable input reports ok=false so the header walk
// defers to the slow path. The bytes alias data.
func stringValueAt(data []byte, i int) (val []byte, isString bool, ok bool) {
	if data[i] != '"' {
		return nil, false, true
	}
	start, end, hasEscape, vOK := jsonStringBounds(data, i)
	if !vOK {
		return nil, false, false
	}
	if hasEscape {
		s, _, sOK := unescapeSlow(data, start, end)
		if !sOK {
			return nil, false, false
		}
		return []byte(s), true, true
	}
	return data[start:end], true, true
}

// jsonStringBounds scans the JSON string at i (opening quote) strictly and
// reports the body bounds (between the quotes) and whether the body contains
// escapes. Raw control bytes and invalid escapes fail (ok=false), matching
// encoding/json's strictness.
func jsonStringBounds(data []byte, i int) (start, end int, hasEscape bool, ok bool) {
	i++ // opening quote
	start = i
	for i < len(data) {
		switch c := data[i]; c {
		case '"':
			return start, i, hasEscape, true
		case '\\':
			hasEscape = true
			i++
			if i >= len(data) {
				return 0, 0, false, false // dangling backslash
			}
			switch data[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i++
			case 'u':
				i++
				for range 4 {
					if i >= len(data) || !isHexByte(data[i]) {
						return 0, 0, false, false
					}
					i++
				}
			default:
				return 0, 0, false, false // invalid escape
			}
		default:
			if c < 0x20 {
				return 0, 0, false, false // raw control byte
			}
			i++
		}
	}
	return 0, 0, false, false // unterminated string
}

// jsonKeyKind classifies the JSON string at i (unescaping when necessary)
// against the header keys the fast walk dispatches on and returns the index
// just past the closing quote. The escape-free path compares bytes in place —
// no allocation; the string(bytes) comparisons against the constants are
// compiler-optimized and allocation-free too. Unrecognized keys yield
// keyOther; unverifiable input yields ok=false.
func jsonKeyKind(data []byte, i int) (next int, kind headerKeyKind, ok bool) {
	start, end, hasEscape, boundsOK := jsonStringBounds(data, i)
	if !boundsOK {
		return 0, keyOther, false
	}
	if !hasEscape {
		body := string(data[start:end])
		switch body {
		case "alg":
			return end + 1, keyAlg, true
		case "typ":
			return end + 1, keyTyp, true
		case "crit":
			return end + 1, keyCrit, true
		}
		return end + 1, keyOther, true
	}
	s, _, uOK := unescapeSlow(data, start, end)
	if !uOK {
		return 0, keyOther, false
	}
	switch s {
	case "alg":
		return end + 1, keyAlg, true
	case "typ":
		return end + 1, keyTyp, true
	case "crit":
		return end + 1, keyCrit, true
	}
	return end + 1, keyOther, true
}

// skipSpaceJSON advances past JSON whitespace (space, tab, newline, CR).
func skipSpaceJSON(data []byte, i int) int {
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

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// UnescapedJSONString scans the JSON string at i (opening quote) strictly and
// returns its unescaped value plus the index just past the closing quote.
// Raw control bytes and invalid escapes fail (ok=false), matching
// encoding/json's strictness. Escape-free strings (the common case) are
// returned without a second pass; escaped strings are unescaped so the
// claims scanner's escaped-key field dispatch sees the same names
// encoding/json does. Callers that only need to advance past a string
// (skipping, not naming it) should prefer jsonStringBounds, which validates
// identically without materializing the value.
func UnescapedJSONString(data []byte, i int) (string, int, bool) {
	i++ // opening quote
	start := i
	hasEscape := false
	for i < len(data) {
		switch c := data[i]; {
		case c == '"':
			if !hasEscape {
				return string(data[start:i]), i + 1, true
			}
			return unescapeSlow(data, start, i)
		case c == '\\':
			hasEscape = true
			i++
			if i >= len(data) {
				return "", 0, false // dangling backslash
			}
			switch data[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i++
			case 'u':
				i++
				for range 4 {
					if i >= len(data) || !isHexByte(data[i]) {
						return "", 0, false
					}
					i++
				}
			default:
				return "", 0, false // invalid escape
			}
		case c < 0x20:
			return "", 0, false // raw control byte
		default:
			i++
		}
	}
	return "", 0, false // unterminated string
}

// unescapeSlow builds the unescaped form of data[start:end) — a validated
// string body known to contain escapes — and returns the index past the
// closing quote. \uXXXX code units are UTF-8 encoded; lone surrogates become
// U+FFFD, which can never equal the ASCII keys this walker compares.
func unescapeSlow(data []byte, start, end int) (string, int, bool) {
	buf := make([]byte, 0, end-start)
	for i := start; i < end; {
		if data[i] != '\\' {
			buf = append(buf, data[i])
			i++
			continue
		}
		i++
		switch data[i] {
		case '"':
			buf = append(buf, '"')
		case '\\':
			buf = append(buf, '\\')
		case '/':
			buf = append(buf, '/')
		case 'b':
			buf = append(buf, '\b')
		case 'f':
			buf = append(buf, '\f')
		case 'n':
			buf = append(buf, '\n')
		case 'r':
			buf = append(buf, '\r')
		case 't':
			buf = append(buf, '\t')
		case 'u':
			i++
			v := rune(0)
			for range 4 {
				v = v<<4 | rune(hexVal(data[i]))
				i++
			}
			buf = utf8.AppendRune(buf, v)
			continue
		}
		i++
	}
	return string(buf), end + 1, true
}

func hexVal(c byte) rune {
	switch {
	case c >= '0' && c <= '9':
		return rune(c - '0')
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10
	default:
		return rune(c-'A') + 10
	}
}

// skipHeaderValue advances past the JSON value at i, validating structure
// strictly (strings with escapes, numbers per the RFC 8259 grammar, literals,
// nested containers). ok=false on any input it cannot fully verify.
// skipHeaderValue only needs to advance past a value, so strings are
// validated via jsonStringBounds (bounds only, zero allocation) rather than
// UnescapedJSONString (which materializes the unescaped value) — the header
// walk stays allocation-free for escape-free headers, the common case.
func skipHeaderValue(data []byte, i, depth int) (int, bool) {
	if depth > maxHeaderWalkDepth {
		return 0, false
	}
	switch c := data[i]; {
	case c == '"':
		_, end, _, ok := jsonStringBounds(data, i)
		return end + 1, ok
	case c == '{':
		i = skipSpaceJSON(data, i+1)
		if i >= len(data) {
			return 0, false
		}
		if data[i] == '}' {
			return i + 1, true
		}
		for {
			if i >= len(data) || data[i] != '"' {
				return 0, false
			}
			_, nextEnd, _, ok := jsonStringBounds(data, i)
			if !ok {
				return 0, false
			}
			i = skipSpaceJSON(data, nextEnd+1)
			if i >= len(data) || data[i] != ':' {
				return 0, false
			}
			i = skipSpaceJSON(data, i+1)
			if i >= len(data) {
				return 0, false
			}
			i, ok = skipHeaderValue(data, i, depth+1)
			if !ok {
				return 0, false
			}
			i = skipSpaceJSON(data, i)
			if i >= len(data) {
				return 0, false
			}
			switch data[i] {
			case ',':
				i = skipSpaceJSON(data, i+1)
			case '}':
				return i + 1, true
			default:
				return 0, false
			}
		}
	case c == '[':
		i = skipSpaceJSON(data, i+1)
		if i >= len(data) {
			return 0, false
		}
		if data[i] == ']' {
			return i + 1, true
		}
		for {
			var ok bool
			i, ok = skipHeaderValue(data, i, depth+1)
			if !ok {
				return 0, false
			}
			i = skipSpaceJSON(data, i)
			if i >= len(data) {
				return 0, false
			}
			switch data[i] {
			case ',':
				i = skipSpaceJSON(data, i+1)
				if i >= len(data) {
					return 0, false
				}
			case ']':
				return i + 1, true
			default:
				return 0, false
			}
		}
	case c == 't':
		return skipHeaderLiteral(data, i, "true")
	case c == 'f':
		return skipHeaderLiteral(data, i, "false")
	case c == 'n':
		return skipHeaderLiteral(data, i, "null")
	case c == '-' || (c >= '0' && c <= '9'):
		return skipHeaderNumber(data, i)
	}
	return 0, false
}

// skipHeaderLiteral matches lit at i and returns the index just past it.
func skipHeaderLiteral(data []byte, i int, lit string) (int, bool) {
	end := i + len(lit)
	if end <= len(data) && string(data[i:end]) == lit {
		return end, true
	}
	return 0, false
}

// skipHeaderNumber advances past the JSON number at i, enforcing the RFC 8259
// grammar (no leading zeros, digits required after '.' and the exponent sign)
// AND encoding/json's numeric range: a literal that strconv.ParseFloat
// rejects (overflow/underflow, e.g. 1E700) yields ok=false so the header
// falls to the slow path, where encoding/json reports its canonical error.
// Invalid grammar likewise yields ok=false.
func skipHeaderNumber(data []byte, i int) (int, bool) {
	start := i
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
	if _, err := strconv.ParseFloat(string(data[start:i]), 64); err != nil {
		return 0, false
	}
	return i, true
}

// internedAlgs maps the byte form of each standard JWT algorithm to its
// canonical string. Returning the constant string (rather than allocating a
// fresh one from the decoded bytes) removes one allocation per validated token,
// since every standard token carries one of these algorithms in its header.
var internedAlgs = map[[5]byte]string{
	{'H', 'S', '2', '5', '6'}: "HS256",
	{'H', 'S', '3', '8', '4'}: "HS384",
	{'H', 'S', '5', '1', '2'}: "HS512",
	{'R', 'S', '2', '5', '6'}: "RS256",
	{'R', 'S', '3', '8', '4'}: "RS384",
	{'R', 'S', '5', '1', '2'}: "RS512",
	{'P', 'S', '2', '5', '6'}: "PS256",
	{'P', 'S', '3', '8', '4'}: "PS384",
	{'P', 'S', '5', '1', '2'}: "PS512",
	{'E', 'S', '2', '5', '6'}: "ES256",
	{'E', 'S', '3', '8', '4'}: "ES384",
	{'E', 'S', '5', '1', '2'}: "ES512",
}

// internAlg returns the canonical string for a known 5-character JWT algorithm
// without allocating, falling back to string(b) for anything unrecognized. The
// standard algorithms are all exactly 5 bytes (two letters + three digits), so
// the lookup hits on essentially every real token.
func internAlg(b []byte) string {
	if len(b) == 5 {
		var k [5]byte
		copy(k[:], b)
		if s, ok := internedAlgs[k]; ok {
			return s
		}
	}
	return string(b)
}

// internTyp returns the canonical "JWT" string for the common typ value
// without allocating, falling back to string(b) for anything else (the JWT
// RFC 7519 §5.1 media type, which every token this library issues carries).
// An empty b — typ absent or non-string — yields "".
func internTyp(b []byte) string {
	if len(b) == 3 && string(b) == "JWT" {
		return "JWT"
	}
	if len(b) == 0 {
		return ""
	}
	return string(b)
}
