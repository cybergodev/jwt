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
	// maxDecodedSize caps the decoded size of a single JWT segment (header or payload).
	// It is a DoS guard, and MUST be large enough to hold the largest claims payload the
	// package's own creation limits can produce (jwt.maxArraySize / jwt.maxStringLength /
	// jwt.maxExtraSize): 100 permissions + 100 scopes + 100 audience entries + 50 extra
	// key/value pairs of 256-byte strings is ~105 KB decoded, so the former 64 KiB bound
	// rejected tokens the library itself minted (Create succeeded, Parse failed
	// "token too large"). 128 KiB covers that worst case with headroom; escape-expanded
	// payloads (runs of \t or invalid UTF-8 grow up to 3x in JSON) are stopped at Create
	// by the signing-side cap instead (maxClaimsJSONLen, core.go).
	maxDecodedSize = 131072
	// maxSegmentLength is the base64url-encoded counterpart of maxDecodedSize
	// (EncodedLen(131072) == 174764), plus a small margin.
	maxSegmentLength = 174768
)

// decodeBufPool pools byte slices for base64 decoding operations.
// JWT segments are typically small (< 512 bytes); the initial capacity covers them without waste.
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
// The returned byte slice must not be modified —
// the underlying data is shared with the source string. Safe for read-only use in base64/hashing.
// Uses unsafe for zero allocation conversion.
func stringToBytes(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

// FastUnmarshaler is implemented by claims types that decode their own JSON with a hand-written scanner (the built-in jwt.Claims does).
// DecodeSegment tries it before encoding/json:
// on success the payload is scanned once instead of three times (encoding/json's validity pre-scan,
// its literal skip pass, and the custom decoder itself),
// which profiling showed was the dominant cost of the validate path.
// Any non-nil error means the implementation declined or failed,
// and DecodeSegment MUST then re-derive the result via encoding/json,
// which owns the authoritative decoded values and error values.
//
// Nil-receiver contract: a typed-nil pointer boxes as a non-nil interface value and therefore reaches UnmarshalFastJSON.
// Implementations with pointer receivers MUST return an error in that case (the built-in *Claims declines,
// letting encoding/json emit its canonical InvalidUnmarshalError) —
// writing through the receiver would panic.
type FastUnmarshaler interface {
	// UnmarshalFastJSON decodes data into the receiver.
	// On any error the receiver's contents are unspecified;
	// the caller must re-decode with encoding/json.
	UnmarshalFastJSON(data []byte) error
}

// ErrClaimsArrayTooLarge is a hard decode rejection, not a fallback: a claims array field (aud,
// permissions, scopes, extra values —
// nested containers inside an extra value included) exceeds the 1000-element decode cap —
// a pre-verification DoS guard against quote-dense payloads.
// The extra map itself is covered by the same cap (its merged entry count,
// and the whole string-token count of a declined extra segment).
// Unlike the fast scanner's decline sentinel, this error is authoritative on both decode paths:
// DecodeSegment short-circuits it because the encoding/json fallback would allocate the very structure the cap exists to prevent.
// Exposed publicly as jwt.ErrClaimsArrayTooLarge.
var ErrClaimsArrayTooLarge = errors.New("claims array exceeds decoded element limit")

// decodeSegmentToBuf base64url-decodes a single JWT segment into a pooled buffer,
// after the shared size guards; empty, oversized,
// and over-decoded segments are rejected as a DoS guard (see maxSegmentLength / maxDecodedSize).
// The caller owns the returned pointer and MUST putDecodeBuf it when done reading data.
// Shared by DecodeSegment and headerDuplicateAlg so both paths enforce identical segment bounds.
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

// DecodeSegment base64url-decodes a single JWT segment (header or payload) and JSON-unmarshals the result into dest.
// Empty or oversized segments are rejected as a DoS guard (see maxSegmentLength / maxDecodedSize).
//
// The decoded bytes are pooled (decodeBufPool), not stack-allocated:
// data flows into the FastUnmarshaler interface call,
// which defeats escape analysis and would force a per-call heap allocation of a stack buffer (measured:
// one extra alloc and +1 KiB/op per parse when tried).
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
			// the fallback must not re-run,
			// or it would allocate the very structure the cap exists to prevent.
			return ferr
		}
		// Fast decode declined: fall through to encoding/json,
		// which re-derives the authoritative result (decoded values and error values alike).
	}

	if err := json.Unmarshal(data, dest); err != nil {
		return fmt.Errorf("json unmarshal failed: %w", err)
	}

	return nil
}

// SanitizeEcho renders s safe for embedding in an error string:
// bytes outside printable ASCII (0x20-0x7e) are escaped as \xNN and the source is truncated to max bytes (with a ".." marker) before escaping.
// Attack-influenced values (algorithm headers, raw claim payloads,
// claim map keys) must pass through this before landing in error text,
// so control characters cannot forge log lines and oversized payloads cannot flood logs (CWE-117).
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

// headerStackBuf is the decoded-size budget for the common JWT header ({"alg":"HS256","typ":"JWT"} decodes to 27 bytes);
// headers within it are base64-decoded into a stack buffer,
// skipping two sync.Pool round-trips per parse.
// Larger (rare) headers fall back to the pooled buffer.
const headerStackBuf = 128

// DecodeHeaderAlg extracts the "alg" and "typ" fields from a base64url-encoded JWT header without fully decoding the header into a map.
// This avoids map[string]any allocation and interface boxing for the common case,
// where only the algorithm (and the typ the Processor's optional gate reads) is needed.
//
// It returns the alg and typ values,
// whether the header carried a top-level typ parameter at all (including a present-but-non-string one,
// which typ maps to ""),
// whether the header carried a top-level "crit" parameter at all (any occurrence, any value —
// the caller rejects crit outright, so only presence matters), and a fastSafe flag.
// The extraction is a strict,
// structure-aware walk whose reading is exactly encoding/json's map semantics (top-level keys only,
// escapes unescaped, last one wins),
// so the fast parse path can never disagree with the slow path on the algorithm — on typ,
// or on crit presence.
// fastSafe is true only when the walk verifies the header as an object whose top-level "alg" key is unique;
// a duplicated alg key (RFC 8259 §8.2 makes duplicate names ambiguous —
// RFC 8725-style validation rejects them) or an unverifiable structure yields fastSafe=false,
// sending the caller to the slow path,
// which rejects duplicates outright and applies the same crit policy via the decoded header map.
// Duplicate typ (or crit) keys do not unset fastSafe (the map decode tolerates them last-wins);
// the typ capture follows the same last-wins rule and crit presence is sticky,
// so the two paths still agree.
func DecodeHeaderAlg(headerSegment string) (alg, typ string, typPresent, critPresent, kidPresent, fastSafe bool) {
	segLen := len(headerSegment)
	if segLen == 0 || segLen > maxSegmentLength {
		return "", "", false, false, false, false
	}

	bufLen := base64.RawURLEncoding.DecodedLen(segLen)
	if bufLen > maxDecodedSize {
		return "", "", false, false, false, false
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
		return "", "", false, false, false, false
	}

	// algBytes/typBytes alias buf;
	// internAlg/internTyp copy (or return canonical constants) before the buffer is released.
	// maxDepth is unused here: the fast path never materializes the header map, and a
	// depth-violating header yields fastSafe=false (the walk fails), deferring to the slow
	// path whose pre-materialization scan enforces the depth policy (see ErrHeaderTooDeep).
	algBytes, typBytes, typFound, critFound, kidFound, dup, _, ok := scanTopLevelAlg(buf[:n])
	if !ok {
		// Structure unverifiable: the slow path owns the authoritative interpretation.
		return "", "", false, false, false, false
	}
	return internAlg(algBytes), internTyp(typBytes), typFound, critFound, kidFound, !dup
}

// scanHeaderStructure base64url-decodes a header segment (with DecodeSegment's size guards)
// and runs the strict structural walk, reporting its policy-relevant observations:
//   - critFound: whether a top-level "crit" member existed (sticky presence across the walk's
//     progress; the same key membership the map decode would produce wherever that decode succeeds)
//   - dup: whether the top-level "alg" key appears more than once (true only on a verified walk)
//   - maxDepth: the deepest nesting level observed — valid even when ok=false, which is what
//     lets the caller reject over-deep headers before the map decode (see ErrHeaderTooDeep)
//   - ok: false when the JSON structure could not be fully verified
//   - decodeErr: the segment decode failure, if any — callers skip the policy then and let
//     DecodeSegment surface the error itself
//
// Consumed as the PRE-MATERIALIZATION policy scan by decodeHeaderAndClaims and ParseUnverified:
// crit-, dup-, and depth-violating headers are rejected BEFORE the header map decode, so no
// rejected header can amplify its bytes into map allocations pre-verification (formerly the
// dup scan ran only after that decode, and the walk's depth gap to encoding/json's 10000-level
// limit was deferred to it entirely — see ErrHeaderTooDeep).
func scanHeaderStructure(segment string) (critFound, dup bool, maxDepth int, ok bool, decodeErr error) {
	bufPtr, data, err := decodeSegmentToBuf(segment)
	if err != nil {
		return false, false, 0, false, err
	}
	defer putDecodeBuf(bufPtr)
	// Positional note: scanTopLevelAlg returns (alg, typ, typFound, critFound, kidFound, dup, maxDepth, ok) —
	// typFound and kidFound are discarded here, NOT mapped onto critFound (a misalignment would
	// make every typ-bearing header report crit, i.e. every token this library issues).
	_, _, _, critFound, _, dup, maxDepth, ok = scanTopLevelAlg(data)
	return critFound, dup, maxDepth, ok, nil
}

// maxHeaderWalkDepth bounds scanTopLevelAlg's nesting recursion. Its value makes the walk's
// verified-depth verdict agree exactly with encoding/json's map-decode acceptance: json allows
// 10000 container LEVELS for the whole document, and the document object is json's first level,
// so a header whose member values nest D levels is json-decodable iff D <= 9999 — the walk
// measures exactly that value depth (top-level values at depth 0), hence the 9999 cap. Headers
// the walk verifies take the fast path, which never decodes the header into a map, closing the
// former amplification window (headers the walk could not verify were deferred to the slow
// path's map decode, which materialized them pre-verification). Deeper input fails the walk and
// is rejected outright by the callers' pre-materialization policy (ErrHeaderTooDeep) instead of
// reaching encoding/json, whose own depth error would only fire after allocating the nested
// maps — the rejection outcome is unchanged, only earlier and allocation-free.
const maxHeaderWalkDepth = 9999

// headerKeyKind classifies a top-level header key the fast walk dispatches on.
type headerKeyKind uint8

const (
	keyOther headerKeyKind = iota
	keyAlg
	keyTyp
	keyCrit
	keyKID
)

// scanTopLevelAlg walks a decoded JSON header object strictly and reports:
//   - alg: the top-level "alg" member's value bytes (nil when absent or not a JSON string).
//     The bytes alias data — the caller must intern or copy before releasing the underlying buffer.
//   - typ: the top-level "typ" member's value bytes (nil when absent, not a JSON string,
//     or the last occurrence is non-string — matching the slow path's map decode).
//     Same aliasing caveat as alg.
//   - typFound: whether a top-level "typ" member existed at all,
//     including a present-but-non-string one (typ stays nil there) —
//     the Processor's typ gate treats presence and value independently.
//   - critFound: whether a top-level "crit" member existed at all,
//     any value (the parser rejects every crit-bearing header — see ErrCritHeaderUnsupported),
//     so only presence matters;
//     sticky presence keeps the fast path agreeing with the slow path's map-key check.
//     Sticky means observed-so-far when the walk fails: crit members after the failure
//     point are not seen (the depth-rejection policy in decodeHeaderAndClaims documents
//     the resulting precedence).
//   - dup: true when the top-level "alg" key appears more than once.
//   - kidFound: whether a top-level "kid" member existed at all, any value —
//     sticky presence like critFound. The caller uses it to route kid-bearing headers
//     to the slow path, whose map decode extracts the value for key selection.
//   - maxDepth: the deepest nesting level the walk entered — valid even when ok=false
//     (see skipHeaderValue), which is what lets the caller reject over-deep headers
//     before the slow path's map decode (see ErrHeaderTooDeep).
//   - ok: false when the structure could not be verified end-to-end;
//     callers must then treat everything except maxDepth as unknown.
//
// The walk is structure-aware: values (strings with escapes, numbers, literals,
// nested containers) are skipped as units, so an "alg", "typ",
// or "crit" key inside a value or nested object never counts,
// and keys are unescaped before comparison (encoding/json unescapes keys,
// so "\u0061lg" names the same member as "alg").
func scanTopLevelAlg(data []byte) (alg, typ []byte, typFound, critFound, kidFound bool, dup bool, maxDepth int, ok bool) {
	i := SkipJSONSpace(data, 0)
	if i >= len(data) || data[i] != '{' {
		return nil, nil, false, false, false, false, 0, false
	}
	i = SkipJSONSpace(data, i+1)
	if i < len(data) && data[i] == '}' {
		// Trailing content after the object is rejected by encoding/json's segment decode —
		// stay consistent by not verifying such input.
		if SkipJSONSpace(data, i+1) != len(data) {
			return nil, nil, false, false, false, false, 0, false
		}
		return nil, nil, false, false, false, false, 0, true
	}
	count := 0
	for {
		if i >= len(data) || data[i] != '"' {
			return nil, nil, false, critFound, kidFound, false, maxDepth, false
		}
		next, kind, keyOK := jsonKeyKind(data, i)
		if !keyOK {
			return nil, nil, false, critFound, kidFound, false, maxDepth, false
		}
		i = SkipJSONSpace(data, next)
		if i >= len(data) || data[i] != ':' {
			return nil, nil, false, critFound, kidFound, false, maxDepth, false
		}
		i = SkipJSONSpace(data, i+1)
		if i >= len(data) {
			return nil, nil, false, critFound, kidFound, false, maxDepth, false
		}
		if kind == keyAlg {
			count++
			if count > 1 {
				// critFound travels with the dup verdict:
				// presence is sticky across everything seen before the duplicate,
				// so the parser rejects a crit-bearing header before it even consults fastSafe.
				return nil, nil, false, critFound, kidFound, true, maxDepth, true
			}
			v, _, vOK := stringValueAt(data, i)
			if !vOK {
				return nil, nil, false, critFound, kidFound, false, maxDepth, false
			}
			alg = v
			// Non-string values leave alg nil;
			// the slow path's map decode then rejects the non-string alg with its canonical error.
		}
		if kind == keyTyp {
			// Presence is sticky across occurrences; the value follows the last one,
			// mirroring the slow path's map decode:
			// a final non-string value yields nil here (stringValueAt reports isString=false),
			// the same way the map's .(string) assertion fails.
			typFound = true
			v, _, vOK := stringValueAt(data, i)
			if !vOK {
				return nil, nil, false, critFound, kidFound, false, maxDepth, false
			}
			typ = v
		}
		if kind == keyCrit {
			// Presence only (any crit header is rejected upstream, see ErrCritHeaderUnsupported);
			// sticky across occurrences so the two paths agree.
			critFound = true
		}
		if kind == keyKID {
			// Presence only (any value): the value is extracted from the slow path's map
			// decode, where the authoritative string assertion happens.
			kidFound = true
		}
		end, subMax, valOK := skipHeaderValue(data, i, 0)
		if !valOK {
			return nil, nil, false, critFound, kidFound, false, max(maxDepth, subMax), false
		}
		if subMax > maxDepth {
			maxDepth = subMax
		}
		i = SkipJSONSpace(data, end)
		if i >= len(data) {
			return nil, nil, false, critFound, kidFound, false, maxDepth, false
		}
		switch data[i] {
		case ',':
			i = SkipJSONSpace(data, i+1)
		case '}':
			if SkipJSONSpace(data, i+1) != len(data) {
				return nil, nil, false, critFound, kidFound, false, maxDepth, false
			}
			return alg, typ, typFound, critFound, kidFound, false, maxDepth, true
		default:
			return nil, nil, false, critFound, kidFound, false, maxDepth, false
		}
	}
}

// stringValueAt extracts the value bytes of the JSON string at i;
// non-string values report isString=false with ok=true (the caller treats them as absent),
// and any unverifiable input reports ok=false so the header walk defers to the slow path.
// The bytes alias data.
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

// jsonStringBounds scans the JSON string at i (opening quote) strictly,
// and reports the body bounds (between the quotes) and whether the body contains escapes.
// Validation lives in the shared ScanJSONStringAt;
// raw control bytes and invalid escapes fail (ok=false), matching encoding/json's strictness.
func jsonStringBounds(data []byte, i int) (start, end int, hasEscape bool, ok bool) {
	start, end, hasEscape, _, ok = ScanJSONStringAt(data, i)
	return start, end, hasEscape, ok
}

// jsonKeyKind classifies the JSON string at i (unescaping when necessary) against the header keys the fast walk dispatches on,
// and returns the index just past the closing quote.
// The escape-free path compares bytes in place — no allocation;
// the string(bytes) comparisons against the constants are compiler-optimized and allocation-free too.
// Unrecognized keys yield keyOther; unverifiable input yields ok=false.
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
		case "kid":
			return end + 1, keyKID, true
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
	case "kid":
		return end + 1, keyKID, true
	}
	return end + 1, keyOther, true
}

// UnescapedJSONString returns the unescaped value of the JSON string at i (opening quote) plus the index just past the closing quote.
// Validation lives in the shared ScanJSONStringAt:
// escape-free strings (the common case) are returned without a second pass,
// escaped strings are unescaped so the claims scanner's escaped-key field dispatch sees the same names encoding/json does.
// Callers that only need to advance past a string (skipping,
// not naming it) should prefer jsonStringBounds,
// which stays allocation-free for escape-free input.
func UnescapedJSONString(data []byte, i int) (string, int, bool) {
	start, end, hasEscape, _, ok := ScanJSONStringAt(data, i)
	if !ok {
		return "", 0, false
	}
	if !hasEscape {
		return string(data[start:end]), end + 1, true
	}
	return unescapeSlow(data, start, end)
}

// unescapeSlow builds the unescaped form of data[start:end) —
// a validated string body known to contain escapes —
// and returns the index past the closing quote. \uXXXX code units are UTF-8 encoded;
// lone surrogates become U+FFFD, which can never equal the ASCII keys this walker compares.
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

// skipHeaderValue advances past the JSON value at i,
// validating structure strictly (strings with escapes, numbers per the RFC 8259 grammar, literals,
// nested containers). ok=false on any input it cannot fully verify.
// maxDepth reports the deepest nesting level the walk entered, valid regardless of ok:
// it lets the caller reject headers deeper than maxHeaderWalkDepth BEFORE the slow path's
// encoding/json map decode, closing the gap between this walk's verification depth and
// encoding/json's 10000-level limit — a header the walk abandons for depth would otherwise
// be materialized there pre-verification (see ErrHeaderTooDeep).
// skipHeaderValue only needs to advance past a value,
// so strings are validated via jsonStringBounds (bounds only,
// zero allocation) rather than UnescapedJSONString (which materializes the unescaped value) —
// the header walk stays allocation-free for escape-free headers, the common case.
func skipHeaderValue(data []byte, i, depth int) (end, maxDepth int, ok bool) {
	if depth > maxHeaderWalkDepth {
		return 0, depth, false
	}
	switch c := data[i]; {
	case c == '"':
		_, end, _, ok := jsonStringBounds(data, i)
		return end + 1, depth, ok
	case c == '{':
		maxDepth = depth
		i = SkipJSONSpace(data, i+1)
		if i >= len(data) {
			return 0, depth, false
		}
		if data[i] == '}' {
			return i + 1, depth, true
		}
		for {
			if i >= len(data) || data[i] != '"' {
				return 0, maxDepth, false
			}
			_, nextEnd, _, ok := jsonStringBounds(data, i)
			if !ok {
				return 0, maxDepth, false
			}
			i = SkipJSONSpace(data, nextEnd+1)
			if i >= len(data) || data[i] != ':' {
				return 0, maxDepth, false
			}
			i = SkipJSONSpace(data, i+1)
			if i >= len(data) {
				return 0, maxDepth, false
			}
			sub, subMax, subOK := skipHeaderValue(data, i, depth+1)
			if !subOK {
				return 0, max(maxDepth, subMax), false
			}
			if subMax > maxDepth {
				maxDepth = subMax
			}
			i = SkipJSONSpace(data, sub)
			if i >= len(data) {
				return 0, maxDepth, false
			}
			switch data[i] {
			case ',':
				i = SkipJSONSpace(data, i+1)
			case '}':
				return i + 1, maxDepth, true
			default:
				return 0, maxDepth, false
			}
		}
	case c == '[':
		maxDepth = depth
		i = SkipJSONSpace(data, i+1)
		if i >= len(data) {
			return 0, depth, false
		}
		if data[i] == ']' {
			return i + 1, depth, true
		}
		for {
			sub, subMax, subOK := skipHeaderValue(data, i, depth+1)
			if !subOK {
				return 0, max(maxDepth, subMax), false
			}
			if subMax > maxDepth {
				maxDepth = subMax
			}
			i = SkipJSONSpace(data, sub)
			if i >= len(data) {
				return 0, maxDepth, false
			}
			switch data[i] {
			case ',':
				i = SkipJSONSpace(data, i+1)
				if i >= len(data) {
					return 0, maxDepth, false
				}
			case ']':
				return i + 1, maxDepth, true
			default:
				return 0, maxDepth, false
			}
		}
	case c == 't':
		end, ok := ScanJSONLiteral(data, i, "true")
		return end, depth, ok
	case c == 'f':
		end, ok := ScanJSONLiteral(data, i, "false")
		return end, depth, ok
	case c == 'n':
		end, ok := ScanJSONLiteral(data, i, "null")
		return end, depth, ok
	case c == '-' || (c >= '0' && c <= '9'):
		end, ok := skipHeaderNumber(data, i)
		return end, depth, ok
	}
	return 0, depth, false
}

// skipHeaderNumber advances past the JSON number at i with the shared RFC 8259 grammar walk,
// plus encoding/json's numeric range:
// a literal that strconv.ParseFloat rejects (overflow/underflow, e.g.
// 1E700) yields ok=false so the header falls to the slow path,
// where encoding/json reports its canonical error. Invalid grammar likewise yields ok=false.
func skipHeaderNumber(data []byte, i int) (int, bool) {
	start := i
	end, ok := ScanJSONNumberAt(data, i)
	if !ok {
		return 0, false
	}
	if _, err := strconv.ParseFloat(string(data[start:end]), 64); err != nil {
		return 0, false
	}
	return end, true
}

// internAlg returns the canonical string for a known 5-character JWT algorithm without allocating,
// falling back to string(b) for anything unrecognized.
// The standard algorithms are all exactly 5 bytes (two letters + three digits),
// so the lookup hits on essentially every real token.
// A switch on string(b) compares bytes in place (memcmp per case,
// no allocation) and is cheaper than hashing a map key.
func internAlg(b []byte) string {
	if len(b) == 5 {
		switch string(b) {
		case "HS256":
			return "HS256"
		case "HS384":
			return "HS384"
		case "HS512":
			return "HS512"
		case "RS256":
			return "RS256"
		case "RS384":
			return "RS384"
		case "RS512":
			return "RS512"
		case "PS256":
			return "PS256"
		case "PS384":
			return "PS384"
		case "PS512":
			return "PS512"
		case "ES256":
			return "ES256"
		case "ES384":
			return "ES384"
		case "ES512":
			return "ES512"
		case "EdDSA":
			return "EdDSA"
		}
	}
	return string(b)
}

// internTyp returns the canonical "JWT" string for the common typ value without allocating,
// falling back to string(b) for anything else (the JWT RFC 7519 §5.1 media type,
// which every token this library issues carries). An empty b — typ absent or non-string —
// yields "".
func internTyp(b []byte) string {
	if len(b) == 3 && string(b) == "JWT" {
		return "JWT"
	}
	if len(b) == 0 {
		return ""
	}
	return string(b)
}
