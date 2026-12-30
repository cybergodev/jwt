package internal

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"
)

const (
	// maxTokenLength caps the total token string (header.payload.signature).
	// Only the payload segment can approach maxSegmentLength; the header is tiny (~40 bytes)
	// and signatures peak at 1366 base64 chars (RSA-8192), so the bound is sized to admit
	// one full payload segment plus the largest header and signature with headroom
	// (~176 KB worst legitimate token, 192 KiB bound) and rejects anything beyond as a DoS guard.
	maxTokenLength = 196608
)

var (
	errEmptyToken         = errors.New("empty token")
	errTokenTooLarge      = fmt.Errorf("token too large: maximum %d characters allowed", maxTokenLength)
	errInvalidTokenFormat = errors.New("invalid token format: expected 3 parts separated by dots")
	errEmptyHeader        = errors.New("empty header: JWT must have a valid header")
	errEmptySignature     = errors.New("empty signature: JWT must have a valid signature")

	// ErrAlgorithmMismatch indicates that the token's algorithm does not match the expected signing method.
	ErrAlgorithmMismatch = errors.New("token algorithm does not match configured signing method")

	// errDuplicateAlgHeader indicates the header declares the top-level "alg" key more than once.
	// RFC 8259 §4 (Objects) makes duplicate names ambiguous,
	// so the token is rejected instead of being adjudicated first-match (fast path) or last-wins (map decode).
	errDuplicateAlgHeader = errors.New("duplicate alg header parameter")

	// ErrCritHeaderUnsupported indicates the header carries a top-level "crit" (critical) parameter.
	// RFC 7515 §4.1.11 requires rejecting the token when an implementation does not understand every extension listed in crit;
	// this package implements no extensions, so every crit-bearing header is rejected.
	// Exposed publicly as jwt.ErrCritHeaderUnsupported.
	ErrCritHeaderUnsupported = errors.New("unsupported crit header parameter")

	// ErrHeaderTooDeep indicates the header's JSON nesting exceeds the structural walk's verification depth
	// (maxHeaderWalkDepth — the exact depth encoding/json's map decode still accepts). Headers the walk
	// can verify take the fast path, which never decodes the header into a map; headers beyond the walk's
	// depth are rejected outright by the pre-materialization policy scan instead of reaching
	// encoding/json, whose own depth error would only fire after allocating the nested maps —
	// a pre-verification allocation-amplification vector (a 60 KiB header decoding into ~10k nested
	// maps). No legitimate JOSE header nests at all. Reachable via errors.Is under jwt.ErrInvalidToken.
	ErrHeaderTooDeep = errors.New("header nesting exceeds maximum supported depth")
)

// maxAlgEcho bounds algorithm-header values echoed into error strings.
const maxAlgEcho = 64

// errFastPathFallback signals that the fast path could not complete (mismatch,
// unresolvable or insecure method,
// claims decode error) and the caller should retry via the slow path's full header decode.
// The slow path re-derives (and re-reports) everything the fast path already checked —
// the fast alg reading itself is structure-aware and last-wins-exact (see DecodeHeaderAlg),
// so the two paths cannot disagree on the algorithm; only the error paths pay the extra decode.
var errFastPathFallback = errors.New("fast path inapplicable")

// parseBufPool pools byte slices for parsing operations.
var parseBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 0, 512)
		return &buf
	},
}

func getParseBuf() *[]byte {
	return parseBufPool.Get().(*[]byte)
}

func putParseBuf(buf *[]byte) {
	if cap(*buf) <= 2048 {
		*buf = (*buf)[:0]
		parseBufPool.Put(buf)
	}
}

// corePool pools Core structs to reduce allocations during token parsing.
var corePool = sync.Pool{
	New: func() any {
		return &Core{
			Header: make(map[string]any, 2),
		}
	},
}

// ReleaseCore returns a Core struct to the pool after clearing its fields.
func ReleaseCore(c *Core) {
	clear(c.Header)
	c.Claims = nil
	c.Valid = false
	c.Alg = ""
	c.Typ = ""
	c.TypPresent = false
	c.KID = ""
	corePool.Put(c)
}

// newPooledCore takes a Core from the pool and fills the fields shared by every parse path.
// alg may be empty when the path derives it later from the decoded header (the slow paths,
// via decodeHeaderAndClaims).
func newPooledCore(alg string, claims any) *Core {
	token := corePool.Get().(*Core)
	token.Claims = claims
	token.Valid = false
	token.Alg = alg
	return token
}

// fastSplit3 splits s on the first two occurrences of sep,
// returning the three surrounding substrings. It uses strings.IndexByte,
// whose amd64/arm64 implementations are SIMD-vectorized and scan far faster than a byte-by-byte loop —
// this runs on every parse,
// and profiling showed the manual loop among the validate path's CPU hotspots.
// Semantics match the previous loop: exactly two separators yield ok=true;
// fewer yield ok=false (and part3 == "" when the token ends with its second dot,
// which callers reject as an empty signature).
func fastSplit3(s string, sep byte) (string, string, string, bool) {
	first := strings.IndexByte(s, sep)
	if first < 0 {
		return "", "", "", false
	}
	second := strings.IndexByte(s[first+1:], sep)
	if second < 0 {
		return "", "", "", false
	}
	second += first + 1
	return s[:first], s[first+1 : second], s[second+1:], true
}

// splitToken applies the entry-point guards shared by ParseWithClaims and ParseWithClaimsHMAC:
// it rejects empty and oversized tokens, splits on the first two dots,
// and rejects an empty signature segment. The returned parts are reslices of tokenString,
// so no allocation is added on the hot path.
func splitToken(tokenString string) (string, string, string, error) {
	if len(tokenString) == 0 {
		return "", "", "", errEmptyToken
	}
	if len(tokenString) > maxTokenLength {
		return "", "", "", errTokenTooLarge
	}
	part1, part2, part3, ok := fastSplit3(tokenString, '.')
	if !ok {
		return "", "", "", errInvalidTokenFormat
	}
	if part3 == "" {
		return "", "", "", errEmptySignature
	}
	return part1, part2, part3, nil
}

// fastCanonicalHeader reports header facts for part1 when it is byte-identical to the precomputed header this package itself issues for expectedAlg.
// Such a header is exactly {"alg":"<expectedAlg>","typ":"JWT"},
// so the walk's verdicts are known a priori: alg equals expectedAlg by construction,
// typ is present with its canonical value, crit and kid are absent,
// and the top-level alg key is unique (fastSafe) —
// the identical reading DecodeHeaderAlg's strict walk produces,
// derived from one constant string comparison instead of a base64 decode plus a JSON walk.
// ok=false sends the caller to DecodeHeaderAlg (foreign headers;
// expectedAlg=="" where no canonical form applies; and unknown expectedAlg values —
// the empty map miss must never match an empty part1,
// which would fabricate facts for an empty header instead of letting the slow path report errEmptyHeader).
func fastCanonicalHeader(part1, expectedAlg string) (alg, typ string, typPresent, critPresent, kidPresent, fastSafe, ok bool) {
	if hdr := precomputedHeaders[expectedAlg]; hdr != "" && part1 == hdr {
		return expectedAlg, "JWT", true, false, false, true, true
	}
	return "", "", false, false, false, false, false
}

// headerFacts resolves part1's header facts via fastCanonicalHeader,
// falling back to DecodeHeaderAlg's strict walk for any header this package does not itself issue.
// Shared by both parse entry points so the fast/slow agreement guarantees live in one place.
func headerFacts(part1, expectedAlg string) (alg, typ string, typPresent, critPresent, kidPresent, fastSafe bool) {
	if alg, typ, typPresent, critPresent, kidPresent, fastSafe, ok := fastCanonicalHeader(part1, expectedAlg); ok {
		return alg, typ, typPresent, critPresent, kidPresent, fastSafe
	}
	return DecodeHeaderAlg(part1)
}

// ParseWithClaims splits, decodes, and signature-verifies tokenString,
// writing the decoded payload into claims.
// keyFunc resolves the verification key for the token's algorithm (and may reject it);
// expectedAlg is the single accepted alg.
// The returned Core is pooled and must be released with ReleaseCore.
func ParseWithClaims(tokenString string, claims any, keyFunc func(*Core) (any, error), expectedAlg string) (*Core, error) {
	part1, part2, part3, err := splitToken(tokenString)
	if err != nil {
		return nil, err
	}

	alg, typ, typPresent, critPresent, kidPresent, fastSafe := headerFacts(part1, expectedAlg)
	// The fast walk's crit reading is exact (sticky top-level presence,
	// same key membership as the slow path's map decode),
	// so the rejection is deterministic on both paths.
	// When the walk could not verify the header (critPresent=false, fastSafe=false),
	// the slow path applies the same policy via the decoded header map.
	if critPresent {
		return nil, ErrCritHeaderUnsupported
	}
	// kidPresent routes the token to the slow path: the fast path never materializes the
	// header map, so only it can extract the kid value for key selection (Core.KID).
	if alg != "" && fastSafe && !kidPresent {
		if core, err := parseFastPath(part1, part2, part3, alg, typ, typPresent, claims, keyFunc, expectedAlg); err != errFastPathFallback {
			return core, err
		}
	}

	return parseSlowPath(part1, part2, part3, claims, keyFunc, expectedAlg)
}

// ParseWithClaimsHMAC is a type-specialized variant of ParseWithClaims for HMAC.
// It accepts the HMAC key as []byte directly,
// avoiding interface boxing overhead that causes the key to escape to heap on every call.
func ParseWithClaimsHMAC(tokenString string, claims any, hmacKey []byte, expectedAlg string) (*Core, error) {
	part1, part2, part3, err := splitToken(tokenString)
	if err != nil {
		return nil, err
	}

	alg, typ, typPresent, critPresent, kidPresent, fastSafe := headerFacts(part1, expectedAlg)
	// Crit policy identical to ParseWithClaims (see the comment there).
	if critPresent {
		return nil, ErrCritHeaderUnsupported
	}
	// kidPresent forces the slow path (see ParseWithClaims): the fast path cannot extract kid.
	if alg != "" && fastSafe && !kidPresent {
		if core, err := parseFastPathHMAC(part1, part2, part3, alg, typ, typPresent, claims, hmacKey, expectedAlg); err != errFastPathFallback {
			return core, err
		}
	}

	return parseSlowPathHMAC(part1, part2, part3, claims, hmacKey, expectedAlg)
}

func parseFastPath(part1, part2, part3, alg, typ string, typPresent bool, claims any, keyFunc func(*Core) (any, error), expectedAlg string) (*Core, error) {
	method, err := resolveFastClaims(alg, expectedAlg, expectedAlg != "", part2, claims)
	if err != nil {
		// The fast alg scan may have misread a structurally-legal header;
		// defer to the slow path (see errFastPathFallback).
		return nil, errFastPathFallback
	}

	token := newPooledCore(alg, claims)
	token.Typ = typ
	token.TypPresent = typPresent

	key, err := keyFunc(token)
	if err != nil {
		ReleaseCore(token)
		return nil, fmt.Errorf("failed to get key: %w", err)
	}

	return verifyAndReturn(token, part1, part2, part3, method, key)
}

func parseFastPathHMAC(part1, part2, part3, alg, typ string, typPresent bool, claims any, hmacKey []byte, expectedAlg string) (*Core, error) {
	// HMAC always enforces alg-match (ParseWithClaimsHMAC is the sole caller and always passes the configured method),
	// so enforceAlg is hard-coded true.
	method, err := resolveFastClaims(alg, expectedAlg, true, part2, claims)
	if err != nil {
		// See errFastPathFallback: let the slow path re-derive the alg.
		return nil, errFastPathFallback
	}

	token := newPooledCore(alg, claims)
	token.Typ = typ
	token.TypPresent = typPresent

	return verifyAndReturnHMAC(token, part1, part2, part3, method, hmacKey)
}

// resolveFastClaims runs the fast-path steps shared by the generic and HMAC parsers before a Core is pooled:
// validate the cheaply-extracted alg, resolve its Method, and decode the claims segment.
// enforceAlg reproduces the two callers' alg-match guards:
// the generic path passes expectedAlg != "" (so an empty expectedAlg skips the check),
// the HMAC path passes true unconditionally.
func resolveFastClaims(alg, expectedAlg string, enforceAlg bool, part2 string, claims any) (Method, error) {
	if enforceAlg && alg != expectedAlg {
		return nil, ErrAlgorithmMismatch
	}
	if isInsecureAlgorithm(alg) {
		return nil, fmt.Errorf("insecure algorithm not allowed: %s", SanitizeEcho(alg, maxAlgEcho))
	}

	method, err := GetInternalSigningMethod(alg)
	if err != nil {
		return nil, err
	}

	if err := DecodeSegment(part2, claims); err != nil {
		return nil, fmt.Errorf("failed to decode claims: %w", err)
	}

	return method, nil
}

func parseSlowPath(part1, part2, part3 string, claims any, keyFunc func(*Core) (any, error), expectedAlg string) (*Core, error) {
	token := newPooledCore("", claims)

	method, err := decodeHeaderAndClaims(token, part1, part2, expectedAlg, expectedAlg != "")
	if err != nil {
		ReleaseCore(token)
		return nil, err
	}

	key, err := keyFunc(token)
	if err != nil {
		ReleaseCore(token)
		return nil, fmt.Errorf("failed to get key: %w", err)
	}

	return verifyAndReturn(token, part1, part2, part3, method, key)
}

func parseSlowPathHMAC(part1, part2, part3 string, claims any, hmacKey []byte, expectedAlg string) (*Core, error) {
	token := newPooledCore("", claims)

	// HMAC always enforces alg-match (see resolveFastClaims), so enforceAlg is hard-coded true.
	method, err := decodeHeaderAndClaims(token, part1, part2, expectedAlg, true)
	if err != nil {
		ReleaseCore(token)
		return nil, err
	}

	return verifyAndReturnHMAC(token, part1, part2, part3, method, hmacKey)
}

// decodeHeaderAndClaims runs the slow-path header/claims handling shared by the generic and HMAC parsers:
// apply the pre-materialization policy scan, decode the header,
// validate it is non-empty, extract and validate the alg (with the caller-controlled alg-match guard),
// reject insecure algs, resolve the Method, cache it as token.Alg, then decode the claims.
// enforceAlg reproduces the two callers' guards: the generic path passes expectedAlg != "",
// the HMAC path passes true unconditionally. The helper does NOT release token on error —
// the caller owns the pooled Core and is responsible for ReleaseCore on any returned error.
func decodeHeaderAndClaims(token *Core, part1, part2, expectedAlg string, enforceAlg bool) (Method, error) {
	// Structural policy scan BEFORE the header map decode (pre-materialization):
	// crit, duplicate-alg, and over-deep headers are rejected here so no rejected header can
	// amplify its bytes into map allocations before the signature is verified (formerly the
	// crit and dup checks ran only after that decode). Precedence preserved: crit, then dup,
	// then depth. critFound/dup are exact readings of the map decode wherever that decode
	// succeeds (differential-tested), so the verdicts are unchanged. A header the walk
	// abandoned for depth is rejected outright (ErrHeaderTooDeep) — the pre-policy parser
	// routed it here and let encoding/json's own depth error reject it, but only AFTER
	// allocating the nested maps; the verdict is identical, the allocation is gone. When the
	// walk failed on depth, the depth rejection wins over crit members it did not reach (crit
	// observed before the failure point still reports ErrCritHeaderUnsupported). A
	// depth-within-bounds unverifiable header keeps the old deferral: the walk and
	// encoding/json agree such input is malformed, and json's error is authoritative.
	if critFound, dup, maxDepth, _, decodeErr := scanHeaderStructure(part1); decodeErr == nil {
		if critFound {
			return nil, ErrCritHeaderUnsupported
		}
		if dup {
			return nil, errDuplicateAlgHeader
		}
		if maxDepth > maxHeaderWalkDepth {
			return nil, ErrHeaderTooDeep
		}
	}

	if err := DecodeSegment(part1, &token.Header); err != nil {
		return nil, fmt.Errorf("failed to decode header: %w", err)
	}

	if len(token.Header) == 0 {
		return nil, errEmptyHeader
	}

	algVal, ok := token.Header["alg"].(string)
	if !ok || algVal == "" {
		return nil, fmt.Errorf("missing or invalid algorithm in header")
	}
	if enforceAlg && algVal != expectedAlg {
		return nil, ErrAlgorithmMismatch
	}
	if isInsecureAlgorithm(algVal) {
		return nil, fmt.Errorf("insecure algorithm not allowed: %s", SanitizeEcho(algVal, maxAlgEcho))
	}

	method, err := GetInternalSigningMethod(algVal)
	if err != nil {
		return nil, err
	}
	token.Alg = algVal
	// Cache typ for the Processor's optional gate. The map decode is last-wins;
	// a non-string typ (or its absence) yields "" —
	// the same reading DecodeHeaderAlg's fast walk produces.
	// TypPresent distinguishes a genuinely absent typ from a present-but-non-string one,
	// which both flatten to "": the gate accepts absence and rejects presence.
	token.Typ, _ = token.Header["typ"].(string)
	_, token.TypPresent = token.Header["typ"]
	// Cache kid for key selection ("" when absent or non-string; see Core.KID).
	token.KID, _ = token.Header["kid"].(string)

	if err := DecodeSegment(part2, token.Claims); err != nil {
		return nil, fmt.Errorf("failed to decode claims: %w", err)
	}

	return method, nil
}

func verifyAndReturn(token *Core, part1, part2, part3 string, method Method, key any) (*Core, error) {
	bufPtr := getParseBuf()
	defer putParseBuf(bufPtr)

	signingString := buildSigningString(part1, part2, bufPtr)

	if err := method.Verify(signingString, part3, key); err != nil {
		token.Valid = false
		return token, nil
	}

	token.Valid = true
	return token, nil
}

func verifyAndReturnHMAC(token *Core, part1, part2, part3 string, method Method, hmacKey []byte) (*Core, error) {
	hm, ok := method.(*hmacSigningMethod)
	if !ok {
		// Unreachable via the public paths (the method was resolved by alg);
		// still return the pooled Core rather than dropping it.
		ReleaseCore(token)
		return nil, fmt.Errorf("internal error: HMAC parse path used with non-HMAC method %T", method)
	}

	// Multi-part verify: the parse path never needs the signing string as a contiguous
	// string (only the token OUTPUT does), so the header/payload are hashed as three
	// Writes instead of being copied into a pooled buffer (see hmac verifyParts).
	if err := hm.verifyParts(part1, part2, part3, hmacKey); err != nil {
		token.Valid = false
		return token, nil
	}

	token.Valid = true
	return token, nil
}

// buildSigningString writes "part1.part2" into bufPtr's pooled capacity and returns it as a string that aliases the buffer.
// The caller owns bufPtr (from getParseBuf) and must keep it live —
// and must not return it to the pool — until it is done reading the returned string. Precondition:
// part1 and part2 are non-empty (guaranteed by the parse entry points,
// which reject malformed/empty-segment tokens upstream),
// so signingStringLen > 0 and &signingStringBuf[0] is in range.
func buildSigningString(part1, part2 string, bufPtr *[]byte) string {
	signingStringLen := len(part1) + 1 + len(part2)

	if cap(*bufPtr) < signingStringLen {
		*bufPtr = make([]byte, 0, signingStringLen)
	}

	signingStringBuf := (*bufPtr)[:signingStringLen]
	copy(signingStringBuf, part1)
	signingStringBuf[len(part1)] = '.'
	copy(signingStringBuf[len(part1)+1:], part2)

	return unsafe.String(&signingStringBuf[0], len(signingStringBuf))
}

// ParseUnverified decodes tokenString into claims without checking its signature.
// Intended only for inspection/logging; callers must never trust the result for auth.
// The token must still be structurally valid —
// three non-empty segments (an empty signature segment is rejected, matching the verified paths) —
// and the header is decoded and validated (non-empty, no crit parameter,
// no insecure algorithm) before the claims are decoded.
func ParseUnverified(tokenString string, claims any) error {
	if len(tokenString) == 0 {
		return errEmptyToken
	}
	if len(tokenString) > maxTokenLength {
		return errTokenTooLarge
	}

	part1, part2, part3, ok := fastSplit3(tokenString, '.')
	if !ok {
		return errInvalidTokenFormat
	}
	if part3 == "" {
		return errEmptySignature
	}

	var header map[string]any
	// Same pre-materialization policy scan as decodeHeaderAndClaims (see it for the full
	// rationale): inspection must not succeed where verification is forbidden, and no
	// rejected header may amplify its bytes into a map before the rejection.
	if critFound, dup, maxDepth, _, decodeErr := scanHeaderStructure(part1); decodeErr == nil {
		if critFound {
			return ErrCritHeaderUnsupported
		}
		if dup {
			return errDuplicateAlgHeader
		}
		if maxDepth > maxHeaderWalkDepth {
			return ErrHeaderTooDeep
		}
	}

	if err := DecodeSegment(part1, &header); err != nil {
		return fmt.Errorf("failed to decode header: %w", err)
	}

	if len(header) == 0 {
		return errEmptyHeader
	}

	if alg, ok := header["alg"].(string); ok && isInsecureAlgorithm(alg) {
		return fmt.Errorf("insecure algorithm detected: %s", SanitizeEcho(alg, maxAlgEcho))
	}

	if err := DecodeSegment(part2, claims); err != nil {
		return fmt.Errorf("failed to decode claims: %w", err)
	}

	return nil
}

var insecureAlgorithms = map[string]struct{}{
	"":      {},
	"NONE":  {},
	"NULL":  {},
	"PLAIN": {},
	"HS1":   {},
	"RS1":   {},
	"ES1":   {},
	"HS224": {},
	"RS224": {},
	"ES224": {},
}

func isInsecureAlgorithm(alg string) bool {
	// Fast path: every algorithm in the read-only method registry (globalMethods,
	// populated once in init()) is cryptographically sound,
	// and these account for essentially every real token.
	// A single map lookup lets the common case skip the case-insensitive scan below —
	// profiling showed that scan alone was a notable validate-path cost,
	// because a valid alg like "HS256" misses the insecureAlgorithms map and then runs equalFoldASCII against the 9 non-empty entries.
	// No insecure algorithm is ever registered, so this short-circuit cannot weaken the check.
	if _, ok := globalMethods[alg]; ok {
		return false
	}
	if _, ok := insecureAlgorithms[alg]; ok {
		return true
	}
	// The trimmed value is invariant across iterations,
	// so compute it once instead of re-scanning alg (O(n)) on every loop iteration.
	trimmed := trimSpaceBytes(alg)
	for insecure := range insecureAlgorithms {
		if len(insecure) > 0 && equalFoldASCII(trimmed, insecure) {
			return true
		}
	}
	return false
}

func trimSpaceBytes(s string) string {
	start, end := 0, len(s)
	for start < end && s[start] == ' ' {
		start++
	}
	for end > start && s[end-1] == ' ' {
		end--
	}
	return s[start:end]
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 32
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 32
		}
		if ca != cb {
			return false
		}
	}
	return true
}
