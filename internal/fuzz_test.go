package internal

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

// These fuzz targets guard the parser/decoder hot paths against panics on arbitrary (untrusted) input.
// JWT segments and headers are attacker-controlled,
// so every decode/parse path must fail with an error rather than crash.
//
// The fuzzer detects panics automatically;
// the test bodies only need to invoke the code and assert structural invariants where one exists.
// Run with:
//
//	go test ./internal -run=^$ -fuzz=FuzzDecodeSegment -fuzztime=30s
//
// Under `go test` (no -fuzz) the seed corpus executes as ordinary tests,
// so CI covers the seeded inputs without running long fuzz sessions.

// FuzzFastSplit3 verifies the token splitter never panics and that, when it reports three parts,
// re-joining them with the delimiter reconstructs the input.
func FuzzFastSplit3(f *testing.F) {
	for _, s := range []string{"", "a", ".", "a.b", "a.b.c", "a.b.c.d", "header.payload.sig", "..."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, token string) {
		p1, p2, p3, ok := fastSplit3(token, '.')
		if ok {
			if got := p1 + "." + p2 + "." + p3; got != token {
				t.Fatalf("fastSplit3 rejoin mismatch: got %q want %q", got, token)
			}
		}
	})
}

// FuzzDecodeSegment verifies base64url+JSON decoding of an arbitrary segment never panics;
// all malformed input must surface as a returned error.
func FuzzDecodeSegment(f *testing.F) {
	for _, s := range []string{"", "e30", "////", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "abc123", "===="} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, segment string) {
		var v map[string]any
		_ = DecodeSegment(segment, &v) // must not panic; error is acceptable
	})
}

// FuzzScanJSONStringAt pins the SWAR prologue in ScanJSONStringAt to a pure byte-loop
// reference: both must agree on every return value for every input, so the prologue's
// dirty-window over-reporting (a clean/cheap classification shortcut) can never change a
// verdict on the claims or header decode paths.
func FuzzScanJSONStringAt(f *testing.F) {
	for _, s := range []string{
		`"user123"`, `""`, `"a\"b"`, `"a\u0041b"`, `"tab\there"`,
		`"control` + "\x01" + `"`, `"high` + "\xc3\xa9" + `"`, `"dangling\`, `unterminated`,
		`"quote` + "\x22" + `inside"`, `"back` + "\x5c" + `slash"`, `"\u00"`, `"\uZZZZ"`,
		`"` + "abcdefgh" + `"rest`, `"` + "ijklmnop" + "\x00" + `"`,
	} {
		f.Add([]byte(s), 0)
	}
	f.Fuzz(func(t *testing.T, data []byte, at int) {
		if len(data) == 0 {
			return
		}
		i := at % len(data)
		if i < 0 {
			i += len(data)
		}
		gotStart, gotEnd, gotHasEsc, gotPlain, gotOK := ScanJSONStringAt(data, i)

		wantStart, wantEnd, wantHasEsc, wantPlain, wantOK := scanJSONStringAtRef(data, i)
		if gotStart != wantStart || gotEnd != wantEnd || gotHasEsc != wantHasEsc ||
			gotPlain != wantPlain || gotOK != wantOK {
			t.Fatalf("ScanJSONStringAt(%q, %d) = (%d,%d,%v,%v,%v), reference = (%d,%d,%v,%v,%v)",
				data, i, gotStart, gotEnd, gotHasEsc, gotPlain, gotOK,
				wantStart, wantEnd, wantHasEsc, wantPlain, wantOK)
		}
	})
}

// scanJSONStringAtRef is the pre-SWAR byte-loop implementation of ScanJSONStringAt,
// kept verbatim as the differential reference for the prologue.
func scanJSONStringAtRef(data []byte, i int) (start, end int, hasEscape, plain, ok bool) {
	i++ // opening quote
	start = i
	plain = true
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

// FuzzScanTopLevelAlg verifies the structure-aware header walker never panics and —
// the differential invariant behind the fast path's fastSafe contract —
// that whenever it verifies a duplicate-free header,
// its alg reading is exactly encoding/json's map decode (top-level keys only, escapes unescaped,
// last one wins). Invalid-UTF-8 inputs are skipped:
// encoding/json replaces such bytes with U+FFFD in map keys/values,
// a normalization the walker deliberately does not reproduce (a non-ASCII alg can never match a registered algorithm,
// so the parse paths stay consistent regardless).
func FuzzScanTopLevelAlg(f *testing.F) {
	for _, s := range []string{
		`{"alg":"HS256","typ":"JWT"}`,
		`{"typ":"JWT","alg":"RS256"}`,
		`{"x":"alg","alg":"none"}`,
		`{"alg":"`,
		``,
		`{"alg":"ES512"}`,
		`{"a":{"alg":"HS384"},"alg":"HS256"}`,
		`{"aalg":"HS256","alg":"HS384"}`,
		`{"alg":123}`,
		`{"alg":"HS256"} `,
		`{"typ":123,"alg":"HS256"}`,
		`{"typ":null,"alg":"HS256"}`,
		`{"typ":"","alg":"HS256"}`,
		`{"typ":"JWT","typ":123,"alg":"HS256"}`,
		`{"typ":123,"typ":"JWT","alg":"HS256"}`,
		`{"crit":["b64"],"alg":"HS256"}`,
		`{"alg":"HS256","crit":123}`,
		`{"crit":null,"typ":"JWT","alg":"HS256"}`,
		`{"crit":["b64"],"crit":[],"alg":"HS256"}`,
		`{"x":{"crit":[1]},"alg":"HS256"}`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data string) {
		alg, typ, typFound, critFound, kidFound, dup, maxDepth, ok := scanTopLevelAlg([]byte(data)) // must not panic
		// A verified walk must never report depth beyond its own verification bound —
		// the depth-rejection policy (ErrHeaderTooDeep) keys off maxDepth, so an ok=true
		// header above maxHeaderWalkDepth would be unreachable from the parse paths.
		if ok && maxDepth > maxHeaderWalkDepth {
			t.Fatalf("scanTopLevelAlg(%q) verified with maxDepth %d > %d", data, maxDepth, maxHeaderWalkDepth)
		}
		if !ok || dup {
			return
		}
		if !utf8.ValidString(data) {
			return
		}
		var m map[string]any
		if json.Unmarshal([]byte(data), &m) != nil {
			t.Fatalf("walker verified %q but encoding/json rejects it", data)
		}
		want, _ := m["alg"].(string)
		got := ""
		if alg != nil {
			got = string(alg)
		}
		if got != want {
			t.Fatalf("scanTopLevelAlg(%q) = %q, encoding/json map alg = %q", data, got, want)
		}
		// typ follows the same map semantics (last occurrence wins;
		// a final non-string value clears the capture, matching the .(string) fail).
		wantTyp, _ := m["typ"].(string)
		gotTyp := ""
		if typ != nil {
			gotTyp = string(typ)
		}
		if gotTyp != wantTyp {
			t.Fatalf("scanTopLevelAlg(%q) typ = %q, encoding/json map typ = %q", data, gotTyp, wantTyp)
		}
		// Presence must match the map decode's key existence exactly —
		// the Processor's typ gate (RejectTypMismatch) keys off it:
		// a fast/slow disagreement would make the gate accept on one path and reject on the other.
		// Key existence (not non-nil value) is the test:
		// a JSON null typ still puts the key in the map.
		_, typInMap := m["typ"]
		if typFound != typInMap {
			t.Fatalf("scanTopLevelAlg(%q) typFound = %v, encoding/json map has typ key = %v", data, typFound, typInMap)
		}
		// crit presence is subject to the same fast/slow agreement:
		// the parser rejects every crit-bearing header,
		// and it must do so on both paths (the fast path reads critFound,
		// the slow path checks the map key). Key existence again, any value.
		_, critInMap := m["crit"]
		if critFound != critInMap {
			t.Fatalf("scanTopLevelAlg(%q) critFound = %v, encoding/json map has crit key = %v", data, critFound, critInMap)
		}
		// kid presence is subject to the same fast/slow agreement:
		// kidPresent routes kid-bearing headers to the slow path (key selection),
		// so a walk that misses a kid would send the token down the fast path unextracted.
		// Key existence again, any value.
		_, kidInMap := m["kid"]
		if kidFound != kidInMap {
			t.Fatalf("scanTopLevelAlg(%q) kidFound = %v, encoding/json map has kid key = %v", data, kidFound, kidInMap)
		}
	})
}

// FuzzParseWithClaimsHMAC drives the full HMAC parse path (split, header extraction,
// segment decode, signature verify) with an arbitrary token string and a fixed key.
// It must never panic; the returned Core, if any, is released.
func FuzzParseWithClaimsHMAC(f *testing.F) {
	key := []byte("fuzz-test-key-at-least-32-bytes-long-xxxxx")
	for _, s := range []string{"", "a.b.c", "eyJhbGciOiJIUzI1NiJ9.e30.sig", "x.y.z"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, token string) {
		claims := &struct{}{}
		core, err := ParseWithClaimsHMAC(token, claims, key, "HS256")
		if err == nil && core != nil {
			ReleaseCore(core)
		}
	})
}
