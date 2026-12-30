package internal

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// Segment encoding/decoding tests: the DecodeSegment error matrix and FastUnmarshaler contract,
// the DecodeHeaderAlg walker (buffer paths, duplicate-alg and crit contracts, guards),
// the top-level alg value-shape skippers, the JSON lexical primitives behind both strict scanners,
// and the error-echo sanitizer.

func TestDecodeSegmentErrors(t *testing.T) {
	tests := []struct {
		name    string
		segment string
		wantErr bool
	}{
		{
			name:    "empty segment",
			segment: "",
			wantErr: true,
		},
		{
			// Above maxSegmentLength (174768): the size guard fires before the base64/JSON steps.
			// (A 5000-char segment never reached this guard — its error came from the JSON step.)
			name:    "segment too large",
			segment: strings.Repeat("a", maxSegmentLength+1),
			wantErr: true,
		},
		{
			name:    "invalid base64",
			segment: "!!!invalid!!!",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var dest map[string]any
			err := DecodeSegment(tt.segment, &dest)
			if (err != nil) != tt.wantErr {
				t.Errorf("DecodeSegment() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// decliningUnmarshaler implements FastUnmarshaler but always declines with a non-sentinel error,
// so DecodeSegment must fall back to encoding/json.
type decliningUnmarshaler struct{}

func (decliningUnmarshaler) UnmarshalFastJSON([]byte) error {
	return errors.New("fast scan declined") // any non-sentinel error
}

// oversizedArrayUnmarshaler declines with the hard-rejection sentinel,
// which DecodeSegment must surface directly instead of re-running the JSON fallback.
type oversizedArrayUnmarshaler struct{}

func (oversizedArrayUnmarshaler) UnmarshalFastJSON([]byte) error {
	return ErrClaimsArrayTooLarge
}

// TestDecodeSegmentFastUnmarshalerPaths covers the FastUnmarshaler contract:
// a declining implementation falls back to encoding/json (which owns the authoritative result),
// the ErrClaimsArrayTooLarge sentinel short-circuits,
// and a payload decoding past putDecodeBuf's 2048-byte drop guard still round-trips (the grown buffer is dropped,
// not pooled).
func TestDecodeSegmentFastUnmarshalerPaths(t *testing.T) {
	encode := func(payload string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(payload))
	}

	t.Run("decline falls back to encoding/json", func(t *testing.T) {
		// The declining dest forces the fallback; encoding/json then owns the verdict —
		// valid JSON succeeds (fields it cannot set are ignored), invalid JSON fails.
		if err := DecodeSegment(encode(`{"a":1}`), &decliningUnmarshaler{}); err != nil {
			t.Fatalf("decline + valid JSON must succeed via fallback, err = %v", err)
		}
		if err := DecodeSegment(encode(`{invalid`), &decliningUnmarshaler{}); err == nil {
			t.Fatal("decline + invalid JSON must fail via fallback")
		}
	})

	t.Run("array-cap sentinel short-circuits", func(t *testing.T) {
		err := DecodeSegment(encode(`{"aud":[]}`), oversizedArrayUnmarshaler{})
		if !errors.Is(err, ErrClaimsArrayTooLarge) {
			t.Fatalf("errors.Is(err, ErrClaimsArrayTooLarge) = false, err = %v", err)
		}
	})

	t.Run("payload beyond the decode-pool drop guard", func(t *testing.T) {
		big := `{"k":"` + strings.Repeat("a", 3000) + `"}`
		var dest map[string]any
		if err := DecodeSegment(encode(big), &dest); err != nil {
			t.Fatalf("large legal payload must decode, err = %v", err)
		}
		if s, _ := dest["k"].(string); len(s) != 3000 {
			t.Errorf("dest[k] length = %d, want 3000", len(s))
		}
	})
}

// TestDecodeHeaderAlg covers the header walker end to end, in four angles:
// its buffer paths (stack buffer vs pooled fallback, plus size guards),
// the duplicate-"alg" fastSafe contract, the crit-presence contract,
// and the duplicate-map decode guards.
func TestDecodeHeaderAlg(t *testing.T) {
	encode := func(json string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(json))
	}

	t.Run("buffer paths", func(t *testing.T) {
		// Typical header: decodes to 27 bytes — well within the stack buffer.
		typical := encode(`{"alg":"HS256","typ":"JWT"}`)
		if got, typ, present, crit, _, safe := DecodeHeaderAlg(typical); got != "HS256" || typ != "JWT" || !present || crit || !safe {
			t.Errorf("DecodeHeaderAlg(typical) = (%q, %q, %v, %v), safe=%v, want (%q, %q, true, false) + safe", got, typ, present, crit, safe, "HS256", "JWT")
		}

		// Oversized-but-legal header:
		// decoded size beyond headerStackBuf must still resolve alg via the pooled-buffer path,
		// wherever alg sits.
		kid := strings.Repeat("k", 300)
		for name, header := range map[string]string{
			"alg first":  `{"alg":"ES384","typ":"JWT","kid":"` + kid + `"}`,
			"alg last":   `{"typ":"JWT","kid":"` + kid + `","alg":"PS512"}`,
			"no alg":     `{"typ":"JWT","kid":"` + kid + `"}`,
			"non-string": `{"typ":"JWT","kid":"` + kid + `","alg":123}`,
		} {
			want := ""
			wantTyp := "JWT"
			// A verifiable structure with no duplicate is fastSafe even when no usable alg was found —
			// the empty alg itself sends the parser to the slow path,
			// and the walker's structural verdict stays authoritative.
			wantSafe := true
			switch name {
			case "alg first":
				want = "ES384"
			case "alg last":
				want = "PS512"
			}
			got, typ, present, crit, _, safe := DecodeHeaderAlg(encode(header))
			if got != want || typ != wantTyp || !present || crit || safe != wantSafe {
				t.Errorf("DecodeHeaderAlg(%s) = (%q, %q, %v, %v), safe=%v, want (%q, %q, true, false) + safe=%v", name, got, typ, present, crit, safe, want, wantTyp, wantSafe)
			}
		}

		// Guard rails.
		if got, _, _, _, _, _ := DecodeHeaderAlg(strings.Repeat("A", maxSegmentLength+1)); got != "" {
			t.Errorf("DecodeHeaderAlg(oversized) = %q, want empty", got)
		}
		if got, _, _, _, _, _ := DecodeHeaderAlg("!!!not-base64!!!"); got != "" {
			t.Errorf("DecodeHeaderAlg(invalid base64) = %q, want empty", got)
		}
		if got, _, _, _, _, _ := DecodeHeaderAlg(""); got != "" {
			t.Errorf("DecodeHeaderAlg(empty) = %q, want empty", got)
		}
	})

	t.Run("duplicate alg contract", func(t *testing.T) {
		// Duplicated top-level keys make the header unsafe for the fast path,
		// escaped-key duplicates are unescaped before comparison,
		// keys inside values or nested containers never count, and unique-key headers stay safe.
		tests := []struct {
			name        string
			header      string
			wantAlg     string
			wantTyp     string
			wantPresent bool
			wantSafe    bool
		}{
			{"unique", `{"alg":"HS256","typ":"JWT"}`, "HS256", "JWT", true, true},
			{"unique reversed", `{"typ":"JWT","alg":"HS256"}`, "HS256", "JWT", true, true},
			{"no typ", `{"alg":"HS256"}`, "HS256", "", false, true},
			{"dup typ last wins", `{"typ":"at+jwt","typ":"JWT","alg":"HS256"}`, "HS256", "JWT", true, true},
			{"dup typ non-string clears", `{"typ":"JWT","typ":123,"alg":"HS256"}`, "HS256", "", true, true},
			{"typ non-string only", `{"alg":"HS256","typ":123}`, "HS256", "", true, true},
			{"typ null", `{"alg":"HS256","typ":null}`, "HS256", "", true, true},
			{"typ empty string", `{"alg":"HS256","typ":""}`, "HS256", "", true, true},
			{"typ escaped value", `{"alg":"HS256","typ":"\u004aWT"}`, "HS256", "JWT", true, true},
			{"dup plain", `{"alg":"HS256","alg":"HS384"}`, "", "", false, false},
			{"dup reversed", `{"alg":"HS384","alg":"HS256"}`, "", "", false, false},
			{"dup escaped key", `{"a\u006Cg":"HS256","alg":"HS384","typ":"JWT"}`, "", "", false, false},
			{"alg inside value", `{"x":"\"alg\":\"HS384\"","alg":"HS256"}`, "HS256", "", false, true},
			{"alg inside nested object", `{"a":{"alg":"HS384"},"alg":"HS256"}`, "HS256", "", false, true},
			{"alg inside array", `{"a":["alg","HS384"],"alg":"HS256"}`, "HS256", "", false, true},
			{"case differs not dup", `{"ALG":"HS384","alg":"HS256"}`, "HS256", "", false, true},
			{"trailing garbage", `{"alg":"HS256"} x`, "", "", false, false},
			{"missing colon", `{"alg" "HS256"}`, "", "", false, false},
			{"unterminated", `{"alg":"HS256"`, "", "", false, false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got, typ, present, crit, _, safe := DecodeHeaderAlg(encode(tt.header))
				if got != tt.wantAlg || typ != tt.wantTyp || present != tt.wantPresent || crit || safe != tt.wantSafe {
					t.Errorf("DecodeHeaderAlg(%s) = (%q, %q, %v, %v, %v), want (%q, %q, %v, false, %v)", tt.header, got, typ, present, crit, safe, tt.wantAlg, tt.wantTyp, tt.wantPresent, tt.wantSafe)
				}
			})
		}
	})

	t.Run("crit presence contract", func(t *testing.T) {
		// Any top-level crit member (any value shape,
		// duplicates included) reports critPresent and leaves fastSafe untouched —
		// the parser rejects crit outright (RFC 7515 §4.1.11), so only presence matters;
		// keys inside values or nested containers never count, and crit-free headers report false.
		tests := []struct {
			name        string
			header      string
			wantCrit    bool
			wantSafe    bool
			wantPresent bool // typ presence, all headers carry typ:"JWT"
		}{
			{"crit array", `{"crit":["b64"],"alg":"HS256","typ":"JWT"}`, true, true, true},
			{"crit first", `{"crit":[],"typ":"JWT","alg":"HS256"}`, true, true, true},
			{"crit last", `{"typ":"JWT","alg":"HS256","crit":["b64"]}`, true, true, true},
			{"crit non-string value", `{"alg":"HS256","typ":"JWT","crit":123}`, true, true, true},
			{"crit null", `{"crit":null,"alg":"HS256","typ":"JWT"}`, true, true, true},
			{"crit object", `{"alg":"HS256","typ":"JWT","crit":{"b64":true}}`, true, true, true},
			{"dup crit sticky", `{"crit":["b64"],"crit":[],"alg":"HS256","typ":"JWT"}`, true, true, true},
			{"escaped crit key", `{"c\u0072it":["b64"],"alg":"HS256","typ":"JWT"}`, true, true, true},
			{"no crit", `{"alg":"HS256","typ":"JWT"}`, false, true, true},
			{"crit inside value string", `{"x":"\"crit\":[1]","alg":"HS256","typ":"JWT"}`, false, true, true},
			{"crit inside nested object", `{"a":{"crit":["b64"]},"alg":"HS256","typ":"JWT"}`, false, true, true},
			{"crit inside array", `{"a":["crit","b64"],"alg":"HS256","typ":"JWT"}`, false, true, true},
			// dup alg short-circuits the walk before typ is reached,
			// so typ presence is false here even though the JSON carries typ:"JWT" — harmless:
			// the parser rejects on critPresent before consulting it.
			{"crit and dup alg", `{"crit":["b64"],"alg":"HS256","alg":"HS384","typ":"JWT"}`, true, false, false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				_, _, present, crit, _, safe := DecodeHeaderAlg(encode(tt.header))
				if crit != tt.wantCrit || safe != tt.wantSafe || present != tt.wantPresent {
					t.Errorf("DecodeHeaderAlg(%s) = (typPresent=%v, critPresent=%v, safe=%v), want (%v, %v, %v)", tt.header, present, crit, safe, tt.wantPresent, tt.wantCrit, tt.wantSafe)
				}
			})
		}
	})

	t.Run("structural scan decode guards", func(t *testing.T) {
		if _, _, _, _, err := scanHeaderStructure(""); err == nil {
			t.Error("scanHeaderStructure(empty) must surface the decode error")
		}
		// Unverifiable structure: no dup or crit verdict, no depth, no error.
		critFound, dup, maxDepth, ok, err := scanHeaderStructure(base64.RawURLEncoding.EncodeToString([]byte(`[1,2]`)))
		if err != nil || ok || dup || critFound || maxDepth != 0 {
			t.Errorf("scanHeaderStructure(array) = (%v, %v, %d, %v, %v), want (false, false, 0, false, nil)",
				critFound, dup, maxDepth, ok, err)
		}
	})
}

// TestScanTopLevelAlg drives the header walker directly over the value shapes its skippers must handle:
// literals (true/false/null),
// numbers including the out-of-range forms that fall to the slow path (the v1.3.0 1E700 fix),
// whitespace variants, and nested containers.
func TestScanTopLevelAlg(t *testing.T) {
	tests := []struct {
		name    string
		header  string
		wantAlg string
		wantOK  bool
	}{
		{"whitespace around colon", `{"alg" : "HS256"}`, "HS256", true},
		{"whitespace padded", ` { "alg":"HS256" } `, "HS256", true},
		{"literal true value on other key", `{"flag":true,"alg":"HS256"}`, "HS256", true},
		{"literal false value on other key", `{"flag":false,"alg":"HS256"}`, "HS256", true},
		{"literal null value on other key", `{"flag":null,"alg":"HS256"}`, "HS256", true},
		{"negative zero number", `{"n":-0,"alg":"HS256"}`, "HS256", true},
		{"number with exponent", `{"n":1e3,"alg":"HS256"}`, "HS256", true},
		{"nested array and object values", `{"a":[1,{"x":null}],"alg":"HS256"}`, "HS256", true},
		// Overflow fails the walker (ok=false) so the header falls to the slow path for encoding/json's canonical error;
		// underflow parses as zero without error and stays on the fast path.
		{"overflow number on other key", `{"n":1E700,"alg":"HS256"}`, "", false},
		{"underflow number on other key", `{"n":1e-400,"alg":"HS256"}`, "HS256", true},
		{"leading zero number", `{"n":01,"alg":"HS256"}`, "", false},
		{"out-of-range number as alg value", `{"alg":1E700}`, "", false},
		{"number as alg value", `{"alg":42}`, "", true}, // alg present, non-string: alg nil, ok=true
		{"empty object", `{}`, "", true},
		{"non-object top level", `[1,2]`, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alg, typ, _, crit, _, _, maxDepth, ok := scanTopLevelAlg([]byte(tt.header))
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if ok && string(alg) != tt.wantAlg {
				t.Errorf("alg = %q, want %q", alg, tt.wantAlg)
			}
			// No header in this table carries typ; the walker must not fabricate one.
			if ok && typ != nil {
				t.Errorf("typ = %q, want none", typ)
			}
			// No header in this table carries crit either.
			if ok && crit {
				t.Error("critFound = true, want false")
			}
			// A verified walk must never report depth beyond its own verification bound.
			if ok && maxDepth > maxHeaderWalkDepth {
				t.Errorf("maxDepth = %d, want <= %d on a verified walk", maxDepth, maxHeaderWalkDepth)
			}
		})
	}
}

// TestScanJSONPrimitives directly covers the shared JSON lexical primitives in jsonscan.go behind both strict scanners,
// the claims walker and the header walker: whitespace skipping, literal matching,
// the strict string scanner's plain/escape classification and failure modes,
// and the RFC 8259 number grammar including its boundary rejections.
func TestScanJSONPrimitives(t *testing.T) {
	t.Run("SkipJSONSpace", func(t *testing.T) {
		for _, tt := range []struct {
			in   string
			want int
		}{
			{"{\"a\":1}", 0},
			{" \t\n\r {\"a\":1}", 5},
			{"   ", 3}, // all-space input consumes to the end
			{"", 0},
		} {
			if got := SkipJSONSpace([]byte(tt.in), 0); got != tt.want {
				t.Errorf("SkipJSONSpace(%q) = %d, want %d", tt.in, got, tt.want)
			}
		}
	})

	t.Run("ScanJSONLiteral", func(t *testing.T) {
		if end, ok := ScanJSONLiteral([]byte("true,false"), 0, "true"); !ok || end != 4 {
			t.Errorf("ScanJSONLiteral(true) = (%d, %v), want (4, true)", end, ok)
		}
		if end, ok := ScanJSONLiteral([]byte("[null]"), 1, "null"); !ok || end != 5 {
			t.Errorf("ScanJSONLiteral(null at offset) = (%d, %v), want (5, true)", end, ok)
		}
		// Partial match and match shorter than the remaining data fail.
		if _, ok := ScanJSONLiteral([]byte("truX"), 0, "true"); ok {
			t.Error("partial literal must not match")
		}
		if _, ok := ScanJSONLiteral([]byte("ab"), 0, "true"); ok {
			t.Error("literal longer than the remaining data must not match")
		}
	})

	t.Run("ScanJSONStringAt", func(t *testing.T) {
		// "Aé" with the é written as a \uXXXX escape,
		// built via byte concatenation because the tooling layer swallows \uXXXX text.
		unicodeEscaped := `"` + string([]byte{0x5c, 0x75, 0x30, 0x30, 0x34, 0x31, 0x5c, 0x75, 0x30, 0x30, 0x65, 0x39}) + `"`
		tests := []struct {
			name               string
			in                 string
			wantStart, wantEnd int
			wantEscape         bool
			wantPlain          bool
			wantOK             bool
		}{
			{"plain ASCII", `"abc"`, 1, 4, false, true, true},
			{"empty body", `""`, 1, 1, false, true, true},
			{"escape marks non-plain", `"a\"b"`, 1, 5, true, false, true},
			{"non-ASCII marks non-plain", `"aéb"`, 1, 5, false, false, true},
			{"escape and non-ASCII", `"é\n"`, 1, 5, true, false, true},
			{"unicode escapes only", unicodeEscaped, 1, 13, true, false, true},
			{"dangling backslash", `"ab\`, 0, 0, false, false, false},
			{"invalid escape", `"a\qb"`, 0, 0, false, false, false},
			{"bad unicode hex", `"a\u00zz"`, 0, 0, false, false, false},
			{"truncated unicode escape", `"a\u00`, 0, 0, false, false, false},
			{"raw control byte", "\"a\x01b\"", 0, 0, false, false, false},
			{"unterminated", `"abc`, 0, 0, false, false, false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				start, end, hasEscape, plain, ok := ScanJSONStringAt([]byte(tt.in), 0)
				if ok != tt.wantOK {
					t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
				}
				if !ok {
					return
				}
				if start != tt.wantStart || end != tt.wantEnd || hasEscape != tt.wantEscape || plain != tt.wantPlain {
					t.Errorf("ScanJSONStringAt(%s) = (start=%d, end=%d, escape=%v, plain=%v), want (%d, %d, %v, %v)",
						tt.in, start, end, hasEscape, plain, tt.wantStart, tt.wantEnd, tt.wantEscape, tt.wantPlain)
				}
			})
		}
	})

	t.Run("ScanJSONNumberAt", func(t *testing.T) {
		tests := []struct {
			name    string
			in      string
			wantEnd int
			wantOK  bool
		}{
			{"zero", "0", 1, true},
			{"integer", "42", 2, true},
			{"negative", "-5", 2, true},
			{"negative zero", "-0", 2, true},
			{"fraction and exponent", "-0.5e-2", 7, true},
			{"uppercase exponent", "1E+3", 4, true},
			// Leading zero scans as "0" only —
			// the trailing digit is left unconsumed for the caller's delimiter check to reject ("01" and "00" are not RFC 8259 numbers).
			{"leading zero stops after the zero", "01", 1, true},
			{"trailing junk left unconsumed", "1x", 1, true},
			{"lone minus", "-", 0, false},
			{"minus then junk", "-x", 0, false},
			{"leading dot", ".5", 0, false},
			{"explicit sign", "+1", 0, false},
			{"dot without digit", "1.", 0, false},
			{"exponent without digit", "1e", 0, false},
			{"exponent sign without digit", "1e+", 0, false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				end, ok := ScanJSONNumberAt([]byte(tt.in), 0)
				if ok != tt.wantOK || end != tt.wantEnd {
					t.Errorf("ScanJSONNumberAt(%q) = (%d, %v), want (%d, %v)", tt.in, end, ok, tt.wantEnd, tt.wantOK)
				}
			})
		}
	})
}

// TestHeaderWalkPrimitives covers the header walker's value-skipping and key-classification primitives directly:
// skipHeaderValue's strict structural validation (every container/element failure shape),
// the depth guard, jsonKeyKind's escape-aware key dispatch, and internTyp's canonicalization.
func TestHeaderWalkPrimitives(t *testing.T) {
	t.Run("skipHeaderValue accepts", func(t *testing.T) {
		tests := []struct {
			name    string
			in      string
			wantEnd int
		}{
			{"string", `"abc"`, 5},
			{"escaped string", `"a\"b"`, 6},
			{"number", "-1.5e-3", 7},
			{"literal true", "true", 4},
			{"literal false", "false", 5},
			{"literal null", "null", 4},
			{"empty object", "{}", 2},
			{"empty array", "[]", 2},
			{"flat object", `{"k":"v"}`, 9},
			{"object whitespace", `{"k" : 1 , "j" : true}`, 22},
			{"nested containers", `{"a":{"b":[1,{"c":null}]}}`, 26},
			{"mixed array", `[1,"x",true,null,-2]`, 20},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				end, maxDepth, ok := skipHeaderValue([]byte(tt.in), 0, 0)
				if !ok || end != tt.wantEnd {
					t.Errorf("skipHeaderValue(%s) = (%d, %v), want (%d, true)", tt.in, end, ok, tt.wantEnd)
				}
				// A verified value must never report depth beyond the walk's own bound;
				// exact depth semantics are pinned by the depth-guard subtest below.
				if maxDepth > maxHeaderWalkDepth {
					t.Errorf("skipHeaderValue(%s) maxDepth = %d, want <= %d on a verified value", tt.in, maxDepth, maxHeaderWalkDepth)
				}
			})
		}
	})

	t.Run("skipHeaderValue rejects", func(t *testing.T) {
		tests := []struct {
			name string
			in   string
		}{
			{"invalid value start", `@`},
			{"unterminated string", `"abc`},
			{"object truncated after brace", `{`},
			{"object key not a string", `{x:1}`},
			{"object key unterminated", `{"k:1}`},
			{"object missing colon", `{"k" 1}`},
			{"object missing value", `{"k":}`},
			{"object value invalid", `{"k":@}`},
			{"object truncated after value", `{"k":1`},
			{"object bad delimiter after value", `{"k":1 x}`},
			{"array truncated after bracket", `[`},
			{"array element invalid", `[@]`},
			{"array comma then end", `[1,`},
			{"array bad delimiter", `[1 2]`},
			{"array trailing comma", `[1,]`},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if _, maxDepth, ok := skipHeaderValue([]byte(tt.in), 0, 0); ok {
					t.Errorf("skipHeaderValue(%s) must reject", tt.in)
				} else if maxDepth < 0 || maxDepth > maxHeaderWalkDepth {
					// Failure-path maxDepth must stay a sane observation of where the walk got to.
					t.Errorf("skipHeaderValue(%s) maxDepth = %d, want within [0,%d]", tt.in, maxDepth, maxHeaderWalkDepth)
				}
			})
		}
	})

	t.Run("depth guard", func(t *testing.T) {
		if _, maxDepth, ok := skipHeaderValue([]byte(`"x"`), 0, maxHeaderWalkDepth+1); ok || maxDepth != maxHeaderWalkDepth+1 {
			t.Errorf("depth beyond maxHeaderWalkDepth must reject and report the refused depth, got (ok=%v, maxDepth=%d)", ok, maxDepth)
		}
		// At the boundary the value is still verified.
		if _, maxDepth, ok := skipHeaderValue([]byte(`"x"`), 0, maxHeaderWalkDepth); !ok || maxDepth != maxHeaderWalkDepth {
			t.Errorf("depth at maxHeaderWalkDepth must verify and report it, got (ok=%v, maxDepth=%d)", ok, maxDepth)
		}
	})

	t.Run("jsonKeyKind", func(t *testing.T) {
		tests := []struct {
			name     string
			in       string
			wantKind headerKeyKind
			wantOK   bool
		}{
			{"plain alg", `"alg"`, keyAlg, true},
			{"plain typ", `"typ"`, keyTyp, true},
			{"plain crit", `"crit"`, keyCrit, true},
			{"plain kid", `"kid"`, keyKID, true},
			{"other key", `"jku"`, keyOther, true},
			{"escaped alg", `"` + string([]byte{0x5c, 0x75, 0x30, 0x30, 0x36, 0x31}) + `lg"`, keyAlg, true},
			{"unterminated", `"alg`, keyOther, false},
			{"invalid escape", `"\qalg"`, keyOther, false},
			{"not a string", `alg`, keyOther, false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				next, kind, ok := jsonKeyKind([]byte(tt.in), 0)
				if ok != tt.wantOK {
					t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
				}
				if ok && (kind != tt.wantKind || next != len(tt.in)) {
					t.Errorf("jsonKeyKind(%s) = (next=%d, kind=%v), want (next=%d, kind=%v)",
						tt.in, next, kind, len(tt.in), tt.wantKind)
				}
			})
		}
	})

	t.Run("internTyp", func(t *testing.T) {
		if got := internTyp([]byte("JWT")); got != "JWT" {
			t.Errorf("internTyp(JWT) = %q", got)
		}
		if got := internTyp(nil); got != "" {
			t.Errorf("internTyp(nil) = %q, want empty", got)
		}
		if got := internTyp([]byte("at+jwt")); got != "at+jwt" {
			t.Errorf("internTyp(at+jwt) = %q", got)
		}
	})
}

// TestUnescapedJSONString covers the string scanner's contract: escape-free fast return,
// every escape form, and the failure modes (invalid escape, raw control byte, dangling backslash,
// unterminated).
func TestUnescapedJSONString(t *testing.T) {
	// unicodeEscapedInput is `"Aé"` with the é written as é escape text.
	// Built via byte concatenation because the file-writing tool layer swallows \uXXXX sequences;
	// the same reason escapedAlgHeaderBytes in parser_test.go uses byte concatenation.
	unicodeEscapedInput := `"` + string([]byte{0x5c, 0x75, 0x30, 0x30, 0x34, 0x31, 0x5c, 0x75, 0x30, 0x30, 0x65, 0x39}) + `"`

	tests := []struct {
		name    string
		input   string
		want    string
		wantOK  bool
		wantEnd int // index past closing quote; -1 skips the check
	}{
		{"plain", `"hello"`, "hello", true, 7},
		{"escaped quote", `"a\"b"`, `a"b`, true, 6},
		{"escaped backslash", `"a\\b"`, `a\b`, true, 6},
		{"all short escapes", `"\b\f\n\r\t/"`, "\b\f\n\r\t/", true, 13},
		{"unicode escape", unicodeEscapedInput, "Aé", true, 14},
		{"lone surrogate becomes replacement", `"\ud800"`, "�", true, 8},
		{"invalid escape", `"a\qb"`, "", false, -1},
		{"raw control byte", "\"a\x01b\"", "", false, -1},
		{"dangling backslash", `"ab\`, "", false, -1},
		{"unterminated", `"abc`, "", false, -1},
		{"empty string", `""`, "", true, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, end, ok := UnescapedJSONString([]byte(tt.input), 0)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if ok && got != tt.want {
				t.Errorf("value = %q, want %q", got, tt.want)
			}
			if ok && tt.wantEnd >= 0 && end != tt.wantEnd {
				t.Errorf("end = %d, want %d", end, tt.wantEnd)
			}
		})
	}
}

// TestSanitizeEcho covers the error-echo sanitizer: pass-through of printable ASCII,
// truncation with the ".." marker (including the max<4 clamp),
// and \xNN escaping of non-printable and non-ASCII bytes.
func TestSanitizeEcho(t *testing.T) {
	tests := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"printable passthrough", "plain-value", 64, "plain-value"},
		{"exactly max is not truncated", "abcdef", 6, "abcdef"},
		{"truncated with marker", "abcdefgh", 6, "abcdef.."},
		{"max below 4 clamps to 4", "abcdefgh", 0, "abcd.."},
		{"control byte escaped", "a\x01b", 64, `a\x01b`},
		{"del escaped", "a\x7fb", 64, `a\x7fb`},
		{"high byte escaped", "a\xffb", 64, `a\xffb`},
		{"escape and truncation combined", "\x00abcdefgh", 6, `\x00abcde..`},
		{"empty", "", 64, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SanitizeEcho(tt.in, tt.max); got != tt.want {
				t.Errorf("SanitizeEcho(%q, %d) = %q, want %q", tt.in, tt.max, got, tt.want)
			}
		})
	}
}

// TestDecodeHeaderAlgKidPresence pins the kid-presence contract added with kid-keyed
// verification: any top-level kid member (any value shape, escaped key included) reports
// kidPresent so the parser routes the token to the slow path, whose map decode extracts
// the value; keys inside values or nested containers never count.
func TestDecodeHeaderAlgKidPresence(t *testing.T) {
	encode := func(json string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(json))
	}
	tests := []struct {
		name     string
		header   string
		wantKid  bool
		wantSafe bool
	}{
		{"kid string", `{"alg":"HS256","typ":"JWT","kid":"k1"}`, true, true},
		{"kid first", `{"kid":"k1","typ":"JWT","alg":"HS256"}`, true, true},
		{"kid number", `{"alg":"HS256","typ":"JWT","kid":42}`, true, true},
		{"kid null", `{"kid":null,"alg":"HS256","typ":"JWT"}`, true, true},
		{"kid object", `{"kid":{"a":1},"alg":"HS256","typ":"JWT"}`, true, true},
		{"escaped kid key", `{"k\u0069d":"k1","alg":"HS256","typ":"JWT"}`, true, true},
		{"no kid", `{"alg":"HS256","typ":"JWT"}`, false, true},
		{"kid inside value string", `{"x":"\"kid\":\"k1\"","alg":"HS256","typ":"JWT"}`, false, true},
		{"kid inside nested object", `{"a":{"kid":"k1"},"alg":"HS256","typ":"JWT"}`, false, true},
		{"kid inside array", `{"a":["kid","k1"],"alg":"HS256","typ":"JWT"}`, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, _, _, kidPresent, fastSafe := DecodeHeaderAlg(encode(tt.header))
			if kidPresent != tt.wantKid {
				t.Errorf("DecodeHeaderAlg(%s) kidPresent = %v, want %v", tt.header, kidPresent, tt.wantKid)
			}
			if fastSafe != tt.wantSafe {
				t.Errorf("DecodeHeaderAlg(%s) fastSafe = %v, want %v", tt.header, fastSafe, tt.wantSafe)
			}
		})
	}
}
