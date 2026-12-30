package internal

import (
	"bytes"
	"encoding/base64"
	"math/rand"
	"testing"
)

// Differential tests pin the fast encoder's equivalence contract (see base64url.go): the
// output must be byte-for-byte identical to base64.RawURLEncoding.Encode for every input,
// on the token sign path where the payload and signature segments are produced.

// base64URLTestCorpus covers the length classes the encoder branches on: empty, every
// remainder around the 12-byte batch and 3-byte quantum boundaries, JWT-sized segments
// (a ~137-byte payload, a 43-character HS256 signature, a 684-byte RSA-4096 signature),
// and multi-kilobyte input.
var base64URLTestCorpus = func() [][]byte {
	rng := rand.New(rand.NewSource(42))
	sizes := []int{0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 16, 27, 43, 64, 128, 137, 180, 255, 256, 344, 684, 1024, 4096}
	out := make([][]byte, 0, len(sizes))
	for _, n := range sizes {
		b := make([]byte, n)
		rng.Read(b)
		out = append(out, b)
	}
	return out
}()

func TestBase64URLEncodeMatchesStdlib(t *testing.T) {
	for _, src := range base64URLTestCorpus {
		want := make([]byte, base64.RawURLEncoding.EncodedLen(len(src)))
		base64.RawURLEncoding.Encode(want, src)

		got := make([]byte, base64.RawURLEncoding.EncodedLen(len(src)))
		n := Base64URLEncode(got, src)
		if n != len(want) {
			t.Fatalf("Encode(len=%d): wrote %d bytes, want %d", len(src), n, len(want))
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("Encode(len=%d) mismatch:\n got %q\nwant %q", len(src), got, want)
		}
	}
}

// FuzzBase64URLEncode drives the encoder with arbitrary input: the output must always
// equal the standard library's byte-for-byte. Run with:
//
//	go test ./internal -run=^$ -fuzz=FuzzBase64URLEncode -fuzztime=30s
func FuzzBase64URLEncode(f *testing.F) {
	for _, s := range []string{"", "a", "ab", "abc", "abcd", "hello world", "eyJhbGciOiJIUzI1NiJ9"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		want := make([]byte, base64.RawURLEncoding.EncodedLen(len(src)))
		base64.RawURLEncoding.Encode(want, src)
		got := make([]byte, base64.RawURLEncoding.EncodedLen(len(src)))
		if n := Base64URLEncode(got, src); n != len(want) || !bytes.Equal(got, want) {
			t.Fatalf("Encode(%v): got %q (n=%d), want %q", src, got, n, want)
		}
	})
}

// BenchmarkBase64URLEncode/ BenchmarkStdlibBase64URLEncode track the codec's edge over the
// standard library on a JWT-payload-sized input. The input is built at runtime rather than
// from a package-level []byte initializer: during A/B testing, static []byte initializers
// tripped an unrelated windows/go1.27 codegen quirk; the runtime build sidesteps it.
var base64urlBenchInput = func() []byte {
	b := make([]byte, 176)
	for i := range b {
		b[i] = byte(i*7 + 1)
	}
	return b
}()

func BenchmarkStdlibBase64URLEncode(b *testing.B) {
	dst := make([]byte, base64.RawURLEncoding.EncodedLen(len(base64urlBenchInput)))
	b.ReportAllocs()
	for b.Loop() {
		base64.RawURLEncoding.Encode(dst, base64urlBenchInput)
	}
}

func BenchmarkBase64URLEncode(b *testing.B) {
	dst := make([]byte, base64.RawURLEncoding.EncodedLen(len(base64urlBenchInput)))
	b.ReportAllocs()
	for b.Loop() {
		Base64URLEncode(dst, base64urlBenchInput)
	}
}
