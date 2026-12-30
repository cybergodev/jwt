package internal

import "encoding/binary"

// Fast unpadded base64url (RFC 4648 §5) encoder for JWT segments and signatures.
// encoding/base64 ships an amd64 assembly fast path only for the padded standard alphabet;
// the raw URL encoding JWT uses takes the generic Go path, which profiling showed at
// ~18% of the sign path. This codec closes that gap: each iteration batches four
// 3-byte quanta (twelve bytes → sixteen characters) with two character-PAIR table lookups
// per quantum (two 16-bit loads replace four 8-bit lookups) and one uint32 store each.
//
// Equivalence contract (pinned by differential tests and a fuzz target in base64url_test.go):
// the output is byte-for-byte identical to base64.RawURLEncoding.Encode for every input.
// Encoding cannot fail, so there is no fallback path and no error value.
//
// The decode side deliberately stays on encoding/base64: its Decode loop already batches
// quanta through assemble64/assemble32, so a custom batched decoder only reaches parity
// (SP-001 profiling measured the pair dead even; there is no gap left to close).

// base64URLChars is the URL-alphabet character table, index = 6-bit value.
const base64URLChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// encPairHi/encPairLo pack each quantum's four alphabet characters into two uint16 lookups:
// encPairHi[b0<<4 | b1>>4] yields chars c0|c1<<8 (b0 plus b1's high nibble — 12 index bits,
// 4096 entries), encPairLo[(b1&0xF)<<8 | b2] yields c2|c3<<8 (b1's low nibble and all of b2 —
// 12 index bits, 4096 entries). Combined footprint ~16 KiB, L1-resident.
var (
	encPairHi = func() [4096]uint16 {
		var t [4096]uint16
		for b0 := range 256 {
			for b1hi := range 16 {
				c0 := base64URLChars[b0>>2]
				c1 := base64URLChars[(b0&3)<<4|b1hi]
				t[b0<<4|b1hi] = uint16(c0) | uint16(c1)<<8
			}
		}
		return t
	}()
	encPairLo = func() [4096]uint16 {
		var t [4096]uint16
		for b1lo := range 16 {
			for b2 := range 256 {
				c2 := base64URLChars[b1lo<<2|b2>>6]
				c3 := base64URLChars[b2&0x3F]
				t[b1lo<<8|b2] = uint16(c2) | uint16(c3)<<8
			}
		}
		return t
	}()
)

// Base64URLEncode writes the unpadded base64url form of src into dst and returns the byte
// count written (base64.RawURLEncoding.EncodedLen(len(src))). dst must have room for that
// length; every caller sizes it from the same constant. Identical output to
// base64.RawURLEncoding.Encode (differential-tested).
func Base64URLEncode(dst, src []byte) int {
	n := len(src)
	si, di := 0, 0
	// Four quanta per iteration: twelve bytes, loaded as three big-endian words. The
	// group extractions below are pure shifts/or of the words — no per-byte loads. The
	// 12-bit table indexes are masked, so the lookups are bounds-check free.
	for ; n-si >= 12; si, di = si+12, di+16 {
		w0 := binary.BigEndian.Uint32(src[si:])
		w1 := binary.BigEndian.Uint32(src[si+4:])
		w2 := binary.BigEndian.Uint32(src[si+8:])
		g0 := w0 >> 8
		g1 := (w0&0xFF)<<16 | w1>>16
		g2 := (w1&0xFFFF)<<8 | w2>>24
		g3 := w2 & 0xFFFFFF
		hi := encPairHi[g0>>12&0xFFF]
		lo := encPairLo[(g0>>8&0xF)<<8|g0&0xFF]
		binary.LittleEndian.PutUint32(dst[di:], uint32(hi)|uint32(lo)<<16)
		hi = encPairHi[g1>>12&0xFFF]
		lo = encPairLo[(g1>>8&0xF)<<8|g1&0xFF]
		binary.LittleEndian.PutUint32(dst[di+4:], uint32(hi)|uint32(lo)<<16)
		hi = encPairHi[g2>>12&0xFFF]
		lo = encPairLo[(g2>>8&0xF)<<8|g2&0xFF]
		binary.LittleEndian.PutUint32(dst[di+8:], uint32(hi)|uint32(lo)<<16)
		hi = encPairHi[g3>>12&0xFFF]
		lo = encPairLo[(g3>>8&0xF)<<8|g3&0xFF]
		binary.LittleEndian.PutUint32(dst[di+12:], uint32(hi)|uint32(lo)<<16)
	}
	// Remaining complete quanta.
	for ; si+3 <= n; si, di = si+3, di+4 {
		v := uint32(src[si])<<16 | uint32(src[si+1])<<8 | uint32(src[si+2])
		hi := encPairHi[(v>>12)&0xFFF]
		lo := encPairLo[((v>>8)&0xF)<<8|v&0xFF]
		binary.LittleEndian.PutUint32(dst[di:], uint32(hi)|uint32(lo)<<16)
	}
	// Trailing 1 or 2 bytes: zero-padded 6-bit groups, unpadded output (RFC 4648 §4).
	// tail is the output length of the incomplete quantum.
	tail := 0
	switch n - si {
	case 1:
		v := uint32(src[si]) << 16
		dst[di] = base64URLChars[(v>>18)&0x3F]
		dst[di+1] = base64URLChars[(v>>12)&0x3F]
		tail = 2
	case 2:
		v := uint32(src[si])<<16 | uint32(src[si+1])<<8
		dst[di] = base64URLChars[(v>>18)&0x3F]
		dst[di+1] = base64URLChars[(v>>12)&0x3F]
		dst[di+2] = base64URLChars[(v>>6)&0x3F]
		tail = 3
	}
	return di + tail
}
