package internal

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	// TokenIDLength is the length of the random portion of a token ID in bytes.
	TokenIDLength = 16
	// TokenIDPrefix is the prefix added to all generated token IDs.
	TokenIDPrefix = "tok_"
	// tokenIDResultLen is the total length of a token ID.
	tokenIDResultLen = len(TokenIDPrefix) + TokenIDLength*2
	// randChunkSize is the size of one buffered CSPRNG chunk. 4 KiB yields 256
	// token IDs per crypto/rand syscall — a 256x syscall reduction at high call
	// rates. Profiling showed the per-call syscall dominating the concurrent
	// Create path: each call pays entersyscall/exitsyscall scheduler work plus
	// GC coordination while blocked in the kernel.
	randChunkSize = 4 * 1024
)

// randomChunk buffers CSPRNG output so GenerateTokenID carves TokenIDLength
// bytes per call without a syscall. Fast path: two atomic loads + one atomic
// add — each concurrent caller gets a disjoint window of the current chunk.
// The mutex serializes refills only when a chunk is exhausted (~1 syscall per
// 256 tokens).
//
// Safety notes. Fork duplication (a child process inheriting pool state and
// reusing bytes) cannot happen in Go: there is no fork without exec, and exec
// replaces the image. The bytes are token IDs (jti) — transmitted inside
// tokens and used as blacklist keys, not secrets — so leftover chunk bytes
// need no scrubbing. Uniqueness strength is unchanged: the slice is plain
// CSPRNG output from the same crypto/rand source.
var randomChunk struct {
	buf    atomic.Pointer[[]byte] // current chunk; a fresh allocation per refill, so pointer identity never repeats (no ABA reuse)
	offset atomic.Int64           // next byte to hand out within the current chunk
	refill sync.Mutex             // serializes refill; taken only on chunk exhaustion
}

// randomBytes returns n fresh CSPRNG bytes, slicing them from the shared
// buffered chunk when possible. The double check (chunk identity before and
// after the offset reservation) binds the reserved window to the chunk the
// offset was counted against: if a refill swapped the chunk in between, the
// reservation belongs to the new counter domain and this caller must not
// slice the stale chunk with it — it retries against the fresh chunk.
func randomBytes(n int) ([]byte, error) {
	if n > randChunkSize/2 {
		// Larger than half a chunk cannot share the buffer; read directly.
		direct := make([]byte, n)
		if _, err := rand.Read(direct); err != nil {
			return nil, err
		}
		return direct, nil
	}

	for {
		bufp := randomChunk.buf.Load()
		if bufp != nil {
			chunk := *bufp
			end := randomChunk.offset.Add(int64(n))
			if end <= int64(len(chunk)) && randomChunk.buf.Load() == bufp {
				return chunk[end-int64(n) : end], nil
			}
		}

		// Chunk exhausted (or a refill raced this caller's reservation):
		// refill under the mutex, but only if nobody else already did —
		// otherwise the chunk changed under us and the retry loop re-runs
		// the fast path against the fresh chunk.
		randomChunk.refill.Lock()
		if randomChunk.buf.Load() == bufp {
			fresh := make([]byte, randChunkSize)
			if _, err := rand.Read(fresh); err != nil {
				randomChunk.refill.Unlock()
				return nil, err
			}
			randomChunk.buf.Store(&fresh)
			randomChunk.offset.Store(0)
		}
		randomChunk.refill.Unlock()
	}
}

// GenerateTokenID generates a unique token ID using cryptographic random bytes.
// The ID has the format "tok_" followed by 32 hexadecimal characters.
// The fixed result size (36 bytes) makes stack-allocated arrays cheaper than
// pooled buffers; randomness comes from the shared buffered chunk (see
// randomBytes) so token creation does not pay a CSPRNG syscall per token.
func GenerateTokenID() (string, error) {
	randomBytes16, err := randomBytes(TokenIDLength)
	if err != nil {
		return "", fmt.Errorf("failed to generate token ID: %w", err)
	}

	var buf [tokenIDResultLen]byte
	copy(buf[:len(TokenIDPrefix)], TokenIDPrefix)
	hex.Encode(buf[len(TokenIDPrefix):], randomBytes16)

	return string(buf[:]), nil
}
