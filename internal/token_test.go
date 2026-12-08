package internal

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// tokenIDPattern pins the documented "tok_" + 32 hex characters format.
var tokenIDPattern = regexp.MustCompile(`^tok_[0-9a-f]{32}$`)

// TestGenerateTokenIDFormatAndUniqueness pins GenerateTokenID's contract:
// every ID matches the documented format, and 20k sequential IDs (buffered
// across ~79 chunk refills) plus 20k concurrent IDs are all distinct — the
// uniqueness property the blacklist key depends on. Run with -race, the
// concurrent leg also exercises randomBytes' chunk reservation protocol
// under the race detector.
func TestGenerateTokenIDFormatAndUniqueness(t *testing.T) {
	seen := make(map[string]struct{}, 40000)

	for range 20000 {
		id, err := GenerateTokenID()
		if err != nil {
			t.Fatalf("GenerateTokenID: %v", err)
		}
		if !tokenIDPattern.MatchString(id) {
			t.Fatalf("malformed token ID %q", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate token ID %q in sequential run", id)
		}
		seen[id] = struct{}{}
	}

	const workers = 8
	const perWorker = 2500
	var mu sync.Mutex
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			local := make(map[string]struct{}, perWorker)
			for range perWorker {
				id, err := GenerateTokenID()
				if err != nil {
					errs <- fmt.Errorf("GenerateTokenID: %w", err)
					return
				}
				if !tokenIDPattern.MatchString(id) {
					errs <- fmt.Errorf("malformed token ID %q", id)
					return
				}
				if _, dup := local[id]; dup {
					errs <- fmt.Errorf("duplicate token ID %q in concurrent run", id)
					return
				}
				local[id] = struct{}{}
			}
			mu.Lock()
			for id := range local {
				if _, dup := seen[id]; dup {
					// Cross-worker duplicate within one process: a real
					// collision would break blacklist keying.
					errs <- fmt.Errorf("cross-worker duplicate token ID %q", id)
				}
				seen[id] = struct{}{}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if len(seen) != 40000 {
		t.Fatalf("expected 40000 unique IDs, got %d", len(seen))
	}
}

// TestRandomBytesDirectPath covers randomBytes' oversized-input branch that
// bypasses the chunk buffer (guards against a future caller passing more
// than half a chunk and silently looping).
func TestRandomBytesDirectPath(t *testing.T) {
	b, err := randomBytes(randChunkSize)
	if err != nil {
		t.Fatalf("randomBytes: %v", err)
	}
	if len(b) != randChunkSize {
		t.Fatalf("len = %d, want %d", len(b), randChunkSize)
	}
	if strings.Count(string(b), "\x00") == len(b) {
		t.Fatal("CSPRNG returned all-zero output")
	}
}
