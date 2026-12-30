package jwt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cybergodev/jwt/internal"
)

// Asymmetric signing tests:
// RSA (RS### / PS###) and ECDSA (ES###) round trips through the Processor,
// key-validation rejections, cross-family algorithm confusion,
// and the keyFunc header fallback used on the asymmetric parse path.

// Shared test keys, parsed once per parameter from testdata/ and reused across tables.
// RSA fixtures are pre-generated (testdata/README.md):
// rsa.GenerateKey is probabilistic prime search and dominated these tests' runtime,
// especially at 8192 bits. Tests in this package run sequentially,
// but the guards keep that invariant explicit.
var (
	testRSAKeysMu sync.Mutex
	testRSAKeys   = map[int]*rsa.PrivateKey{}

	testECDSAKeysMu sync.Mutex
	testECDSAKeys   = map[string]*ecdsa.PrivateKey{}

	testEd25519Mu   sync.Mutex
	testEd25519Priv *ed25519.PrivateKey
	testEd25519Pub  ed25519.PublicKey
)

func testRSAKey(tb testing.TB, bits int) *rsa.PrivateKey {
	tb.Helper()
	testRSAKeysMu.Lock()
	defer testRSAKeysMu.Unlock()
	if k, ok := testRSAKeys[bits]; ok {
		return k
	}
	pemBytes, err := os.ReadFile(filepath.Join("testdata", fmt.Sprintf("rsa-%d.pem", bits)))
	if err != nil {
		tb.Fatalf("Failed to read RSA-%d fixture testdata/rsa-%d.pem: %v", bits, bits, err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		tb.Fatalf("testdata/rsa-%d.pem: no PEM block", bits)
	}
	raw, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		tb.Fatalf("testdata/rsa-%d.pem: invalid PKCS#8: %v", bits, err)
	}
	k, ok := raw.(*rsa.PrivateKey)
	if !ok {
		tb.Fatalf("testdata/rsa-%d.pem: got %T, want *rsa.PrivateKey", bits, raw)
	}
	// A swapped or misnamed fixture would silently test the wrong size.
	if k.N.BitLen() != bits {
		tb.Fatalf("testdata/rsa-%d.pem: modulus is %d bits", bits, k.N.BitLen())
	}
	testRSAKeys[bits] = k
	return k
}

func testECDSAKey(tb testing.TB, curve elliptic.Curve) *ecdsa.PrivateKey {
	tb.Helper()
	testECDSAKeysMu.Lock()
	defer testECDSAKeysMu.Unlock()
	name := curve.Params().Name
	if k, ok := testECDSAKeys[name]; ok {
		return k
	}
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		tb.Fatalf("Failed to generate %s key: %v", name, err)
	}
	testECDSAKeys[name] = k
	return k
}

// testEd25519Key returns the cached Ed25519 key pair, generated on first use.
func testEd25519Key(tb testing.TB) (*ed25519.PrivateKey, ed25519.PublicKey) {
	tb.Helper()
	testEd25519Mu.Lock()
	defer testEd25519Mu.Unlock()
	if testEd25519Priv == nil {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			tb.Fatalf("Failed to generate Ed25519 key: %v", err)
		}
		testEd25519Priv = &priv
		testEd25519Pub = pub
	}
	return testEd25519Priv, testEd25519Pub
}

// asymKeyFor returns the signing key and its public counterpart for a method.
// testing.TB so benchmarks share the cached fixtures with the tests.
func asymKeyFor(tb testing.TB, method SigningMethod) (signKey, verKey any) {
	tb.Helper()
	switch method {
	case SigningMethodRS256, SigningMethodRS384, SigningMethodRS512,
		SigningMethodPS256, SigningMethodPS384, SigningMethodPS512:
		k := testRSAKey(tb, 2048)
		return k, &k.PublicKey
	case SigningMethodES256, SigningMethodES384, SigningMethodES512:
		var curve elliptic.Curve
		switch method {
		case SigningMethodES256:
			curve = elliptic.P256()
		case SigningMethodES384:
			curve = elliptic.P384()
		default:
			curve = elliptic.P521()
		}
		k := testECDSAKey(tb, curve)
		return k, &k.PublicKey
	case SigningMethodEdDSA:
		priv, pub := testEd25519Key(tb)
		return priv, &pub
	}
	tb.Fatalf("unhandled signing method %s", method)
	return nil, nil
}

// TestAsymmetricRoundTrip covers every registered asymmetric method in one table;
// the key dimension is signing key only vs. separate public verification key,
// each asserting a Create→Parse UserID round trip.
func TestAsymmetricRoundTrip(t *testing.T) {
	methods := []SigningMethod{
		SigningMethodRS256, SigningMethodRS384, SigningMethodRS512,
		SigningMethodPS256, SigningMethodPS384, SigningMethodPS512,
		SigningMethodES256, SigningMethodES384, SigningMethodES512,
		SigningMethodEdDSA,
	}
	keyCfgs := []struct {
		name         string
		separate_ver bool
	}{
		{"signing key only", false},
		{"separate verification key", true},
	}

	for _, method := range methods {
		for _, keyCfg := range keyCfgs {
			t.Run(fmt.Sprintf("%s/%s", method, keyCfg.name), func(t *testing.T) {
				signKey, verKey := asymKeyFor(t, method)
				if !keyCfg.separate_ver {
					verKey = nil
				}

				cfg := DefaultConfig()
				cfg.SigningKey = signKey
				cfg.VerificationKey = verKey
				cfg.SigningMethod = method

				processor, err := New(cfg)
				if err != nil {
					t.Fatalf("Failed to create processor: %v", err)
				}
				defer func() { _ = processor.Close() }() // best-effort cleanup

				claims := Claims{UserID: "asym-user", Username: "test", Role: "admin"}
				token, err := processor.Create(&claims)
				if err != nil {
					t.Fatalf("Create() error = %v", err)
				}

				validated, err := processor.Parse(token)
				if err != nil {
					t.Fatalf("Parse() error = %v", err)
				}
				if validated.UserID != claims.UserID {
					t.Errorf("UserID = %q, want %q", validated.UserID, claims.UserID)
				}
			})
		}
	}
}

// TestRSAKeySizeRoundTrip covers the accepted RSA key sizes on the round-trip path,
// using the fixed testdata keys so keygen is not on the critical path.
// The 8192-bit row guards the verify-side counterpart of the signature-reserve fix:
// keys above 4096 bits produce signatures longer than the old fixed 512-byte decode buffer,
// so Parse rejected every token Create could sign;
// it runs both RSA families (PKCS#1 v1.5 and PSS), which duplicate the Verify decode logic.
func TestRSAKeySizeRoundTrip(t *testing.T) {
	for _, bits := range []int{2048, 3072, 4096, 8192} {
		methods := []SigningMethod{SigningMethodRS256}
		if bits == 8192 {
			methods = append(methods, SigningMethodPS256)
		}
		for _, method := range methods {
			t.Run(fmt.Sprintf("%s/%d bits", method, bits), func(t *testing.T) {
				cfg := DefaultConfig()
				cfg.SigningKey = testRSAKey(t, bits)
				cfg.SigningMethod = method

				processor, err := New(cfg)
				if err != nil {
					t.Fatalf("Failed to create processor: %v", err)
				}
				defer func() { _ = processor.Close() }() // best-effort cleanup

				claims := Claims{UserID: "size-user", Username: "alice"}
				token, err := processor.Create(&claims)
				if err != nil {
					t.Fatalf("Create() error = %v", err)
				}

				parsed, err := processor.Parse(token)
				if err != nil {
					t.Fatalf("Token signed by an RSA-%d key must parse: err=%v", bits, err)
				}
				if parsed.UserID != claims.UserID {
					t.Fatalf("UserID = %q, want %q", parsed.UserID, claims.UserID)
				}
			})
		}
	}
}

func TestAsymmetricAlgorithmConfusion(t *testing.T) {
	rsaKey := testRSAKey(t, 2048)
	ecdsaKey := testECDSAKey(t, elliptic.P256())

	// Create token with RSA
	rsaCfg := DefaultConfig()
	rsaCfg.SigningKey = rsaKey
	rsaCfg.SigningMethod = SigningMethodRS256
	rsaProc, err := New(rsaCfg)
	if err != nil {
		t.Fatalf("Failed to create RSA processor: %v", err)
	}
	defer func() { _ = rsaProc.Close() }() // best-effort cleanup

	token, err := rsaProc.Create(&Claims{UserID: "confusion-user", Username: "test"})
	if err != nil {
		t.Fatalf("Failed to create token: %v", err)
	}

	// Try to validate with ECDSA processor (algorithm confusion attack)
	ecdsaCfg := DefaultConfig()
	ecdsaCfg.SigningKey = ecdsaKey
	ecdsaCfg.SigningMethod = SigningMethodES256
	ecdsaProc, err := New(ecdsaCfg)
	if err != nil {
		t.Fatalf("Failed to create ECDSA processor: %v", err)
	}
	defer func() { _ = ecdsaProc.Close() }() // best-effort cleanup

	if _, err := ecdsaProc.Parse(token); err == nil {
		t.Error("Should reject RSA-signed token with ECDSA processor (algorithm confusion)")
	}

	// Same token against an EdDSA processor: the alg header cannot be ignored.
	edCfg := DefaultConfig()
	edPriv, _ := testEd25519Key(t)
	edCfg.SigningKey = edPriv
	edCfg.SigningMethod = SigningMethodEdDSA
	edProc, err := New(edCfg)
	if err != nil {
		t.Fatalf("Failed to create EdDSA processor: %v", err)
	}
	defer func() { _ = edProc.Close() }() // best-effort cleanup

	if _, err := edProc.Parse(token); err == nil {
		t.Error("Should reject RSA-signed token with EdDSA processor (algorithm confusion)")
	}
}

// TestKeyFuncHeaderAlgFallback covers keyFunc's defensive Header lookup:
// when the cached fast-path Alg is empty, the header map is consulted,
// and a non-string or mismatched alg must yield ErrAlgorithmMismatch.
// keyFunc runs only on the asymmetric parse path, so an RSA processor is used.
func TestKeyFuncHeaderAlgFallback(t *testing.T) {
	rsaKey := testRSAKey(t, 2048)
	cfg := DefaultConfig()
	cfg.SigningKey = rsaKey
	cfg.SigningMethod = SigningMethodRS256
	processor, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create processor: %v", err)
	}
	defer func() { _ = processor.Close() }() // best-effort cleanup

	tests := []struct {
		name      string
		headerAlg any
		wantErr   error
	}{
		{"matching alg from header", "RS256", nil},
		{"mismatched alg from header", "RS512", ErrAlgorithmMismatch},
		{"non-string alg in header", 42, ErrAlgorithmMismatch},
		{"missing alg in header", nil, ErrAlgorithmMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core := &internal.Core{Header: map[string]any{"alg": tt.headerAlg}}
			key, err := processor.keyFunc(core)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("keyFunc err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("keyFunc err = %v", err)
			}
			if key != processor.verificationKey {
				t.Fatalf("keyFunc key = %T, want the configured verification key", key)
			}
		})
	}
}
