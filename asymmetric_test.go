package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cybergodev/jwt/internal"
)

// Asymmetric signing tests: RSA (RS### / PS###) and ECDSA (ES###) round trips
// through the Processor, key-validation rejections, cross-family algorithm
// confusion, and the keyFunc header fallback used on the asymmetric parse path.

// Shared test keys, parsed once per parameter from testdata/ and reused across
// tables. RSA fixtures are pre-generated (testdata/README.md): rsa.GenerateKey
// is probabilistic prime search and dominated these tests' runtime, especially
// at 8192 bits. Tests in this package run sequentially, but the guards keep
// that invariant explicit.
var (
	testRSAKeysMu sync.Mutex
	testRSAKeys   = map[int]*rsa.PrivateKey{}

	testECDSAKeysMu sync.Mutex
	testECDSAKeys   = map[string]*ecdsa.PrivateKey{}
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
	}
	tb.Fatalf("unhandled signing method %s", method)
	return nil, nil
}

// TestAsymmetricRoundTrip covers every registered asymmetric method in one
// table over key configuration (signing key only vs. separate public
// verification key), each asserting a Create→Parse UserID round trip.
func TestAsymmetricRoundTrip(t *testing.T) {
	methods := []SigningMethod{
		SigningMethodRS256, SigningMethodRS384, SigningMethodRS512,
		SigningMethodPS256, SigningMethodPS384, SigningMethodPS512,
		SigningMethodES256, SigningMethodES384, SigningMethodES512,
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

// TestRSAKeySizeRoundTrip covers the accepted RSA key sizes on the round-trip
// path, using the fixed testdata keys so keygen is not on the critical path.
// The 8192-bit row guards the verify-side counterpart of the
// signature-reserve fix: keys above 4096 bits produce signatures longer than
// the old fixed 512-byte decode buffer, so Parse rejected every token Create
// could sign; it runs both RSA families (PKCS#1 v1.5 and PSS), which duplicate
// the Verify decode logic.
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

func TestAsymmetricInvalidKeyType(t *testing.T) {
	tests := []struct {
		name   string
		method SigningMethod
		key    any
	}{
		{"nil RSA key", SigningMethodRS256, (*rsa.PrivateKey)(nil)},
		{"nil ECDSA key", SigningMethodES256, (*ecdsa.PrivateKey)(nil)},
		{"string key for RSA", SigningMethodRS256, "string-key"},
		{"string key for ECDSA", SigningMethodES256, "string-key"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.SigningKey = tt.key
			cfg.SigningMethod = tt.method
			_, err := New(cfg)
			if err == nil {
				t.Error("Expected error for wrong key type")
			}
		})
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
}

func TestAsymmetricVerificationKeyValidation(t *testing.T) {
	rsaKey := testRSAKey(t, 2048)
	ecdsaKey := testECDSAKey(t, elliptic.P256())
	ecdsaP384Key := testECDSAKey(t, elliptic.P384())

	tests := []struct {
		name    string
		method  SigningMethod
		signKey any
		verKey  any
	}{
		{"RSA wrong VerificationKey type", SigningMethodRS256, rsaKey, "string-key"},
		{"RSA nil typed VerificationKey", SigningMethodRS256, rsaKey, (*rsa.PublicKey)(nil)},
		{"ECDSA wrong VerificationKey type", SigningMethodES256, ecdsaKey, 12345},
		{"ECDSA nil typed VerificationKey", SigningMethodES256, ecdsaKey, (*ecdsa.PublicKey)(nil)},
		// Curve-method match mirrors the signing-key rule: without it, New
		// accepts the mismatch and every verification fails at request time.
		{"ECDSA curve-mismatched VerificationKey (P-384 for ES256)", SigningMethodES256, ecdsaKey, &ecdsaP384Key.PublicKey},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.SigningKey = tt.signKey
			cfg.VerificationKey = tt.verKey
			cfg.SigningMethod = tt.method
			_, err := New(cfg)
			if err == nil {
				t.Error("Expected error for invalid verification key")
			}
		})
	}
}

func TestECDSACurveMismatch(t *testing.T) {
	tests := []struct {
		name   string
		method SigningMethod
		curve  elliptic.Curve
	}{
		{"ES256 with P-384 key", SigningMethodES256, elliptic.P384()},
		{"ES256 with P-521 key", SigningMethodES256, elliptic.P521()},
		{"ES384 with P-256 key", SigningMethodES384, elliptic.P256()},
		{"ES384 with P-521 key", SigningMethodES384, elliptic.P521()},
		{"ES512 with P-256 key", SigningMethodES512, elliptic.P256()},
		{"ES512 with P-384 key", SigningMethodES512, elliptic.P384()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			privateKey, err := ecdsa.GenerateKey(tt.curve, rand.Reader)
			if err != nil {
				t.Fatalf("Failed to generate ECDSA key: %v", err)
			}

			cfg := DefaultConfig()
			cfg.SigningKey = privateKey
			cfg.SigningMethod = tt.method

			_, err = New(cfg)
			if err == nil {
				t.Fatal("Expected error for curve mismatch")
			}
		})
	}
}

// TestKeyFuncHeaderAlgFallback covers keyFunc's defensive Header lookup: when
// the cached fast-path Alg is empty, the header map is consulted, and a
// non-string or mismatched alg must yield ErrAlgorithmMismatch. keyFunc runs
// only on the asymmetric parse path, so an RSA processor is used.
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

// TestCritHeaderRejectedAsymmetric pins the crit policy on the generic
// (non-HMAC) parse path: ParseWithClaims applies the same RFC 7515 §4.1.11
// rejection as the HMAC path, before any signature work. The crit-bearing
// token's signature is valid, so the rejection is attributable to the crit
// header alone; a crit-free control token verifies.
func TestCritHeaderRejectedAsymmetric(t *testing.T) {
	key := testRSAKey(t, 2048)
	cfg := DefaultConfig()
	cfg.SigningKey = key
	cfg.SigningMethod = SigningMethodRS256
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }() // best-effort cleanup

	sign := func(t *testing.T, headerJSON, payloadJSON string) string {
		t.Helper()
		b64 := base64.RawURLEncoding.EncodeToString
		header := b64([]byte(headerJSON))
		signing := header + "." + b64([]byte(payloadJSON))
		digest := sha256.Sum256([]byte(signing))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatalf("rsa.SignPKCS1v15: %v", err)
		}
		return signing + "." + b64(sig)
	}

	const payload = `{"user_id":"u1","iss":"jwt-service","exp":9999999999}`

	critToken := sign(t, `{"alg":"RS256","typ":"JWT","crit":["b64"]}`, payload)
	if _, err := p.Parse(critToken); !errors.Is(err, ErrCritHeaderUnsupported) || !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Parse(RS256 crit token) err = %v, want ErrCritHeaderUnsupported (under ErrInvalidToken)", err)
	}
	if err := p.ParseUnverified(critToken, &Claims{}); !errors.Is(err, ErrCritHeaderUnsupported) {
		t.Errorf("ParseUnverified(RS256 crit token) err = %v, want ErrCritHeaderUnsupported", err)
	}

	control := sign(t, `{"alg":"RS256","typ":"JWT"}`, payload)
	if _, err := p.Parse(control); err != nil {
		t.Errorf("Parse(RS256 no-crit control) err = %v, want nil", err)
	}
}
