// Package jwt provides a thread-safe JWT (JSON Web Token) library for Go.
// It supports HMAC, RSA (PKCS#1 v1.5 and PSS), ECDSA, and EdDSA (Ed25519)
// signing algorithms, with built-in token blacklist, rate limiting,
// and clock injection for testing.
//
// The central type is [Processor], created via [New] with a [Config].
// Use [DefaultConfig] to obtain a configuration with sensible defaults,
// then set SecretKey (HMAC) or SigningKey (asymmetric) before calling [New].
//
// Basic usage:
//
//	cfg := jwt.DefaultConfig()
//	// Generate a unique random key per deployment (crypto/rand); the value
//	// below is a placeholder that satisfies the built-in strength checks.
//	cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
//	p, err := jwt.New(cfg)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer p.Close()
//
//	claims := &jwt.Claims{UserID: "user123", Username: "alice"}
//	token, err := p.Create(claims)
package jwt
