package jwt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
	"reflect"
	"time"

	"github.com/cybergodev/jwt/internal"
)

// Config sanity bounds. Validate rejects values beyond them up front as a fail-fast UX guard;
// RateLimiter.AllowN additionally guards its refill arithmetic against overflow,
// so exceeding maxRateLimitRate is a UX concern rather than a safety one (direct NewRateLimiter users are covered by the AllowN guard alone).
const (
	maxRateLimitRate   = 1_000_000
	maxRateLimitWindow = 30 * 24 * time.Hour
	// maxClockSkew bounds the exp/nbf leeway:
	// a leeway beyond this would effectively disable expiration checking for tokens expiring within it.
	maxClockSkew = time.Hour
)

// Config is the unified configuration for JWT Processor.
// Use DefaultConfig() to get a configuration with sensible defaults.
//
// The optional interface fields (Clock, RateLimiter,
// Blacklist.Store) must not be set to typed-nil pointers (e.g. (*FixedClock)(nil)):
// the interface value compares non-nil,
// so configuration passes and the first method call panics inside the nil implementation —
// user-supplied code, outside this library's panic-protection contract.
// Use an untyped nil to leave a field unset.
type Config struct {
	// SecretKey is the HMAC signing key;
	// minimum 32/48/64 bytes for HS256/HS384/HS512 (RFC 7518 §3.2 sizes the key at the hash output).
	SecretKey string
	// SecretKeyBytes is the HMAC signing key as bytes —
	// same length and entropy requirements as SecretKey. When set it is the sole key source:
	// Validate rejects configurations that set both fields.
	// Prefer it when the key is available as bytes —
	// the Processor copies the key at New and zeroes its copy on Close,
	// and the caller can zero the original slice right afterwards,
	// which a string-based key never allows.
	SecretKeyBytes []byte
	// SigningKey is the private key for asymmetric methods: *rsa.PrivateKey, *ecdsa.PrivateKey, or *ed25519.PrivateKey.
	SigningKey any
	// VerificationKey optionally supplies the public key used for verification
	// (*rsa.PublicKey, *ecdsa.PublicKey, or *ed25519.PublicKey).
	// When nil, SigningKey is used for both signing and verification.
	// It applies to tokens WITHOUT a kid header; for kid-keyed selection see VerificationKeys.
	VerificationKey any
	// VerificationKeys optionally supplies additional verification keys keyed by the token's kid
	// (key ID) header parameter: a token carrying kid "k1" is verified with VerificationKeys["k1"],
	// while a token without a kid continues to verify against VerificationKey (or SigningKey).
	// Asymmetric methods only — an HMAC processor rejects the field (its parse path is key-pinned).
	// Every value is validated like VerificationKey at New (type and shape for the configured method).
	// Use case: verification-side key rotation — during a rotation window the processor accepts
	// tokens signed under both the old and the new key. Tokens issued by this processor carry no
	// kid (their headers are fixed), so it never selects from this map for its own tokens.
	// A kid naming no entry is rejected with ErrUnknownKeyID. An empty-string kid key is rejected
	// at New (the empty kid means "no kid" and always routes to VerificationKey).
	VerificationKeys map[string]any `yaml:"-" json:"-"`
	// SigningMethod selects the signing algorithm;
	// it must be one of the SigningMethod constants (HS256 through EdDSA).
	// Fields not applicable to the chosen method are silently ignored:
	// SecretKey applies only to HMAC methods, SigningKey/VerificationKey only to asymmetric ones.
	SigningMethod SigningMethod

	// AccessTokenTTL is the lifetime of access tokens issued by Create.
	AccessTokenTTL time.Duration `yaml:"access_token_ttl" json:"access_token_ttl"`
	// RefreshTokenTTL is the lifetime of refresh tokens issued by CreateRefresh.
	// Must be greater than AccessTokenTTL.
	RefreshTokenTTL time.Duration `yaml:"refresh_token_ttl" json:"refresh_token_ttl"`
	// Issuer is written to the token's iss claim and checked during validation.
	// An empty value is replaced by the default ("jwt-service") before validation,
	// so issuer checking cannot be disabled through Config.
	Issuer string `yaml:"issuer" json:"issuer"`
	// ExpectedAudience, when non-empty,
	// rejects tokens whose aud claim does not contain this value during validation.
	// Token creation never stamps aud automatically (unlike Issuer, which is defaulted):
	// set RegisteredClaims.Audience explicitly on the claims you pass to Create / CreateRefresh,
	// or the processor's own tokens fail validation with ErrTokenInvalidAudience.
	ExpectedAudience string `yaml:"expected_audience" json:"expected_audience"`
	// ExpectedSubject, when non-empty, rejects tokens whose sub claim is not exactly this value
	// (case-sensitive) during validation with ErrTokenInvalidSubject, mirroring the issuer rule.
	// Every verification path applies it, including Revoke/IsRevoked (same as the issuer check).
	// Token creation never stamps sub: set RegisteredClaims.Subject explicitly on the claims
	// you pass to Create / CreateRefresh, or the processor's own tokens fail validation.
	// Empty by default (no sub check).
	ExpectedSubject string `yaml:"expected_subject" json:"expected_subject"`
	// RejectFutureIat, when true, rejects tokens whose iat (issued-at) claim lies in the future
	// beyond ClockSkew during validation with ErrTokenInvalidIssuedAt (RFC 8725 §3.6 —
	// an absurd timestamp indicates a misconfigured or hostile issuer).
	// Tokens with no iat are unaffected (RequireExpiration still governs exp);
	// Revoke/IsRevoked never check timestamp claims, so a future-iat token can still be revoked.
	// Default: false (opt-in) — enabling it changes acceptance for foreign tokens that carry a
	// future-dated iat; tokens issued by this library always carry a current iat.
	RejectFutureIat bool `yaml:"reject_future_iat" json:"reject_future_iat"`
	// RequireExpiration, when true,
	// rejects tokens that lack an exp claim during validation (Parse/ParseInto/Refresh/RefreshInto) with ErrExpirationRequired:
	// without exp such a token never expires (RFC 7519 makes exp optional).
	// Tokens issued by this processor always carry exp,
	// so this primarily governs tokens from other issuers. Default: true.
	RequireExpiration bool `yaml:"require_expiration" json:"require_expiration"`
	// RequireJTI, when true,
	// rejects tokens that lack a jti claim during validation (Parse/ParseInto/Refresh/RefreshInto) with ErrTokenMissingID:
	// without jti a token bypasses every revocation check and can never be revoked.
	// Tokens issued by this processor always carry a generated jti;
	// deployments that rely on revocation (RotateRefreshTokens, Revoke) should keep this enabled.
	// Revoke rejects jti-less tokens regardless of this flag.
	// Gate precedence note: this check runs before the exp/nbf evaluations, so a token that is
	// both expired and jti-less reports ErrTokenMissingID rather than ErrTokenExpired.
	// Default: true.
	RequireJTI bool `yaml:"require_jti" json:"require_jti"`
	// RejectRefreshAsAccess, when true,
	// makes Parse and ParseInto reject tokens whose token_type is "refresh",
	// mirroring Refresh's rejection of access tokens. Without it,
	// a long-lived refresh token (RefreshTokenTTL,
	// default 7d) passes Parse for its full lifetime and can serve as an access credential.
	// Refresh and RefreshInto are never affected. Default: true.
	RejectRefreshAsAccess bool `yaml:"reject_refresh_as_access" json:"reject_refresh_as_access"`
	// RejectTypMismatch, when true, makes Parse, ParseInto, Refresh,
	// and RefreshInto reject tokens whose typ header parameter is present but not exactly "JWT" (RFC 8725 §3.11 type-confusion guard).
	// A non-string or empty typ counts as present; only a genuinely absent typ is accepted —
	// many external issuers omit it, and tokens created by this library always carry typ:"JWT".
	// Revoke, IsRevoked, and ParseUnverified are never affected. Default: true.
	RejectTypMismatch bool `yaml:"reject_typ_mismatch" json:"reject_typ_mismatch"`
	// StrictTokenTypes, when true, requires exact token_type values on the validation paths:
	// Parse and ParseInto accept only tokens whose token_type is exactly "access",
	// Refresh and RefreshInto only exactly "refresh" (ErrTokenTypeMismatch otherwise).
	// Without it (the default), routing is exact-match on the two known values only:
	// Parse rejects exactly "refresh" (see RejectRefreshAsAccess), Refresh rejects exactly
	// "access", and tokens with NO token_type or an unknown value are accepted everywhere —
	// that leniency exists for legacy tokens issued before the field was introduced.
	// Deployments that only consume tokens from this library (which always stamps
	// token_type) can enable this for RFC 8725 §3.5-grade confusion resistance.
	// Revoke, IsRevoked, and ParseUnverified are never affected. Default: false.
	StrictTokenTypes bool `yaml:"strict_token_types" json:"strict_token_types"`
	// RotateRefreshTokens, when true, gives refresh tokens one-time-use semantics:
	// Refresh and RefreshInto revoke the supplied refresh token (by its jti) before minting the new access token,
	// so an accepted refresh token cannot be replayed after the fact.
	//
	// The rate-limit gate runs BEFORE the revocation: a refresh rejected for rate-limit
	// reasons leaves the old token intact (it is not consumed for a self-inflicted rejection).
	// Revocation runs before minting (fail-closed): if minting subsequently fails,
	// the old token is already revoked and the subject must re-authenticate.
	// A refresh token without a jti is rejected with ErrTokenMissingID.
	// The revocation entry TTL is capped at 30 days,
	// so a refresh token with a longer remaining validity becomes acceptable again once the entry expires (see ErrBlacklistTTLCapped);
	// rotation itself still succeeds.
	// Two concurrent Refresh calls can both pass validation before either revocation lands —
	// a strict single-use guarantee requires an atomic check-and-add in a custom BlacklistStore.
	//
	// Default: false — the old refresh token remains valid until it expires or is explicitly revoked.
	RotateRefreshTokens bool `yaml:"rotate_refresh_tokens" json:"rotate_refresh_tokens"`
	// ClockSkew is the leeway applied to exp and nbf during validation,
	// to tolerate clock drift between the token issuer and this validator.
	// A token is accepted up to ClockSkew after its exp, and from ClockSkew before its nbf.
	// Zero (the default) applies no leeway;
	// Validate rejects negative values and values above maxClockSkew (one hour) —
	// a leeway that large would effectively disable expiration checking.
	ClockSkew time.Duration `yaml:"clock_skew" json:"clock_skew"`

	// Blacklist configuration (embedded)
	Blacklist BlacklistConfig `yaml:"blacklist" json:"blacklist"`

	// EnableRateLimit enables per-subject rate limiting on token creation.
	// When false (the default), RateLimitRate and RateLimitWindow are ignored. Note:
	// an explicitly provided RateLimiter always takes effect regardless of this flag —
	// supplying one is treated as explicit intent.
	EnableRateLimit bool `yaml:"enable_rate_limit" json:"enable_rate_limit"`
	// RateLimitRate is the maximum number of tokens allowed per subject per window.
	RateLimitRate int `yaml:"rate_limit_rate" json:"rate_limit_rate"`
	// RateLimitWindow is the duration over which RateLimitRate is measured.
	RateLimitWindow time.Duration `yaml:"rate_limit_window" json:"rate_limit_window"`
	// RateLimiter optionally supplies a custom rate limiter. When nil and EnableRateLimit is true,
	// a built-in limiter is built from the fields above.
	// Config.Clock applies only to that built-in limiter;
	// a custom RateLimiter owns its own time source. Ownership note:
	// Processor.Close closes this limiter;
	// do not share one limiter instance across processors that may outlive each other —
	// after one processor closes it,
	// Allow returns false and the others' token creation fails with ErrRateLimitExceeded.
	RateLimiter RateLimitProvider `yaml:"-" json:"-"`
	// EnableGlobalRateLimit adds a processor-wide token bucket over ALL token operations (Create/CreateRefresh/Refresh) on top of the per-subject limit,
	// backstopping the subject-keyed limiter against subjects rotating faster than keys can be tracked.
	// The global limiter is always built-in —
	// an injected RateLimiter keeps owning only the subject dimension —
	// and is scoped to this process; multi-instance deployments need an edge limit of their own.
	// Zero GlobalRateLimitRate defaults to 10x the effective subject rate capped at the maxRateLimitRate bound (a backstop,
	// not the primary constraint);
	// zero GlobalRateLimitWindow defaults to the effective subject window.
	EnableGlobalRateLimit bool `yaml:"enable_global_rate_limit" json:"enable_global_rate_limit"`
	// GlobalRateLimitRate is the maximum number of token operations allowed per GlobalRateLimitWindow across all subjects (see EnableGlobalRateLimit).
	GlobalRateLimitRate int `yaml:"global_rate_limit_rate" json:"global_rate_limit_rate"`
	// GlobalRateLimitWindow is the duration over which GlobalRateLimitRate is measured.
	GlobalRateLimitWindow time.Duration `yaml:"global_rate_limit_window" json:"global_rate_limit_window"`

	// Clock provider for time operations (optional, defaults to SystemClock)
	Clock ClockProvider `yaml:"-" json:"-"`
}

// typedNilPointer reports whether v is an interface value holding a nil pointer (the typed-nil trap the Config doc warns about).
// An untyped nil or a non-pointer implementation reports false — both are legitimate values.
// Called only from Config.Validate (once per processor construction).
func typedNilPointer(v any) bool {
	if v == nil {
		return false
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

// DefaultConfig returns a Config with sensible defaults.
// The caller must set SecretKey (for HMAC) or SigningKey (for asymmetric) before use.
//
// Security posture: the hardening flags (RequireExpiration, RequireJTI, RejectRefreshAsAccess,
// RejectTypMismatch) default to true. Every token this library mints carries exp, jti, token_type,
// and typ:"JWT",
// so a deployment that both issues and validates with this library sees no behavior change;
// the flags govern foreign tokens.
// Set a flag to false to restore the historical acceptance behavior for foreign tokens of that shape.
// New fills defaults only for zero-valued non-bool fields — bools keep whatever the caller set,
// so build on DefaultConfig to get the hardened posture.
// See docs/BEST_PRACTICES.md for the hardening-defaults migration notes.
func DefaultConfig() Config {
	return Config{
		AccessTokenTTL:        15 * time.Minute,
		RefreshTokenTTL:       7 * 24 * time.Hour,
		Issuer:                "jwt-service",
		SigningMethod:         SigningMethodHS256,
		RequireExpiration:     true,
		RequireJTI:            true,
		RejectRefreshAsAccess: true,
		RejectTypMismatch:     true,
		Blacklist:             DefaultBlacklistConfig(),
		RateLimitRate:         100,
		RateLimitWindow:       time.Minute,
	}
}

// normalizeConfig fills in default values for zero fields.
// This allows users to provide minimal configuration while still getting sensible defaults.
// Bools are deliberately not normalized (false is a meaningful explicit value):
// the hardening flags come from DefaultConfig, not from here.
func normalizeConfig(c Config) Config {
	defaults := DefaultConfig()

	if c.AccessTokenTTL == 0 {
		c.AccessTokenTTL = defaults.AccessTokenTTL
	}
	if c.RefreshTokenTTL == 0 {
		c.RefreshTokenTTL = defaults.RefreshTokenTTL
	}
	if c.Issuer == "" {
		c.Issuer = defaults.Issuer
	}
	if c.SigningMethod == "" {
		c.SigningMethod = defaults.SigningMethod
	}
	if c.RateLimitRate == 0 && c.EnableRateLimit {
		c.RateLimitRate = defaults.RateLimitRate
	}
	if c.RateLimitWindow == 0 && c.EnableRateLimit {
		c.RateLimitWindow = defaults.RateLimitWindow
	}
	if c.EnableGlobalRateLimit {
		if c.GlobalRateLimitRate == 0 {
			// 10x the effective subject rate keeps the global cap a backstop rather than the primary constraint.
			// Capped at maxRateLimitRate:
			// a subject rate near the bound would otherwise derive a default that fails Validate,
			// rejecting inputs that are themselves valid.
			base := c.RateLimitRate
			if base == 0 {
				base = defaults.RateLimitRate
			}
			c.GlobalRateLimitRate = min(base*10, maxRateLimitRate)
		}
		if c.GlobalRateLimitWindow == 0 {
			c.GlobalRateLimitWindow = c.RateLimitWindow
			if c.GlobalRateLimitWindow == 0 {
				c.GlobalRateLimitWindow = defaults.RateLimitWindow
			}
		}
	}
	// Blacklist: apply per-field defaults when using built-in store
	if c.Blacklist.Store == nil {
		if c.Blacklist.MaxSize == 0 {
			c.Blacklist.MaxSize = defaults.Blacklist.MaxSize
		}
		if c.Blacklist.CleanupInterval == 0 {
			c.Blacklist.CleanupInterval = defaults.Blacklist.CleanupInterval
		}
		// Auto-cleanup is always on for the built-in store (createManager passes true)
		// to prevent unbounded memory growth; a custom BlacklistStore owns its own expiry handling.
	}

	return c
}

// Validate validates the configuration.
//
// Note: New fills in defaults for zero-valued optional fields before validating,
// so a Config that fails when Validate is called directly may still be accepted by New.
// Start from DefaultConfig to match New's behavior.
//
// Returns errors:
//   - [ErrInvalidConfig]: nil config, a typed-nil Clock / RateLimiter / Blacklist.Store pointer,
//     a zero-time FixedClock, invalid TTL values, invalid blacklist config,
//     VerificationKeys misuse (empty kid, HMAC method, or an invalid key value)
//   - [ErrInvalidSecretKey]: missing key, key too short, weak key, wrong key type,
//     or ECDSA curve mismatch
//   - [ErrInvalidSigningMethod]: unrecognized signing method
func (c *Config) Validate() error {
	if c == nil {
		return ErrInvalidConfig
	}

	// Typed-nil interface guards: a nil *T boxed into an interface field (Config.Clock,
	// Config.RateLimiter, Config.Blacklist.Store) compares non-nil,
	// so construction would pass and the first method call would panic inside the nil implementation —
	// user code, beyond this library's panic-protection contract.
	// Fail fast here instead (the Config doc already warns;
	// this makes the mistake loud at construction time).
	if typedNilPointer(c.Clock) || typedNilPointer(c.RateLimiter) || typedNilPointer(c.Blacklist.Store) {
		return fmt.Errorf("%w: Clock / RateLimiter / Blacklist.Store must not be set to typed-nil pointers", ErrInvalidConfig)
	}

	// Zero-time clock guard: a clock whose Now() returns the zero time — FixedClock{} (T unset,
	// in value, pointer, or embedded-wrapper form) or a custom provider with the same defect —
	// would otherwise construct silently, then fail every Create ("numeric date out of
	// representable range") while the exp check compares against year 1 and lets expired
	// tokens pass. One probe call at construction covers every shape a type assertion would miss.
	if c.Clock != nil && c.Clock.Now().IsZero() {
		return fmt.Errorf("%w: Clock.Now() must not return the zero time (e.g. a FixedClock with T unset)", ErrInvalidConfig)
	}

	// Reject an unrecognized signing method before anything else:
	// validateSigningKey's branches match neither family for an unknown method and would silently pass,
	// letting downstream errors (TTL, blacklist, ...) mask the actual problem.
	if !c.SigningMethod.isValid() {
		return ErrInvalidSigningMethod
	}

	// Validate signing key based on method type
	if err := c.validateSigningKey(); err != nil {
		return err
	}

	if c.AccessTokenTTL <= 0 || c.RefreshTokenTTL <= 0 {
		return fmt.Errorf("%w: TTL must be positive", ErrInvalidConfig)
	}

	if c.AccessTokenTTL >= c.RefreshTokenTTL {
		return fmt.Errorf("%w: access token TTL must be less than refresh token TTL", ErrInvalidConfig)
	}

	if c.ClockSkew < 0 {
		return fmt.Errorf("%w: clock skew must not be negative", ErrInvalidConfig)
	}
	if c.ClockSkew > maxClockSkew {
		return fmt.Errorf("%w: clock skew must not exceed %s", ErrInvalidConfig, maxClockSkew)
	}

	// Rate limiting: reject absurd parameters up front.
	// AllowN additionally guards its refill arithmetic against overflow,
	// so these bounds exist to fail fast on misconfiguration rather than to guarantee the math.
	if c.EnableRateLimit {
		if c.RateLimitRate < 0 || c.RateLimitWindow < 0 {
			return fmt.Errorf("%w: rate limit parameters must not be negative", ErrInvalidConfig)
		}
		if c.RateLimitRate > maxRateLimitRate {
			return fmt.Errorf("%w: RateLimitRate must not exceed %d", ErrInvalidConfig, maxRateLimitRate)
		}
		if c.RateLimitWindow > maxRateLimitWindow {
			return fmt.Errorf("%w: RateLimitWindow must not exceed %s", ErrInvalidConfig, maxRateLimitWindow)
		}
	}
	if c.EnableGlobalRateLimit {
		if c.GlobalRateLimitRate < 0 || c.GlobalRateLimitWindow < 0 {
			return fmt.Errorf("%w: global rate limit parameters must not be negative", ErrInvalidConfig)
		}
		if c.GlobalRateLimitRate > maxRateLimitRate {
			return fmt.Errorf("%w: GlobalRateLimitRate must not exceed %d", ErrInvalidConfig, maxRateLimitRate)
		}
		if c.GlobalRateLimitWindow > maxRateLimitWindow {
			return fmt.Errorf("%w: GlobalRateLimitWindow must not exceed %s", ErrInvalidConfig, maxRateLimitWindow)
		}
	}

	// Validate blacklist configuration
	if err := c.Blacklist.validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	return nil
}

// hmacMinKeyLength returns the minimum HMAC secret length for the method per RFC 7518 §3.2,
// which requires the key to be at least as long as the hash output: HS256 32 bytes,
// HS384 48 bytes, HS512 64 bytes.
func hmacMinKeyLength(method SigningMethod) int {
	switch method {
	case SigningMethodHS384:
		return 48
	case SigningMethodHS512:
		return 64
	default:
		return 32
	}
}

// validateSigningKey validates the signing key based on the signing method. Precondition:
// Validate has already confirmed the method is recognized,
// so exactly one of the two branches below matches.
func (c *Config) validateSigningKey() error {
	switch {
	case c.SigningMethod.isHMAC():
		// Exactly one key source: SecretKey (string) or SecretKeyBytes.
		// A dual-set config is rejected rather than silently preferring one,
		// which could mask a stale or wrong key.
		if len(c.SecretKey) > 0 && c.SecretKeyBytes != nil {
			return fmt.Errorf("%w: set exactly one of SecretKey / SecretKeyBytes", ErrInvalidConfig)
		}
		key := c.SecretKeyBytes
		keyLen := len(key)
		if key == nil {
			keyLen = len(c.SecretKey)
		}
		// HMAC keys are sized per RFC 7518 §3.2 (hash output).
		minLen := hmacMinKeyLength(c.SigningMethod)
		if keyLen < minLen {
			return fmt.Errorf("%w: minimum %d bytes required for %s, got %d", ErrInvalidSecretKey, minLen, c.SigningMethod, keyLen)
		}
		if key == nil {
			key = []byte(c.SecretKey)
		}
		if internal.IsWeakKey(key) {
			return fmt.Errorf("%w: key must have sufficient entropy and complexity", ErrInvalidSecretKey)
		}
		// kid-keyed verification cannot work for HMAC (its parse path is pinned to the single
		// secret key), so reject the field outright instead of silently ignoring it.
		if len(c.VerificationKeys) > 0 {
			return fmt.Errorf("%w: VerificationKeys applies only to asymmetric signing methods", ErrInvalidConfig)
		}
	case c.SigningMethod.isAsymmetric():
		// Asymmetric methods use shared validation
		if err := validateAsymmetricSigningKey(c.SigningMethod, c.SigningKey); err != nil {
			return err
		}
		if err := validateVerificationKey(c.SigningMethod, c.VerificationKey); err != nil {
			return err
		}
		// kid-keyed verification: asymmetric only (HMAC's parse path is pinned to the single
		// secret key and cannot route by kid), each entry validated like VerificationKey.
		if len(c.VerificationKeys) > 0 {
			for kid, key := range c.VerificationKeys {
				if kid == "" {
					return fmt.Errorf("%w: VerificationKeys must not contain an empty-string kid (the empty kid routes to VerificationKey)", ErrInvalidConfig)
				}
				if err := validateVerificationKey(c.SigningMethod, key); err != nil {
					return fmt.Errorf("VerificationKeys[%q]: %w", kid, err)
				}
			}
		}
	}
	return nil
}

// checkRSAKeyShape validates the RSA key invariants shared by the signing-key and verification-key validators:
// non-nil pointer, non-nil modulus, and the 2048-bit minimum.
// what names the key's role in error messages ("key" for the signing key,
// "VerificationKey" for the optional verification key),
// reproducing both paths' existing error texts.
func checkRSAKeyShape(k *rsa.PublicKey, what string) error {
	if k == nil {
		return fmt.Errorf("%w: RSA %s cannot be nil", ErrInvalidSecretKey, what)
	}
	if k.N == nil {
		// A type-correct but empty key (nil modulus) would panic in BitLen().
		return fmt.Errorf("%w: RSA %s has nil modulus", ErrInvalidSecretKey, what)
	}
	if k.N.BitLen() < 2048 {
		return fmt.Errorf("%w: RSA %s must be at least 2048 bits, got %d", ErrInvalidSecretKey, what, k.N.BitLen())
	}
	return nil
}

// validateAsymmetricSigningKey validates asymmetric signing keys (RSA/ECDSA).
// This is shared between Config and AsymmetricConfig validation.
func validateAsymmetricSigningKey(method SigningMethod, key any) error {
	if key == nil {
		return fmt.Errorf("%w: SigningKey is required for %s method", ErrInvalidSecretKey, method)
	}
	switch method {
	case SigningMethodRS256, SigningMethodRS384, SigningMethodRS512,
		SigningMethodPS256, SigningMethodPS384, SigningMethodPS512:
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("%w: RSA method requires *rsa.PrivateKey, got %T", ErrInvalidSecretKey, key)
		}
		if rsaKey == nil {
			// Typed-nil private key:
			// the shape check would dereference it for the embedded public part.
			return fmt.Errorf("%w: RSA key cannot be nil", ErrInvalidSecretKey)
		}
		if err := checkRSAKeyShape(&rsaKey.PublicKey, "key"); err != nil {
			return err
		}
	case SigningMethodES256, SigningMethodES384, SigningMethodES512:
		ecdsaKey, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return fmt.Errorf("%w: ECDSA method requires *ecdsa.PrivateKey, got %T", ErrInvalidSecretKey, key)
		}
		if ecdsaKey == nil {
			return fmt.Errorf("%w: ECDSA key cannot be nil", ErrInvalidSecretKey)
		}
		if err := validateECDSACurve(method, ecdsaKey.Curve); err != nil {
			return err
		}
	case SigningMethodEdDSA:
		ed25519Key, ok := key.(*ed25519.PrivateKey)
		if !ok {
			return fmt.Errorf("%w: EdDSA method requires *ed25519.PrivateKey, got %T", ErrInvalidSecretKey, key)
		}
		if ed25519Key == nil {
			return fmt.Errorf("%w: EdDSA key cannot be nil", ErrInvalidSecretKey)
		}
		// ed25519.PrivateKey is a []byte alias, so a wrong-length value passes the type check;
		// stdlib Sign panics on it, so the length is verified here.
		if len(*ed25519Key) != ed25519.PrivateKeySize {
			return fmt.Errorf("%w: EdDSA private key must be %d bytes, got %d", ErrInvalidSecretKey, ed25519.PrivateKeySize, len(*ed25519Key))
		}
	}
	return nil
}

// validateECDSACurve checks that the key's curve matches the expected curve for the signing method.
func validateECDSACurve(method SigningMethod, curve elliptic.Curve) error {
	if curve == nil {
		// A type-correct but empty key (nil curve) would panic in Params().
		return fmt.Errorf("%w: ECDSA curve cannot be nil", ErrInvalidSecretKey)
	}
	var expected elliptic.Curve
	switch method {
	case SigningMethodES256:
		expected = elliptic.P256()
	case SigningMethodES384:
		expected = elliptic.P384()
	case SigningMethodES512:
		expected = elliptic.P521()
	default:
		return nil
	}
	if curve != expected {
		return fmt.Errorf("%w: %s requires %s curve, got %s",
			ErrInvalidSecretKey, method, expected.Params().Name, curve.Params().Name)
	}
	return nil
}

// validateVerificationKey validates the optional verification key for asymmetric methods.
// When nil, the SigningKey is used for both signing and verification.
func validateVerificationKey(method SigningMethod, key any) error {
	if key == nil {
		return nil
	}
	switch method {
	case SigningMethodRS256, SigningMethodRS384, SigningMethodRS512,
		SigningMethodPS256, SigningMethodPS384, SigningMethodPS512:
		rsaKey, ok := key.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: VerificationKey must be *rsa.PublicKey for RSA, got %T", ErrInvalidSecretKey, key)
		}
		if err := checkRSAKeyShape(rsaKey, "VerificationKey"); err != nil {
			return err
		}
	case SigningMethodES256, SigningMethodES384, SigningMethodES512:
		ecdsaKey, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: VerificationKey must be *ecdsa.PublicKey for ECDSA, got %T", ErrInvalidSecretKey, key)
		}
		if ecdsaKey == nil {
			return fmt.Errorf("%w: ECDSA VerificationKey cannot be nil", ErrInvalidSecretKey)
		}
		if ecdsaKey.Curve == nil {
			return fmt.Errorf("%w: ECDSA VerificationKey has nil curve", ErrInvalidSecretKey)
		}
		// Curve-method match mirrors the signing-key rule (validateECDSACurve): without it,
		// an ES256 processor with a P-384 verification key passes New and fails every signature verification at request time.
		if err := validateECDSACurve(method, ecdsaKey.Curve); err != nil {
			return fmt.Errorf("verification key: %w", err)
		}
	case SigningMethodEdDSA:
		ed25519Key, ok := key.(*ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("%w: VerificationKey must be *ed25519.PublicKey for EdDSA, got %T", ErrInvalidSecretKey, key)
		}
		if ed25519Key == nil {
			return fmt.Errorf("%w: EdDSA VerificationKey cannot be nil", ErrInvalidSecretKey)
		}
		if len(*ed25519Key) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: EdDSA public key must be %d bytes, got %d", ErrInvalidSecretKey, ed25519.PublicKeySize, len(*ed25519Key))
		}
	}
	return nil
}
