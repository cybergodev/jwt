package jwt

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cybergodev/jwt/internal"
)

// Processor handles JWT token creation, validation, refresh, and revocation.
// It is the central type in the library, created via New() with a Config.
// All methods are goroutine-safe. Call Close() when done to zero the secret key
// and release pooled resources.
// Methods are nil-receiver safe: calling any of them on a nil *Processor
// reports ErrProcessorClosed (IsClosed reports true) rather than panicking;
// BlacklistStats, which returns no error, reports the zero value instead.
// A Processor constructed as a zero value (bypassing New) reports
// ErrProcessorNotInitialized from every operation rather than panicking.
type Processor struct {
	secretKey             []byte // For HMAC algorithms
	asymmetricKey         any    // For RSA/ECDSA algorithms (private key)
	verificationKey       any    // For RSA/ECDSA verification (public key)
	accessTokenTTL        time.Duration
	refreshTokenTTL       time.Duration
	issuer                string
	audience              string
	requireExpiration     bool
	requireJTI            bool
	rejectRefreshAsAccess bool
	rejectTypMismatch     bool
	rotateRefreshTokens   bool
	clockSkew             time.Duration
	signingMethod         SigningMethod
	signingMethodImpl     internal.Method // Cached at construction to avoid per-call map lookup
	blacklistManager      *internal.Manager
	rateLimiter           RateLimitProvider
	globalRateLimiter     *RateLimiter // Processor-wide bucket; nil unless EnableGlobalRateLimit
	clock                 ClockProvider
	isAsymmetric          bool
	closed                atomic.Bool
	mu                    sync.RWMutex
}

// New creates a new JWT Processor with the given configuration.
// Use DefaultConfig() to obtain a configuration with sensible defaults,
// then modify fields as needed before passing it to New.
// The processor is thread-safe and can be used concurrently by multiple goroutines.
// Always call Close() when done to release resources and securely clear the secret key.
//
// Returns errors:
//   - [ErrInvalidConfig]: nil config, a typed-nil Clock / RateLimiter /
//     Blacklist.Store pointer, invalid TTL values, invalid blacklist config, or
//     both SecretKey and SecretKeyBytes set
//   - [ErrInvalidSecretKey]: missing key, key too short (32/48/64 bytes for HS256/384/512),
//     weak key, wrong key type, or ECDSA curve mismatch
//   - [ErrInvalidSigningMethod]: unrecognized signing method
//
// Example (HMAC):
//
//	cfg := jwt.DefaultConfig()
//	cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~" // use your own random key
//	processor, err := jwt.New(cfg)
//
// Example (RSA):
//
//	cfg := jwt.DefaultConfig()
//	cfg.SigningKey = privateKey
//	cfg.SigningMethod = jwt.SigningMethodRS256
//	processor, err := jwt.New(cfg)
func New(cfg Config) (*Processor, error) {
	config := normalizeConfig(cfg)

	if err := config.Validate(); err != nil {
		return nil, err
	}

	// Propagate clock to blacklist manager for testability
	if config.Clock != nil {
		config.Blacklist.clock = config.Clock.Now
	}

	manager := config.Blacklist.createManager()

	var rateLimiter RateLimitProvider
	if config.RateLimiter != nil {
		rateLimiter = config.RateLimiter
	} else if config.EnableRateLimit {
		rl := NewRateLimiter(config.RateLimitRate, config.RateLimitWindow)
		if config.Clock != nil {
			rl.nowFunc = config.Clock.Now
		}
		rateLimiter = rl
	}

	// The global bucket is always the built-in limiter: an injected custom
	// RateLimiter keeps owning only the subject dimension.
	var globalRateLimiter *RateLimiter
	if config.EnableGlobalRateLimit {
		globalRateLimiter = NewRateLimiter(config.GlobalRateLimitRate, config.GlobalRateLimitWindow)
		if config.Clock != nil {
			globalRateLimiter.nowFunc = config.Clock.Now
		}
	}

	clock := config.Clock
	if clock == nil {
		clock = SystemClock{}
	}

	p := &Processor{
		accessTokenTTL:        config.AccessTokenTTL,
		refreshTokenTTL:       config.RefreshTokenTTL,
		issuer:                config.Issuer,
		audience:              config.ExpectedAudience,
		requireExpiration:     config.RequireExpiration,
		requireJTI:            config.RequireJTI,
		rejectRefreshAsAccess: config.RejectRefreshAsAccess,
		rejectTypMismatch:     config.RejectTypMismatch,
		rotateRefreshTokens:   config.RotateRefreshTokens,
		clockSkew:             config.ClockSkew,
		signingMethod:         config.SigningMethod,
		blacklistManager:      manager,
		rateLimiter:           rateLimiter,
		globalRateLimiter:     globalRateLimiter,
		clock:                 clock,
		isAsymmetric:          config.SigningMethod.isAsymmetric(),
	}

	if p.isAsymmetric {
		p.asymmetricKey = config.SigningKey
		// Use VerificationKey if provided, otherwise use SigningKey for verification
		if config.VerificationKey != nil {
			p.verificationKey = config.VerificationKey
		} else {
			p.verificationKey = config.SigningKey
		}
	} else {
		// Copy secret key for HMAC. SecretKeyBytes is the sole source when set
		// (Validate rejects dual-set configs); the copy is zeroed on Close,
		// and with SecretKeyBytes the caller can also zero the original.
		source := config.SecretKeyBytes
		if source == nil {
			source = []byte(config.SecretKey)
		}
		p.secretKey = make([]byte, len(source))
		copy(p.secretKey, source)
	}
	// Cache signing method implementation to avoid per-call map lookup.
	// Error safely discarded: Validate() already confirmed SigningMethod is valid.
	p.signingMethodImpl, _ = internal.GetInternalSigningMethod(string(p.signingMethod))

	// Last-resort reclamation for a Processor dropped without Close: the
	// blacklist store's cleanup goroutine outlives the Processor (goroutine →
	// store → ticker is unreachable from GC roots but never exits). Both close
	// paths are idempotent, so a late cleanup after an explicit Close is a
	// no-op. Secret-key zeroing stays exclusive to Close, which callers can
	// rely on for timely scrubbing.
	runtime.AddCleanup(p, func(m *internal.Manager) {
		_ = m.Close()
	}, manager)

	return p, nil
}

// Create creates a new JWT access token with the given claims.
// Accepts any type implementing CustomClaims, including *Claims for built-in claims.
// Claims are validated (including deep field validation) before signing.
// The caller's claims struct is not modified; timing fields and defaults
// are set internally during signing and restored afterward.
// Concurrency: pass each goroutine its own claims value. For custom claims
// types (anything but *Claims) signing briefly rewrites the embedded
// RegisteredClaims, so concurrent calls sharing one struct race.
//
// Returns errors:
//   - [ErrProcessorClosed]: processor has been closed
//   - [ErrInvalidClaims]: claims failed validation (missing required fields, injection patterns, etc.)
//   - [ErrRateLimitExceeded]: rate limit exceeded for the claims' subject or the processor-wide global limit
//
// Example (built-in Claims):
//
//	claims := &jwt.Claims{UserID: "user123", Username: "alice"}
//	token, err := processor.Create(claims)
//
// Example (custom claims):
//
//	claims := &MyClaims{UserID: "123"}
//	token, err := processor.Create(claims)
func (p *Processor) Create(claims CustomClaims) (string, error) {
	if err := p.beginOp(); err != nil {
		return "", err
	}
	defer p.endOp()

	if err := validateCustomClaims(claims); err != nil {
		return "", err
	}

	return createTokenWithCustomClaims(p, claims, p.accessTokenTTL, TokenTypeAccess)
}

// Parse verifies a JWT access token and returns the parsed Claims.
// Returns a value copy of the claims. A nil error means the token is valid;
// on error the returned Claims is the zero value.
// The token is checked for signature validity, expiration, issuer, audience,
// and blacklist status before claims validation.
// Claims validation runs the standard registered-claim checks plus the
// claims' Validate method; deep creation constraints (length limits,
// injection patterns) are not re-checked on parse.
//
// Returns errors:
//   - [ErrProcessorClosed]: processor has been closed
//   - [ErrEmptyToken]: empty token string
//   - [ErrInvalidToken]: malformed token or invalid signature
//   - [ErrClaimsArrayTooLarge]: a claims array field exceeds the 1000-element decode cap (wrapped under ErrInvalidToken)
//   - [ErrAlgorithmMismatch]: token algorithm does not match configured method
//   - [ErrCritHeaderUnsupported]: token header carries a crit parameter (never accepted; RFC 7515 §4.1.11)
//   - [ErrExpirationRequired]: token lacks an exp claim while RequireExpiration is set
//   - [ErrTokenMissingID]: token lacks a jti claim while RequireJTI is set
//   - [ErrTypHeaderMismatch]: token's typ header is present but not JWT while RejectTypMismatch is set
//   - [ErrTokenExpired]: token has expired
//   - [ErrTokenNotValidYet]: token's nbf claim is in the future
//   - [ErrTokenInvalidIssuer]: token issuer does not match configured issuer
//   - [ErrTokenInvalidAudience]: token audience does not match configured audience
//   - [ErrTokenRevoked]: token has been revoked
//   - [ErrInvalidClaims]: claims failed validation
//   - [ErrTokenTypeMismatch]: token is a refresh token and RejectRefreshAsAccess is enabled
//
// Example:
//
//	claims, err := processor.Parse(tokenString)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	fmt.Println(claims.UserID)
func (p *Processor) Parse(tokenString string) (Claims, error) {
	if err := p.beginOp(); err != nil {
		return Claims{}, err
	}
	defer p.endOp()
	if err := requireToken(tokenString); err != nil {
		return Claims{}, err
	}

	claims, err := p.validateTokenFully(tokenString)
	if err != nil {
		return Claims{}, err
	}

	if err := p.checkRefreshAsAccess(claims.TokenType); err != nil {
		return Claims{}, err
	}

	return claims, nil
}

// checkRefreshAsAccess enforces the opt-in RejectRefreshAsAccess rule shared by
// the access-validation entry points (Parse/ParseInto and their deprecated
// Validate wrappers): a token_type "refresh" token must not serve as an access
// credential for its full (long) lifetime. Matching is the exact string
// "refresh": tokens without a token_type (pre-dating the field) and any other
// unknown token_type values stay accepted. The Refresh paths never call it.
func (p *Processor) checkRefreshAsAccess(tokenType string) error {
	if p.rejectRefreshAsAccess && tokenType == TokenTypeRefresh {
		return fmt.Errorf("%w: refresh token presented as access token", ErrTokenTypeMismatch)
	}
	return nil
}

// checkTypHeader enforces the opt-in RejectTypMismatch rule shared by every
// verification path (Parse/ParseInto/Refresh/RefreshInto): a typ header that
// is present but not exactly "JWT" is rejected (RFC 8725 §3.11). typPresent
// distinguishes a genuinely absent typ (accepted — external issuers commonly
// omit it; this library's tokens always carry it) from a present-but-empty or
// present-but-non-string one (rejected: presence means the issuer declared a
// type, and it is not the expected one). Exact, case-sensitive comparison
// keeps the flag's meaning crisp; the flag's godoc states the absent-typ
// acceptance.
func (p *Processor) checkTypHeader(typ string, typPresent bool) error {
	if p.rejectTypMismatch && typPresent && typ != "JWT" {
		return ErrTypHeaderMismatch
	}
	return nil
}

// rotateRevoke implements Config.RotateRefreshTokens for the refresh paths:
// it blacklists the supplied refresh token's jti before the new token is
// minted. Fail-closed ordering — revocation precedes minting — guarantees an
// accepted refresh token cannot be replayed after the fact, at the cost that
// a later minting failure (rate limit, signing error) leaves the subject
// without a valid refresh token. A missing jti cannot be revoked and is
// rejected outright. See Config.RotateRefreshTokens for the full contract.
func (p *Processor) rotateRevoke(rc *RegisteredClaims) error {
	if !p.rotateRefreshTokens {
		return nil
	}
	if p.blacklistManager == nil {
		return ErrBlacklistNotConfigured
	}
	if rc.ID == "" {
		return fmt.Errorf("%w: refresh rotation requires a jti claim", ErrTokenMissingID)
	}
	if err := p.blacklistManager.BlacklistVerified(rc.ID, rc.ExpiresAt.Time, p.clockSkew); err != nil {
		if errors.Is(err, ErrBlacklistTTLCapped) {
			// Entry written but capped below the token's remaining validity
			// (long RefreshTokenTTL). Proceed: rotation must not fail on a
			// coverage limitation — the old token revives only after the
			// entry expires, matching the pre-sentinel behavior.
			return nil
		}
		return fmt.Errorf("%w: %w", ErrRefreshRotationFailed, err)
	}
	return nil
}

// CreateRefresh creates a refresh token with the given claims.
// Accepts any type implementing CustomClaims, including *Claims for built-in claims.
// The refresh token uses the configured RefreshTokenTTL instead of AccessTokenTTL.
// Claims are validated (including deep field validation) before signing.
// Concurrency: pass each goroutine its own claims value. For custom claims
// types (anything but *Claims) signing briefly rewrites the embedded
// RegisteredClaims, so concurrent calls sharing one struct race.
//
// Returns errors:
//   - [ErrProcessorClosed]: processor has been closed
//   - [ErrInvalidClaims]: claims failed validation (missing required fields, injection patterns, etc.)
//   - [ErrRateLimitExceeded]: rate limit exceeded for the claims' subject or the processor-wide global limit
//
// Example:
//
//	claims := &jwt.Claims{UserID: "user123", Username: "alice"}
//	refreshToken, err := processor.CreateRefresh(claims)
func (p *Processor) CreateRefresh(claims CustomClaims) (string, error) {
	if err := p.beginOp(); err != nil {
		return "", err
	}
	defer p.endOp()

	if err := validateCustomClaims(claims); err != nil {
		return "", err
	}

	return createTokenWithCustomClaims(p, claims, p.refreshTokenTTL, TokenTypeRefresh)
}

// Refresh refreshes an existing refresh token and returns a new access token.
// The refresh token is validated (signature, expiration, blacklist) before
// a new access token is created. The original refresh token's claims are copied;
// IssuedAt, ExpiresAt, and ID are reset and regenerated for the new token, and
// NotBefore is inherited from the refresh token.
//
// Tokens with token_type "access" are rejected to prevent access tokens from
// being used to obtain new tokens. Any other token_type value — including no
// token_type at all (tokens created before the field was added) — is accepted
// as a refresh token.
//
// Returns errors:
//   - [ErrProcessorClosed]: processor has been closed
//   - [ErrEmptyToken]: empty token string
//   - [ErrInvalidToken]: malformed token or invalid signature
//   - [ErrClaimsArrayTooLarge]: a claims array field exceeds the 1000-element decode cap (wrapped under ErrInvalidToken)
//   - [ErrAlgorithmMismatch]: token algorithm does not match configured method
//   - [ErrCritHeaderUnsupported]: token header carries a crit parameter (never accepted; RFC 7515 §4.1.11)
//   - [ErrExpirationRequired]: token lacks an exp claim while RequireExpiration is set
//   - [ErrTokenMissingID]: token lacks a jti claim while RequireJTI is set
//   - [ErrTypHeaderMismatch]: token's typ header is present but not JWT while RejectTypMismatch is set
//   - [ErrTokenExpired]: refresh token has expired
//   - [ErrTokenNotValidYet]: token's nbf claim is in the future
//   - [ErrTokenInvalidIssuer]: token issuer does not match configured issuer
//   - [ErrTokenInvalidAudience]: token audience does not match configured audience
//   - [ErrTokenRevoked]: refresh token has been revoked
//   - [ErrInvalidClaims]: claims failed validation — including the deep
//     creation constraints (length limits, injection patterns) re-checked for
//     the built-in *Claims so refresh cannot launder field values Create
//     would reject (relevant when sibling services share the signing key)
//   - [ErrTokenTypeMismatch]: token is an access token, not a refresh token
//   - [ErrRefreshRotationFailed]: rotation enabled (Config.RotateRefreshTokens) and revoking the old token failed; no new token was issued
//   - [ErrTokenMissingID]: rotation enabled and the token lacks a jti claim
//   - [ErrRateLimitExceeded]: rate limit exceeded for the new token's subject or the processor-wide global limit
//
// Security note: Claims from the refresh token are validated for standard
// JWT fields (exp, nbf, iss, aud, blacklist) and basic structural validity
// (UserID or Username must be present). For the built-in *Claims, the deep
// creation constraints (length limits, injection patterns) are re-checked:
// a refresh token from another service sharing the key, a legacy token, or
// a foreign issuer with a matching iss otherwise gets those values minted
// into a fresh access token. Custom claims types own their field rules via
// their Validate method, which always runs.
//
// Rotation: by default Refresh does NOT revoke the supplied refresh token —
// the original remains valid until it expires or is explicitly revoked, so it
// can be reused until then. For one-time-use refresh semantics, either set
// Config.RotateRefreshTokens (the old token's jti is revoked before the new
// token is minted; fail-closed — see the field's documentation) or call
// Revoke(refreshTokenString) after a successful Refresh.
//
// Example:
//
//	newAccessToken, err := processor.Refresh(refreshTokenString)
func (p *Processor) Refresh(refreshTokenString string) (string, error) {
	if err := p.beginOp(); err != nil {
		return "", err
	}
	defer p.endOp()
	if err := requireToken(refreshTokenString); err != nil {
		return "", err
	}

	claims, err := p.validateTokenFully(refreshTokenString)
	if err != nil {
		return "", err
	}

	if claims.TokenType == TokenTypeAccess {
		return "", fmt.Errorf("%w: expected refresh token, got access token", ErrTokenTypeMismatch)
	}

	// Deep creation constraints re-check for the built-in claims: the refresh
	// token's payload may originate from an issuer this processor does not
	// control (shared-key sibling service, legacy token); minting it into a
	// pristine access token would bypass every Create-time field rule for
	// the token's remaining lifetime. Runs after the type-routing check above
	// so an access token reports ErrTokenTypeMismatch regardless of its
	// fields.
	if err := validateBuiltinClaims(&claims); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidClaims, err)
	}

	if err := p.rotateRevoke(&claims.RegisteredClaims); err != nil {
		return "", err
	}

	// Fresh timing for the new access token. NotBefore is deliberately
	// inherited: it was validated to be in the past, so re-stamping adds nothing.
	claims.IssuedAt = NumericDate{}
	claims.ExpiresAt = NumericDate{}
	claims.ID = ""

	// claims is a private local value (validateTokenFully returns a copy), so
	// it is finalized in place; createTokenWithCustomClaims would add a
	// redundant pool round-trip to protect a struct already owned here.
	if err := p.checkRateLimit(rateLimitKeyFor(&claims, &claims.RegisteredClaims)); err != nil {
		return "", err
	}
	if err := p.applySigningDefaults(&claims.RegisteredClaims, p.accessTokenTTL, TokenTypeAccess); err != nil {
		return "", err
	}
	return p.signClaims(&claims)
}

// RefreshInto refreshes a custom-claims refresh token into a new access token.
// The claims parameter must be a pointer to a type implementing CustomClaims.
// The original claims object is not modified; timing fields (IssuedAt, ExpiresAt, ID)
// are temporarily reset during token creation and restored afterward (NotBefore
// is inherited from the refresh token), even if an error or panic occurs.
// On ANY error — including a closed processor or an empty token, before any
// decoding begins — the claims struct is reset to its zero value, so no token
// data and no pre-existing field values survive in it.
//
// Tokens with token_type "access" are rejected to prevent access tokens from
// being used to obtain new tokens. Any other token_type value — including no
// token_type at all (tokens created before the field was added) — is accepted
// as a refresh token.
//
// Returns errors:
//   - [ErrProcessorClosed]: processor has been closed
//   - [ErrEmptyToken]: empty token string
//   - [ErrInvalidToken]: malformed token or invalid signature
//   - [ErrClaimsArrayTooLarge]: a claims array field exceeds the 1000-element decode cap (wrapped under ErrInvalidToken)
//   - [ErrAlgorithmMismatch]: token algorithm does not match configured method
//   - [ErrCritHeaderUnsupported]: token header carries a crit parameter (never accepted; RFC 7515 §4.1.11)
//   - [ErrExpirationRequired]: token lacks an exp claim while RequireExpiration is set
//   - [ErrTokenMissingID]: token lacks a jti claim while RequireJTI is set
//   - [ErrTypHeaderMismatch]: token's typ header is present but not JWT while RejectTypMismatch is set
//   - [ErrTokenExpired]: refresh token has expired
//   - [ErrTokenNotValidYet]: token's nbf claim is in the future
//   - [ErrTokenInvalidIssuer]: token issuer does not match configured issuer
//   - [ErrTokenInvalidAudience]: token audience does not match configured audience
//   - [ErrTokenRevoked]: refresh token has been revoked
//   - [ErrInvalidClaims]: claims failed validation — including the deep
//     creation constraints (length limits, injection patterns) re-checked for
//     the built-in *Claims, mirroring Refresh
//   - [ErrTokenTypeMismatch]: token is an access token, not a refresh token
//   - [ErrRefreshRotationFailed]: rotation enabled (Config.RotateRefreshTokens) and revoking the old token failed; no new token was issued
//   - [ErrTokenMissingID]: rotation enabled and the token lacks a jti claim
//   - [ErrRateLimitExceeded]: rate limit exceeded for the new token's subject or the processor-wide global limit
//
// Security note: Claims from the refresh token are validated for standard
// JWT fields (exp, nbf, iss, aud, blacklist) and basic structural validity.
// For the built-in *Claims, the deep creation constraints are re-checked (see
// Refresh). Rotation: when Config.RotateRefreshTokens is set, the supplied
// token's jti is revoked before the new token is minted (fail-closed; see the
// field's documentation). Custom claims types own their field rules via their
// Validate method, which always runs.
//
// Example:
//
//	claims := &MyClaims{}
//	newToken, err := processor.RefreshInto(refreshToken, claims)
func (p *Processor) RefreshInto(refreshTokenString string, claims CustomClaims) (token string, err error) {
	// Reset the caller's struct to zero on ANY error — including the guards
	// below (closed processor, empty token, nil claims), before decoding
	// begins (SEC-M1): the payload is decoded before signature verification,
	// so a rejected token's claims may already have landed in the struct.
	// Registered BEFORE the restore-defer further down, this handler runs
	// AFTER it (LIFO), so the zeroed state wins over the restored values.
	defer func() {
		if err != nil {
			resetClaimsOnFailure(claims)
		}
	}()
	if err = p.beginOp(); err != nil {
		return "", err
	}
	defer p.endOp()
	if err = requireToken(refreshTokenString); err != nil {
		return "", err
	}
	if err = requireNonNilClaims(claims); err != nil {
		return "", err
	}

	rc, err := p.validateCustomTokenFully(refreshTokenString, claims)
	if err != nil {
		return "", err
	}
	if rc.TokenType == TokenTypeAccess {
		err = fmt.Errorf("%w: expected refresh token, got access token", ErrTokenTypeMismatch)
		return "", err
	}
	// Deep creation constraints re-check for the built-in claims (see
	// Refresh): custom types own their field rules via Validate, already run
	// by validateCustomTokenFully. Runs after the type-routing check above so
	// an access token reports ErrTokenTypeMismatch regardless of its fields.
	if c, ok := claims.(*Claims); ok {
		if verr := validateBuiltinClaims(c); verr != nil {
			err = fmt.Errorf("%w: %w", ErrInvalidClaims, verr)
			return "", err
		}
	}

	if err := p.rotateRevoke(rc); err != nil {
		return "", err
	}

	// Save original timing fields; restore via defer for panic safety. Two
	// restore layers run: createTokenWithCustomClaims first restores the reset
	// state it observed, then this handler (registered earlier, runs last)
	// restores the caller's original values.
	origIssuedAt := rc.IssuedAt
	origExpiresAt := rc.ExpiresAt
	origID := rc.ID
	defer func() {
		rc.IssuedAt = origIssuedAt
		rc.ExpiresAt = origExpiresAt
		rc.ID = origID
	}()

	// Reset timing fields for the new access token; NotBefore is deliberately
	// inherited (already validated to be in the past).
	rc.IssuedAt = NumericDate{}
	rc.ExpiresAt = NumericDate{}
	rc.ID = ""

	return createTokenWithCustomClaims(p, claims, p.accessTokenTTL, TokenTypeAccess)
}

// Close releases resources and securely clears sensitive data.
// It is safe to call Close multiple times; subsequent calls return ErrProcessorClosed.
// Always call Close when the processor is no longer needed to zero the secret key.
// A nil receiver returns ErrProcessorClosed instead of panicking.
// GC-only fallback: a Processor dropped without Close has its blacklist store
// closed at an unpredictable GC point (last resort); timely secret scrubbing
// still requires an explicit Close.
func (p *Processor) Close() error {
	if p == nil {
		return ErrProcessorClosed
	}
	if !p.closed.CompareAndSwap(false, true) {
		return ErrProcessorClosed
	}

	// Acquire write lock to wait for all in-flight operations to complete.
	p.mu.Lock()

	var closeErr error

	if p.blacklistManager != nil {
		if err := p.blacklistManager.Close(); err != nil {
			closeErr = err
		}
	}

	if p.rateLimiter != nil {
		p.rateLimiter.Close()
	}

	if p.globalRateLimiter != nil {
		p.globalRateLimiter.Close()
	}

	if p.secretKey != nil {
		internal.ZeroBytes(p.secretKey)
		p.secretKey = nil
	}
	p.asymmetricKey = nil
	p.verificationKey = nil

	// Wipe this processor's retained HMAC key copies. Pooled hashers hold a copy
	// of the signing key (see internal getHasher), so draining on Close ensures
	// those copies are zeroed promptly rather than lingering in the pool until GC.
	//
	// The HMAC hasher pools are package-global, so this also drains hashers pooled
	// for OTHER live processors — they rebuild transparently on next use (getHasher
	// re-checks the key via constant-time compare, so correctness is unaffected),
	// at a one-time performance cost. Deployments with many long-lived processors
	// sharing a key are unaffected; multi-key deployments pay the rebuild once per Close.
	if !p.isAsymmetric {
		internal.ClearHMACCaches()
	}

	p.mu.Unlock()

	return closeErr
}

// IsClosed returns whether the processor has been closed.
// A nil processor reports true: it is not usable for any operation.
func (p *Processor) IsClosed() bool {
	if p == nil {
		return true
	}
	return p.closed.Load()
}

// ParseUnverified parses a token without verifying the signature.
// This is useful for extracting claims from a token when you don't have the key.
//
// WARNING: The returned claims are NOT validated and should NOT be trusted.
// Never use parsed data for authentication or authorization decisions.
// This method exists solely for inspection/logging purposes where signature
// verification is handled by a separate system.
//
// SECURITY: Claims parsed by this method may have been tampered with.
// Always use Parse or ParseInto for security-sensitive operations.
//
// Returns errors:
//   - [ErrProcessorClosed]: processor has been closed
//   - [ErrEmptyToken]: empty token string
//   - a wrapped parse error if the token is malformed — including
//     [ErrCritHeaderUnsupported] (a crit-bearing header is rejected here too,
//     so inspection cannot succeed where verification is forbidden)
func (p *Processor) ParseUnverified(tokenString string, claims any) error {
	if err := p.beginOp(); err != nil {
		return err
	}
	defer p.endOp()
	if err := requireToken(tokenString); err != nil {
		return err
	}

	err := internal.ParseUnverified(tokenString, claims)
	if err != nil {
		return fmt.Errorf("failed to parse token: %w", err)
	}

	return nil
}

// ParseInto verifies a token and populates the provided custom claims.
// The claims parameter must be a pointer to a type implementing CustomClaims.
// Returns the same claims pointer on success; a nil error means the token is
// valid. On ANY error — including a closed processor or an empty token, before
// any decoding begins — the claims struct is reset to its zero value, so no
// unverified token data and no pre-existing field values survive in it (this
// makes a reused claims struct safe: stale authorization state from a previous
// call cannot leak past a failed parse).
// Deep creation constraints (length limits, injection patterns) are not
// re-checked on parse; only the claims' Validate method runs (see
// [CustomClaims]).
// Note: the provided claims struct is populated in place with parsed token data,
// unlike Parse which returns a value copy.
//
// Returns errors:
//   - [ErrProcessorClosed]: processor has been closed
//   - [ErrEmptyToken]: empty token string
//   - [ErrInvalidToken]: malformed token or invalid signature
//   - [ErrClaimsArrayTooLarge]: a claims array field exceeds the 1000-element decode cap (wrapped under ErrInvalidToken)
//   - [ErrAlgorithmMismatch]: token algorithm does not match configured method
//   - [ErrCritHeaderUnsupported]: token header carries a crit parameter (never accepted; RFC 7515 §4.1.11)
//   - [ErrExpirationRequired]: token lacks an exp claim while RequireExpiration is set
//   - [ErrTokenMissingID]: token lacks a jti claim while RequireJTI is set
//   - [ErrTypHeaderMismatch]: token's typ header is present but not JWT while RejectTypMismatch is set
//   - [ErrTokenExpired]: token has expired
//   - [ErrTokenNotValidYet]: token's nbf claim is in the future
//   - [ErrTokenInvalidIssuer]: token issuer does not match configured issuer
//   - [ErrTokenInvalidAudience]: token audience does not match configured audience
//   - [ErrTokenRevoked]: token has been revoked
//   - [ErrInvalidClaims]: claims failed validation
//   - [ErrTokenTypeMismatch]: token is a refresh token and RejectRefreshAsAccess is enabled
//
// Example:
//
//	claims := &MyClaims{}
//	result, err := processor.ParseInto(token, claims)
//	if err != nil {
//		log.Fatal(err)
//	}
//	fmt.Println(result.(*MyClaims).UserID)
func (p *Processor) ParseInto(tokenString string, claims CustomClaims) (out CustomClaims, err error) {
	// Registered before the guards so EVERY error path — closed processor,
	// empty token, nil claims — zeroes the struct, matching the documented
	// contract. Runs after endOp (LIFO), outside the read lock.
	defer func() {
		if err != nil {
			resetClaimsOnFailure(claims)
		}
	}()
	if err = p.beginOp(); err != nil {
		return nil, err
	}
	defer p.endOp()
	if err = requireToken(tokenString); err != nil {
		return nil, err
	}
	if err = requireNonNilClaims(claims); err != nil {
		return nil, err
	}

	var rc *RegisteredClaims
	rc, err = p.validateCustomTokenFully(tokenString, claims)
	if err != nil {
		return nil, err
	}
	if err = p.checkRefreshAsAccess(rc.TokenType); err != nil {
		return nil, err
	}

	return claims, nil
}

// beginOp acquires a read lock and checks that the processor is active.
// The read lock is held for the duration of the operation, preventing Close()
// from clearing fields while the operation is in flight.
// A nil receiver reports ErrProcessorClosed rather than panicking (SEC-003),
// covering every public method that routes through beginOp. A zero-value
// Processor (clock unset — New always populates it) reports
// ErrProcessorNotInitialized instead of panicking on its first clock read.
func (p *Processor) beginOp() error {
	if p == nil {
		return ErrProcessorClosed
	}
	p.mu.RLock()
	if p.closed.Load() {
		p.mu.RUnlock()
		return ErrProcessorClosed
	}
	if p.clock == nil {
		p.mu.RUnlock()
		return ErrProcessorNotInitialized
	}
	return nil
}

// endOp releases the read lock acquired by beginOp.
func (p *Processor) endOp() {
	p.mu.RUnlock()
}

// requireToken returns ErrEmptyToken if the token string is empty.
func requireToken(tokenString string) error {
	if tokenString == "" {
		return ErrEmptyToken
	}
	return nil
}

// globalRateLimitKey keys the processor-wide bucket. Collision with subject
// keys is structurally impossible: this constant is the only key ever passed
// to globalRateLimiter (a dedicated instance built in New), while subject
// keys — validated claim fields, or unvalidated RateLimitKeyer output — only
// ever reach the subject limiter.
const globalRateLimitKey = "\x00:global"

// checkRateLimit enforces the global bucket first, then the per-subject
// bucket; either rejection reports ErrRateLimitExceeded.
func (p *Processor) checkRateLimit(key string) error {
	if p.globalRateLimiter != nil && !p.globalRateLimiter.Allow(globalRateLimitKey) {
		return ErrRateLimitExceeded
	}
	if p.rateLimiter == nil || key == "" {
		return nil
	}
	if !p.rateLimiter.Allow(key) {
		return ErrRateLimitExceeded
	}
	return nil
}

func (p *Processor) setRegisteredDefaults(rc *RegisteredClaims, ttl time.Duration) error {
	n := p.clock.Now()
	if rc.IssuedAt.IsZero() {
		rc.IssuedAt = NewNumericDate(n)
	}
	if rc.ExpiresAt.IsZero() {
		rc.ExpiresAt = NewNumericDate(n.Add(ttl))
	}
	if rc.Issuer == "" {
		rc.Issuer = p.issuer
	}
	if rc.ID == "" {
		tokenID, err := internal.GenerateTokenID()
		if err != nil {
			return fmt.Errorf("failed to generate token ID: %w", err)
		}
		rc.ID = tokenID
	}
	return nil
}

// signClaims signs claims with the configured method. Its guards are
// defense-in-depth: New validates the method and keys, and beginOp already
// rejects a zero-value Processor, so none is reachable via the public API.
func (p *Processor) signClaims(claims any) (string, error) {
	if p.signingMethodImpl == nil {
		return "", errors.New("signing method not initialized")
	}

	// Use typed path for HMAC to avoid interface boxing of p.secretKey.
	if !p.isAsymmetric {
		if p.secretKey == nil {
			return "", errors.New("signing key not configured")
		}
		return internal.SignTokenHMAC(string(p.signingMethod), claims, p.signingMethodImpl, p.secretKey)
	}

	key := p.asymmetricKey
	if key == nil {
		return "", errors.New("signing key not configured")
	}

	return internal.SignToken(string(p.signingMethod), claims, p.signingMethodImpl, key)
}

func (p *Processor) parseToken(tokenString string, claims any) (*internal.Core, error) {
	if !p.isAsymmetric {
		return internal.ParseWithClaimsHMAC(tokenString, claims, p.secretKey, string(p.signingMethod))
	}
	return internal.ParseWithClaims(tokenString, claims, p.keyFunc, string(p.signingMethod))
}

// keyFunc validates the algorithm header and returns the verification key.
func (p *Processor) keyFunc(token *internal.Core) (any, error) {
	// Read the cached Alg (both parse paths set it; see internal Core.Alg).
	// The Header lookup is a defensive fallback for a hypothetical path that
	// skips the cache: a missing or non-string alg yields "", which cannot
	// equal the (never empty) configured method, so a single comparison
	// covers both branches. The parse layer already enforces
	// alg == expectedAlg; this is a defensive re-check for direct Method use.
	alg := token.Alg
	if alg == "" {
		alg, _ = token.Header["alg"].(string)
	}
	if alg != string(p.signingMethod) {
		return nil, ErrAlgorithmMismatch
	}
	// keyFunc runs only on the asymmetric parse path (HMAC parses via
	// ParseWithClaimsHMAC with the raw key), and New always populates
	// verificationKey for asymmetric methods.
	return p.verificationKey, nil
}

func (p *Processor) validateRegistered(rc *RegisteredClaims) error {
	// RequireExpiration: reject tokens that omit exp, which would otherwise never
	// expire. Only the validation paths are gated; Revoke/IsRevoked deliberately
	// skip this so a no-exp token can still be revoked.
	if p.requireExpiration && rc.ExpiresAt.IsZero() {
		return ErrExpirationRequired
	}
	// RequireJTI: reject tokens that omit jti, which would otherwise bypass
	// every revocation check (checkBlacklist skips the lookup for an empty ID)
	// for the token's whole lifetime. Same gating as RequireExpiration:
	// Revoke/IsRevoked are unaffected (Revoke rejects jti-less tokens on its
	// own, since revocation is keyed on the ID).
	if p.requireJTI && rc.ID == "" {
		return ErrTokenMissingID
	}
	now := p.clock.Now()
	// ClockSkew leeway: accept a token up to ClockSkew past its exp and from
	// ClockSkew before its nbf, tolerating issuer/validator clock drift. A zero
	// ClockSkew leaves these checks unchanged (Time.Add(0) is a no-op).
	if !rc.ExpiresAt.IsZero() && now.After(rc.ExpiresAt.Add(p.clockSkew)) {
		return ErrTokenExpired
	}
	if !rc.NotBefore.IsZero() && now.Before(rc.NotBefore.Add(-p.clockSkew)) {
		return ErrTokenNotValidYet
	}
	return p.validateIssuerAudience(rc)
}

// validateIssuerAudience checks the issuer and audience claims against the
// processor's configured values. Shared by validateRegistered and the
// revoke/is-revoked paths so the rule lives in exactly one place.
func (p *Processor) validateIssuerAudience(rc *RegisteredClaims) error {
	if p.issuer != "" && rc.Issuer != p.issuer {
		return ErrTokenInvalidIssuer
	}
	if p.audience != "" && !slices.Contains(rc.Audience, p.audience) {
		return ErrTokenInvalidAudience
	}
	return nil
}

func (p *Processor) checkBlacklist(tokenID string) error {
	if tokenID == "" || p.blacklistManager == nil {
		return nil
	}
	isBlacklisted, err := p.blacklistManager.IsBlacklisted(tokenID)
	if err != nil {
		return err
	}
	if isBlacklisted {
		return ErrTokenRevoked
	}
	return nil
}

func (p *Processor) validateTokenInternal(tokenString string) (Claims, error) {
	claims := getClaims()
	defer putClaims(claims)

	token, err := p.parseToken(tokenString, claims)
	if err != nil {
		// %w twice (Go 1.20+): errors.Is reaches both ErrInvalidToken and the
		// underlying parse-layer sentinel (e.g. ErrAlgorithmMismatch).
		return Claims{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	defer internal.ReleaseCore(token)

	if !token.Valid {
		return Claims{}, ErrInvalidToken
	}

	if err := p.checkTypHeader(token.Typ, token.TypPresent); err != nil {
		return Claims{}, err
	}

	if err := p.validateRegistered(&claims.RegisteredClaims); err != nil {
		return Claims{}, err
	}

	// json.Unmarshal creates fresh backing arrays for slices and maps,
	// and pool Claims is reset (fields nil'd) before reuse,
	// so returned value never shares mutable data with a subsequent pool user.
	return *claims, nil
}

// finalizeValidation runs the blacklist check and claims validation shared by
// every verify path. It looks up the token's jti (rc.ID) in the blacklist, then
// invokes validate (the built-in Claims.Validate or a custom Validate) and wraps
// any non-nil result in ErrInvalidClaims.
//
// Wrapping with ErrInvalidClaims lets callers use errors.Is uniformly across
// Parse/ParseInto and Refresh/RefreshInto. The concrete Validate methods
// return descriptive errors rather than the sentinel itself (see [Claims.Validate]
// docs), so wrapping does not double-wrap under the documented usage; the Create
// path attaches the sentinel the same way in validateCustomClaims. Both layers
// are wrapped with %w, so errors.Is/As also reach the underlying cause.
func (p *Processor) finalizeValidation(rc *RegisteredClaims, validate func() error) error {
	if err := p.checkBlacklist(rc.ID); err != nil {
		return err
	}
	if err := validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidClaims, err)
	}
	return nil
}

// validateTokenFully performs complete token validation: parse, verify signature,
// validate registered claims, check blacklist, and validate custom claims.
// Returns a deep-copied Claims value with no pool obligations for the caller.
func (p *Processor) validateTokenFully(tokenString string) (Claims, error) {
	claims, err := p.validateTokenInternal(tokenString)
	if err != nil {
		return Claims{}, err
	}
	if err := p.finalizeValidation(&claims.RegisteredClaims, claims.Validate); err != nil {
		return Claims{}, err
	}
	return claims, nil
}

// validateCustomTokenFully performs complete validation for custom claims types:
// parse, verify signature, validate registered claims, check blacklist,
// and call the custom Validate method. Returns the claims' RegisteredClaims
// pointer so callers do not have to fetch it a second time.
func (p *Processor) validateCustomTokenFully(tokenString string, claims CustomClaims) (*RegisteredClaims, error) {
	if err := validateTokenIntoCustomClaims(p, tokenString, claims); err != nil {
		return nil, err
	}
	rc, err := requireRegisteredClaims(claims)
	if err != nil {
		return nil, err
	}
	if err := p.finalizeValidation(rc, claims.Validate); err != nil {
		return nil, err
	}
	return rc, nil
}

// verifyAndExtractID verifies the token's signature, issuer, and audience, then
// returns the jti and expiration. It does NOT check exp/nbf, so expired tokens
// can still be revoked. Shared by Revoke and IsRevoked.
func (p *Processor) verifyAndExtractID(tokenString string) (string, time.Time, error) {
	// Verify signature before extracting jti to prevent forgery.
	claims := getClaims()
	defer putClaims(claims)

	token, err := p.parseToken(tokenString, claims)
	if err != nil {
		// %w twice: keep the underlying sentinel (e.g. ErrAlgorithmMismatch)
		// reachable via errors.Is, as on the Validate paths.
		return "", time.Time{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	defer internal.ReleaseCore(token)

	if !token.Valid {
		return "", time.Time{}, ErrInvalidToken
	}

	// Verify the token belongs to this processor's issuer/audience.
	if err := p.validateIssuerAudience(&claims.RegisteredClaims); err != nil {
		return "", time.Time{}, err
	}

	if claims.ID == "" {
		return "", time.Time{}, ErrTokenMissingID
	}

	return claims.ID, claims.ExpiresAt.Time, nil
}

// Revoke adds a token to the blacklist by verifying its signature and
// extracting the token ID (jti). Only tokens with a valid signature can be
// revoked, preventing malicious actors from blacklisting arbitrary token IDs.
//
// The token's expiration is used to determine the blacklist entry TTL: when
// the token has no exp the entry defaults to 7 days, and the TTL is capped at
// 30 days so a crafted exp cannot pin a long-lived entry (DoS guard). The
// entry additionally covers the ClockSkew acceptance window past exp. Expired
// tokens can still be revoked; the blacklist entry is cleaned up automatically.
//
// Returns errors:
//   - [ErrProcessorClosed]: processor has been closed
//   - [ErrEmptyToken]: empty token string
//   - [ErrBlacklistNotConfigured]: blacklist is not configured
//   - [ErrInvalidToken]: invalid signature or malformed token
//   - [ErrTokenInvalidIssuer]: token issuer does not match configured issuer
//   - [ErrTokenInvalidAudience]: token audience does not match configured audience
//   - [ErrTokenMissingID]: token does not contain a jti claim
//   - [ErrBlacklistTTLCapped]: the token was blacklisted, but its remaining
//     validity exceeds the entry TTL cap (or it has no exp): the entry was
//     written and the token becomes acceptable again once the entry expires
func (p *Processor) Revoke(tokenString string) error {
	if err := p.beginOp(); err != nil {
		return err
	}
	defer p.endOp()
	if err := requireToken(tokenString); err != nil {
		return err
	}

	if p.blacklistManager == nil {
		return ErrBlacklistNotConfigured
	}

	id, exp, err := p.verifyAndExtractID(tokenString)
	if err != nil {
		return err
	}
	return p.blacklistManager.BlacklistVerified(id, exp, p.clockSkew)
}

// IsRevoked checks if a token has been revoked by verifying its signature and
// looking up its ID in the blacklist. It returns false (with a nil error) when
// the blacklist is not configured.
//
// Returns errors:
//   - [ErrProcessorClosed]: processor has been closed
//   - [ErrEmptyToken]: empty token string
//   - [ErrInvalidToken]: invalid signature or malformed token
//   - [ErrTokenInvalidIssuer]: token issuer does not match configured issuer
//   - [ErrTokenInvalidAudience]: token audience does not match configured audience
//   - [ErrTokenMissingID]: token does not contain a jti claim
func (p *Processor) IsRevoked(tokenString string) (bool, error) {
	if err := p.beginOp(); err != nil {
		return false, err
	}
	defer p.endOp()
	if err := requireToken(tokenString); err != nil {
		return false, err
	}

	if p.blacklistManager == nil {
		return false, nil
	}

	id, _, err := p.verifyAndExtractID(tokenString)
	if err != nil {
		return false, err
	}
	return p.blacklistManager.IsBlacklisted(id)
}

// BlacklistStats returns a point-in-time snapshot of the built-in blacklist
// store's saturation state (size, capacity, cumulative dropped active
// revocations). Use it for capacity monitoring and saturation alerting —
// Size approaching MaxSize means the next saturation will evict
// still-active revocations (fail-open), and a growing ActiveEvictions means
// that has already happened.
//
// The zero value is returned when the processor is closed, the blacklist is
// not configured, or a custom BlacklistStore is in use that does not
// implement stats reporting (the built-in store always does).
func (p *Processor) BlacklistStats() BlacklistStats {
	if err := p.beginOp(); err != nil {
		return BlacklistStats{}
	}
	defer p.endOp()
	if p.blacklistManager == nil {
		return BlacklistStats{}
	}
	s, ok := p.blacklistManager.Stats()
	if !ok {
		return BlacklistStats{}
	}
	return BlacklistStats{Size: s.Size, MaxSize: s.MaxSize, ActiveEvictions: s.ActiveEvictions}
}
