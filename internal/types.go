package internal

// Core is the internal representation of a parsed JWT: its decoded header, claims, and signature,
// plus cached parse state consumed by the verification fast path. Cores are pooled —
// obtain one from a Parse* function and return it with ReleaseCore.
type Core struct {
	// Header is the decoded JOSE header (alg, typ, crit, and any other parameters).
	Header map[string]any
	// Claims is the decoded JWT payload, as produced by the parse path that filled the Core.
	Claims any
	// Signature is the raw third segment. Diagnostic only (tests/debugging);
	// no production path reads it.
	Signature string
	// Valid reports whether signature verification succeeded for this token.
	Valid bool
	// Raw is the original token string. Diagnostic only (tests/debugging);
	// no production path reads it.
	Raw string
	// Alg caches the algorithm so keyFunc can read it without storing the string as an interface in Header,
	// which causes one heap allocation per parse for the string→any boxing.
	// Set by both parse paths: the fast path caches it before pooling,
	// the slow path in decodeHeaderAndClaims.
	Alg string
	// Typ caches the header's typ parameter ("JWT" for this library's own tokens,
	// interned to avoid a per-parse allocation; "" when absent or non-string).
	// Same set-by-both-paths contract as Alg;
	// ReleaseCore clears it so pooled reuse cannot leak a stale value.
	Typ string
	// TypPresent reports whether the header carried a top-level typ parameter at all,
	// including a present-but-non-string one (which Typ maps to "").
	// The Processor's optional typ gate distinguishes "absent" (accepted) from "present but not exactly JWT" (rejected,
	// RFC 8725 §3.11), so presence must survive the string flattening. Set by both parse paths;
	// cleared by ReleaseCore like Typ.
	TypPresent bool
}
