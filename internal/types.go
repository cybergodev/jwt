package internal

// Core is the internal representation of a parsed JWT: its decoded header and claims,
// plus cached parse state consumed by the verification fast path. Cores are pooled —
// obtain one from a Parse* function and return it with ReleaseCore.
type Core struct {
	// Header is the decoded JOSE header (alg, typ, crit, and any other parameters).
	Header map[string]any
	// Claims is the decoded JWT payload, as produced by the parse path that filled the Core.
	Claims any
	// Valid reports whether signature verification succeeded for this token.
	Valid bool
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
	// KID caches the header's kid (key ID) parameter for key selection ("" when absent or non-string).
	// Only the slow path sets it: the parse layer routes every kid-bearing header (and any
	// structurally unverifiable header) to the slow path's map decode, so fast-path tokens —
	// canonical self-issued headers and kid-less walk-verified foreign headers — always
	// arrive with an empty KID. A present-but-non-string kid flattens to "" (treated as
	// absent for key selection), matching the Typ precedent. Cleared by ReleaseCore so
	// pooled reuse cannot leak a stale KID.
	KID string
}
