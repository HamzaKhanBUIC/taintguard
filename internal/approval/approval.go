// Package approval verifies and atomically consumes domain-separated,
// single-use, argument-bound Ed25519 step-up approval tokens (tg-approval-v1).
//
// Security invariant: Ed25519 signature verification ALWAYS completes BEFORE
// the consumed-nonce store is queried or mutated (DoS resistance).
package approval

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hamzaimran/taintguard/internal/jcs"
	"github.com/hamzaimran/taintguard/internal/lattice"
)

const (
	DomainSep        = "tg-approval-v1"
	PubKeyPrefix     = "ed25519:"
	PrivKeyPrefix    = "ed25519-priv:"
	SigPrefix        = "base64url:"
	DefaultMaxTTL    = 300 * time.Second
	DefaultClockSkew = 30 * time.Second
)

// Payload is the canonical signed body of a tg-approval-v1 step-up token.
type Payload struct {
	DomainSep     string `json:"domain_sep"`
	ApprovalNonce string `json:"approval_nonce"`
	TenantID      string `json:"tenant_id"`
	SessionID     string `json:"session_id"`
	ToolName      string `json:"tool_name"`
	ToolVersion   string `json:"tool_version"`
	ArgsJCSSHA256 string `json:"args_jcs_sha256"`
	IssuedAt      string `json:"issued_at"`
	ExpiresAt     string `json:"expires_at"`
	ApproverID    string `json:"approver_id"`
}

// Token wraps a canonical Payload and its detached Ed25519 signature.
type Token struct {
	Payload   Payload `json:"payload"`
	Signature string  `json:"signature"`
}

// BindingRequest specifies the exact invocation context a token must match.
type BindingRequest struct {
	TenantID      string
	SessionID     string
	ToolName      string
	ToolVersion   string
	ArgsJCSSHA256 string
}

// VerifiedToken holds an authenticated, time-valid, binding-matched approval
// prior to burning its single-use nonce.
type VerifiedToken struct {
	Payload   Payload
	ExpiresAt time.Time
}

// Verifier verifies tg-approval-v1 signatures and tracks consumed nonces.
type Verifier struct {
	pubKey    ed25519.PublicKey
	maxTTL    time.Duration
	clockSkew time.Duration
	now       func() time.Time

	mu       sync.Mutex
	consumed map[string]time.Time
}

// NewVerifier creates a Verifier pinned to pubKey (may be nil to fail closed on
// all approval tokens).
func NewVerifier(pubKey ed25519.PublicKey, maxTTL, clockSkew time.Duration) *Verifier {
	if maxTTL <= 0 || maxTTL > DefaultMaxTTL {
		maxTTL = DefaultMaxTTL
	}
	if clockSkew < 0 || clockSkew > DefaultClockSkew {
		clockSkew = DefaultClockSkew
	}
	var pinned ed25519.PublicKey
	if len(pubKey) == ed25519.PublicKeySize {
		pinned = append(ed25519.PublicKey(nil), pubKey...)
	}
	return &Verifier{
		pubKey:    pinned,
		maxTTL:    maxTTL,
		clockSkew: clockSkew,
		now:       time.Now,
		consumed:  make(map[string]time.Time),
	}
}

// SetClock overrides the wall clock (intended for deterministic tests).
func (v *Verifier) SetClock(fn func() time.Time) {
	if fn != nil {
		v.now = fn
	}
}

// ConsumedNonceCount returns the number of burned nonces currently tracked.
func (v *Verifier) ConsumedNonceCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.consumed)
}

// VerifyWithoutBurn verifies (1) Ed25519 signature, (2) domain_sep, (3) TTL &
// clock bounds, and (4) exact request binding WITHOUT reading or mutating the
// consumed-nonce store.
func (v *Verifier) VerifyWithoutBurn(tok *Token, bind BindingRequest) (*VerifiedToken, string, string) {
	if tok == nil {
		return nil, lattice.RuleInvalidApprovalSignature, "missing approval token"
	}
	if len(v.pubKey) != ed25519.PublicKeySize {
		return nil, lattice.RuleInvalidApprovalSignature, "approver public key not configured"
	}

	// Step 1: Verify Ed25519 signature over "tg-approval-v1\x00" || JCS(payload) FIRST.
	sig, err := ParseSignature(tok.Signature)
	if err != nil {
		return nil, lattice.RuleInvalidApprovalSignature, err.Error()
	}
	canonical, err := jcs.Marshal(tok.Payload)
	if err != nil {
		return nil, lattice.RuleInvalidApprovalSignature, fmt.Sprintf("canonicalize approval payload: %v", err)
	}
	signingInput := make([]byte, 0, len(DomainSep)+1+len(canonical))
	signingInput = append(signingInput, DomainSep...)
	signingInput = append(signingInput, 0x00)
	signingInput = append(signingInput, canonical...)

	if !ed25519.Verify(v.pubKey, signingInput, sig) {
		return nil, lattice.RuleInvalidApprovalSignature, "invalid Ed25519 approval signature"
	}

	// Step 2: Check domain separator & TTL/clock bounds.
	if tok.Payload.DomainSep != DomainSep {
		return nil, lattice.RuleApprovalBindingMismatch, fmt.Sprintf("unexpected domain_sep %q", tok.Payload.DomainSep)
	}

	issuedAt, err := parseTimestamp(tok.Payload.IssuedAt)
	if err != nil {
		return nil, lattice.RuleApprovalExpiredOrTTLExceeded, fmt.Sprintf("invalid issued_at: %v", err)
	}
	expiresAt, err := parseTimestamp(tok.Payload.ExpiresAt)
	if err != nil {
		return nil, lattice.RuleApprovalExpiredOrTTLExceeded, fmt.Sprintf("invalid expires_at: %v", err)
	}
	if !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > v.maxTTL {
		return nil, lattice.RuleApprovalExpiredOrTTLExceeded, "approval TTL invalid or exceeds 300s"
	}
	now := v.now().UTC()
	if now.After(expiresAt) {
		return nil, lattice.RuleApprovalExpiredOrTTLExceeded, "approval token expired"
	}
	if issuedAt.After(now.Add(v.clockSkew)) {
		return nil, lattice.RuleApprovalExpiredOrTTLExceeded, "approval issued_at exceeds future clock skew"
	}

	// Step 3: Exact binding verification.
	if tok.Payload.ApprovalNonce == "" || tok.Payload.ApproverID == "" {
		return nil, lattice.RuleApprovalBindingMismatch, "approval_nonce and approver_id must be non-empty"
	}
	if tok.Payload.TenantID != bind.TenantID ||
		tok.Payload.SessionID != bind.SessionID ||
		tok.Payload.ToolName != bind.ToolName ||
		tok.Payload.ToolVersion != bind.ToolVersion {
		return nil, lattice.RuleApprovalBindingMismatch, "approval identity or tool binding mismatch"
	}
	if len(tok.Payload.ArgsJCSSHA256) != len(bind.ArgsJCSSHA256) ||
		subtle.ConstantTimeCompare([]byte(tok.Payload.ArgsJCSSHA256), []byte(bind.ArgsJCSSHA256)) != 1 {
		return nil, lattice.RuleApprovalBindingMismatch, "approval args_jcs_sha256 mismatch"
	}

	return &VerifiedToken{Payload: tok.Payload, ExpiresAt: expiresAt}, "", ""
}

// BurnNonce prunes expired nonces (past expires_at + clockSkew), then atomically
// checks and inserts nonce into the consumed-nonce store.
// Returns (RuleNonceAlreadyConsumed, msg) if the nonce was previously used.
func (v *Verifier) BurnNonce(nonce string, expiresAt time.Time) (string, string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now().UTC()
	for k, exp := range v.consumed {
		if now.After(exp.Add(v.clockSkew)) {
			delete(v.consumed, k)
		}
	}
	if _, exists := v.consumed[nonce]; exists {
		return lattice.RuleNonceAlreadyConsumed, fmt.Sprintf("approval nonce %q already consumed", nonce)
	}
	v.consumed[nonce] = expiresAt
	return "", ""
}

// RestoreBurnedNonce inserts a previously burned nonce recovered from durable
// storage, retaining the later expiry bound if already present.
func (v *Verifier) RestoreBurnedNonce(nonce string, expiresAt time.Time) {
	if nonce == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now().UTC()
	if now.After(expiresAt.Add(v.clockSkew)) {
		return
	}
	if prev, exists := v.consumed[nonce]; !exists || expiresAt.After(prev) {
		v.consumed[nonce] = expiresAt
	}
}

// VerifyAndConsume verifies signature, TTL, and binding BEFORE checking or
// mutating the consumed-nonce store, then atomically burns approval_nonce.
func (v *Verifier) VerifyAndConsume(tok *Token, bind BindingRequest) (*Payload, string, string) {
	vt, ruleID, msg := v.VerifyWithoutBurn(tok, bind)
	if ruleID != "" {
		return nil, ruleID, msg
	}
	if ruleID, msg := v.BurnNonce(vt.Payload.ApprovalNonce, vt.ExpiresAt); ruleID != "" {
		return nil, ruleID, msg
	}
	return &vt.Payload, "", ""
}

// Sign creates a domain-separated Ed25519 tg-approval-v1 token.
func Sign(priv ed25519.PrivateKey, payload Payload) (*Token, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("approval: invalid Ed25519 private key size")
	}
	if payload.DomainSep == "" {
		payload.DomainSep = DomainSep
	}
	canonical, err := jcs.Marshal(payload)
	if err != nil {
		return nil, err
	}
	signingInput := make([]byte, 0, len(DomainSep)+1+len(canonical))
	signingInput = append(signingInput, DomainSep...)
	signingInput = append(signingInput, 0x00)
	signingInput = append(signingInput, canonical...)

	sig := ed25519.Sign(priv, signingInput)
	return &Token{
		Payload:   payload,
		Signature: FormatSignature(sig),
	}, nil
}

// FormatPublicKey formats a 32-byte Ed25519 public key as "ed25519:<raw-base64url>".
func FormatPublicKey(pub ed25519.PublicKey) string {
	return PubKeyPrefix + base64.RawURLEncoding.EncodeToString(pub)
}

// ParsePublicKey parses an Ed25519 public key with optional "ed25519:" prefix.
func ParsePublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, PubKeyPrefix)
	if s == "" {
		return nil, errors.New("empty public key")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode public key base64url: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(b))
	}
	return ed25519.PublicKey(b), nil
}

// FormatPrivateKey formats a 64-byte Ed25519 private key as "ed25519-priv:<raw-base64url>".
func FormatPrivateKey(priv ed25519.PrivateKey) string {
	return PrivKeyPrefix + base64.RawURLEncoding.EncodeToString(priv)
}

// ParsePrivateKey parses an Ed25519 private key with optional "ed25519-priv:" prefix.
func ParsePrivateKey(raw string) (ed25519.PrivateKey, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, PrivKeyPrefix)
	if s == "" {
		return nil, errors.New("empty private key")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode private key base64url: %w", err)
	}
	if len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(b))
	}
	return ed25519.PrivateKey(b), nil
}

// LoadPrivateKeyFile reads and parses a private key file.
func LoadPrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", path, err)
	}
	return ParsePrivateKey(string(data))
}

// LoadPublicKeyFile reads and parses a public key file.
func LoadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key %s: %w", path, err)
	}
	return ParsePublicKey(string(data))
}

// FormatSignature encodes a 64-byte Ed25519 signature as "base64url:<raw-base64url>".
func FormatSignature(sig []byte) string {
	return SigPrefix + base64.RawURLEncoding.EncodeToString(sig)
}

// ParseSignature decodes a "base64url:<raw-base64url>" 64-byte Ed25519 signature.
func ParseSignature(raw string) ([]byte, error) {
	if !strings.HasPrefix(raw, SigPrefix) {
		return nil, errors.New("signature missing base64url: prefix")
	}
	enc := strings.TrimPrefix(raw, SigPrefix)
	sig, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, fmt.Errorf("decode signature base64url: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("signature must be %d bytes, got %d", ed25519.SignatureSize, len(sig))
	}
	return sig, nil
}

func parseTimestamp(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}
