// Package receipt constructs, signs, appends, and offline-verifies AER-1 v0.4
// execution receipts with domain-separated JCS Ed25519 signatures and
// per-session SHA-256 Merkle chains.
package receipt

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hamzaimran/taintguard/internal/approval"
	"github.com/hamzaimran/taintguard/internal/jcs"
)

const (
	SchemaVersion       = "0.4"
	DomainSep           = "taintguard-aer1-ed25519-v1"
	CheckpointDomainSep = "taintguard-checkpoint-ed25519-v1"
	HeadFileSuffix      = ".head.json"
	ProvenanceClass     = "sidecar_enforced"
	SignatureAlg        = "Ed25519"
	GenesisHash         = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
)

// CheckpointSession captures the anchored tail state for a single (tenant, session).
type CheckpointSession struct {
	LastSeq      int    `json:"last_seq"`
	LastLeafHash string `json:"last_leaf_hash"`
	MerkleRoot   string `json:"merkle_root"`
}

// UnsignedCheckpoint matches Checkpoint without signature for JCS signing.
type UnsignedCheckpoint struct {
	TotalReceipts int                          `json:"total_receipts"`
	Sessions      map[string]CheckpointSession `json:"sessions"`
}

// Checkpoint is the signed head anchor written atomically to <receipts>.head.json.
type Checkpoint struct {
	TotalReceipts int                          `json:"total_receipts"`
	Sessions      map[string]CheckpointSession `json:"sessions"`
	Signature     Signature                    `json:"signature"`
}

// SessionRecovery holds durable per-session state replayed from existing receipts.
type SessionRecovery struct {
	TenantID         string
	SessionID        string
	TaintState       string
	DeclassifiedBits int
	QuarantineCalls  int
	LastSeq          int
	LastLeafHash     string
	MerkleRoot       string
}

// RecoveredState summarizes durable state replayed from an existing receipt log.
type RecoveredState struct {
	TotalReceipts int
	Sessions      map[string]SessionRecovery
	BurnedNonces  map[string]time.Time // nonce -> receipt created_at timestamp
}

// HeadPath returns the default signed checkpoint path for a receipts JSONL file.
func HeadPath(receiptsPath string) string {
	return receiptsPath + HeadFileSuffix
}

// Tool identifies the tool invocation recorded by an AER-1 receipt.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Scope   string `json:"scope"`
}

// Model identifies the model metadata per AER-1 v0.4.
type Model struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ExecutionContext captures tenant, session, and model metadata.
type ExecutionContext struct {
	TenantID  string `json:"tenant_id"`
	SessionID string `json:"session_id"`
	Model     Model  `json:"model"`
}

// TaintTransition records the monotonic lattice state transition.
type TaintTransition struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Chain binds a receipt sequentially and cryptographically to all prior receipts
// in the same (tenant_id, session_id).
//
// To avoid circular hashing (a full signed receipt hash cannot depend on its own
// signature), workflow_merkle_root in receipt seq=k is the binary SHA-256 Merkle
// root over the preceding finalized leaf hashes [leaf_0, ..., leaf_{k-2}]. For
// seq=1 (zero prior receipts), prev_receipt_hash and workflow_merkle_root are
// both GenesisHash. Every subsequent receipt binds all preceding full signed
// receipts through both prev_receipt_hash and workflow_merkle_root.
type Chain struct {
	Seq                int    `json:"seq"`
	PrevReceiptHash    string `json:"prev_receipt_hash"`
	WorkflowMerkleRoot string `json:"workflow_merkle_root"`
}

// TaintGuardExt carries signed TaintGuard policy, taint, declassification,
// approval, and chain metadata.
type TaintGuardExt struct {
	PolicyMode                   string          `json:"policy_mode"`
	PolicyDecision               string          `json:"policy_decision"`
	RuleID                       string          `json:"rule_id"`
	TaintTransition              TaintTransition `json:"taint_transition"`
	DeclassificationSchemaHash   *string         `json:"declassification_schema_hash"`
	DeclassifiedBitsCharged      int             `json:"declassified_bits_charged"`
	SessionDeclassifiedBitsTotal int             `json:"session_declassified_bits_total"`
	ApprovalNonce                *string         `json:"approval_nonce"`
	ApproverID                   *string         `json:"approver_id"`
	Chain                        Chain           `json:"chain"`
}

// Signature holds the detached domain-separated Ed25519 signature over JCS.
type Signature struct {
	Alg       string `json:"alg"`
	DomainSep string `json:"domain_sep"`
	KeyID     string `json:"key_id"`
	Sig       string `json:"sig"`
}

// UnsignedReceipt matches Receipt without the signature field for signing.
type UnsignedReceipt struct {
	ReceiptSchemaVersion string           `json:"receipt_schema_version"`
	ReceiptID            string           `json:"receipt_id"`
	CreatedAt            string           `json:"created_at"`
	Tool                 Tool             `json:"tool"`
	ProvenanceClass      string           `json:"provenance_class"`
	CanonicalByteLength  int              `json:"canonical_byte_length"`
	InputHash            string           `json:"input_hash"`
	OutputHash           string           `json:"output_hash"`
	MetadataHash         string           `json:"metadata_hash"`
	ExecutionContext     ExecutionContext `json:"execution_context"`
	TaintGuardExt        TaintGuardExt    `json:"taintguard_ext"`
}

// Receipt is a finalized, signed AER-1 v0.4 execution receipt.
type Receipt struct {
	ReceiptSchemaVersion string           `json:"receipt_schema_version"`
	ReceiptID            string           `json:"receipt_id"`
	CreatedAt            string           `json:"created_at"`
	Tool                 Tool             `json:"tool"`
	ProvenanceClass      string           `json:"provenance_class"`
	CanonicalByteLength  int              `json:"canonical_byte_length"`
	InputHash            string           `json:"input_hash"`
	OutputHash           string           `json:"output_hash"`
	MetadataHash         string           `json:"metadata_hash"`
	ExecutionContext     ExecutionContext `json:"execution_context"`
	TaintGuardExt        TaintGuardExt    `json:"taintguard_ext"`
	Signature            Signature        `json:"signature"`
}

type metadataPayload struct {
	ReceiptSchemaVersion string           `json:"receipt_schema_version"`
	ReceiptID            string           `json:"receipt_id"`
	CreatedAt            string           `json:"created_at"`
	Tool                 Tool             `json:"tool"`
	ProvenanceClass      string           `json:"provenance_class"`
	ExecutionContext     ExecutionContext `json:"execution_context"`
	TaintGuardExt        TaintGuardExt    `json:"taintguard_ext"`
}

// EmitInput carries all caller-supplied fields needed to finalize a receipt.
type EmitInput struct {
	Tool                         Tool
	CanonicalByteLength          int
	InputHash                    string
	OutputHash                   string
	TenantID                     string
	SessionID                    string
	Model                        Model
	PolicyMode                   string
	PolicyDecision               string
	RuleID                       string
	TaintFrom                    string
	TaintTo                      string
	DeclassificationSchemaHash   *string
	DeclassifiedBitsCharged      int
	SessionDeclassifiedBitsTotal int
	ApprovalNonce                *string
	ApproverID                   *string
}

type sessionChain struct {
	prevHash string
	leaves   [][32]byte
}

// Store signs receipts and appends them durably to a JSONL file under a mutex.
type Store struct {
	path          string
	keyID         string
	priv          ed25519.PrivateKey
	pub           ed25519.PublicKey
	mu            sync.Mutex
	file          *os.File
	chains        map[string]*sessionChain
	totalReceipts int
	recovered     *RecoveredState
}

// OpenStore opens (or creates) an append-only JSONL receipt store.
// If path already exists and is non-empty (or if <path>.head.json exists),
// OpenStore verifies every existing receipt against the issuer public key and
// replays durable state (chains, taint transitions, burned nonces, declass budget).
func OpenStore(path, keyID string, priv ed25519.PrivateKey) (*Store, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("receipt: invalid Ed25519 private key size")
	}
	if keyID == "" {
		keyID = "tg-sidecar-2026-01"
	}
	pub := priv.Public().(ed25519.PublicKey)

	chains := make(map[string]*sessionChain)
	totalReceipts := 0
	var recovered *RecoveredState

	var f *os.File
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return nil, fmt.Errorf("receipt: mkdir: %w", err)
		}

		needReplay := false
		if info, err := os.Stat(path); err == nil {
			if info.Size() > 0 {
				needReplay = true
			}
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("receipt: stat %s: %w", path, err)
		}
		if _, err := os.Stat(HeadPath(path)); err == nil {
			needReplay = true
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("receipt: stat %s: %w", HeadPath(path), err)
		}

		if needReplay {
			res, err := verifyAndReplayJSONL(path, "", pub)
			if err != nil {
				return nil, fmt.Errorf("receipt: existing log verification failed: %w", err)
			}
			chains = res.chains
			totalReceipts = res.report.Receipts
			recovered = res.recovered
		}

		var err error
		f, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return nil, fmt.Errorf("receipt: open %s: %w", path, err)
		}
	}
	return &Store{
		path:          path,
		keyID:         keyID,
		priv:          append(ed25519.PrivateKey(nil), priv...),
		pub:           pub,
		file:          f,
		chains:        chains,
		totalReceipts: totalReceipts,
		recovered:     recovered,
	}, nil
}

// OpenStoreWithRecovery opens a Store and also returns any RecoveredState replayed
// from an existing receipt log.
func OpenStoreWithRecovery(path, keyID string, priv ed25519.PrivateKey) (*Store, *RecoveredState, error) {
	s, err := OpenStore(path, keyID, priv)
	if err != nil {
		return nil, nil, err
	}
	return s, s.Recovered(), nil
}

// Recovered returns a copy of the durable state replayed when OpenStore opened
// an existing receipt log, or nil if the store started empty.
func (s *Store) Recovered() *RecoveredState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recovered == nil {
		return nil
	}
	out := &RecoveredState{
		TotalReceipts: s.recovered.TotalReceipts,
		Sessions:      make(map[string]SessionRecovery, len(s.recovered.Sessions)),
		BurnedNonces:  make(map[string]time.Time, len(s.recovered.BurnedNonces)),
	}
	for k, v := range s.recovered.Sessions {
		out.Sessions[k] = v
	}
	for k, v := range s.recovered.BurnedNonces {
		out.BurnedNonces[k] = v
	}
	return out
}

// Close flushes and closes the underlying JSONL file if open.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

// Emit builds, chains, hashes, signs, and durably appends an AER-1 v0.4 receipt.
func (s *Store) Emit(in EmitInput) (*Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := in.TenantID + "\x00" + in.SessionID
	ch, ok := s.chains[key]
	if !ok {
		ch = &sessionChain{prevHash: GenesisHash}
		s.chains[key] = ch
	}

	seq := len(ch.leaves) + 1
	merkleRoot := ComputeMerkleRoot(ch.leaves)
	rcptID, err := randomPrefixedID("rcpt_")
	if err != nil {
		return nil, err
	}

	unsigned := UnsignedReceipt{
		ReceiptSchemaVersion: SchemaVersion,
		ReceiptID:            rcptID,
		CreatedAt:            time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Tool:                 in.Tool,
		ProvenanceClass:      ProvenanceClass,
		CanonicalByteLength:  in.CanonicalByteLength,
		InputHash:            in.InputHash,
		OutputHash:           in.OutputHash,
		ExecutionContext: ExecutionContext{
			TenantID:  in.TenantID,
			SessionID: in.SessionID,
			Model:     in.Model,
		},
		TaintGuardExt: TaintGuardExt{
			PolicyMode:                   in.PolicyMode,
			PolicyDecision:               in.PolicyDecision,
			RuleID:                       in.RuleID,
			TaintTransition:              TaintTransition{From: in.TaintFrom, To: in.TaintTo},
			DeclassificationSchemaHash:   cloneStringPtr(in.DeclassificationSchemaHash),
			DeclassifiedBitsCharged:      in.DeclassifiedBitsCharged,
			SessionDeclassifiedBitsTotal: in.SessionDeclassifiedBitsTotal,
			ApprovalNonce:                cloneStringPtr(in.ApprovalNonce),
			ApproverID:                   cloneStringPtr(in.ApproverID),
			Chain: Chain{
				Seq:                seq,
				PrevReceiptHash:    ch.prevHash,
				WorkflowMerkleRoot: merkleRoot,
			},
		},
	}

	metaHash, err := ComputeMetadataHash(unsigned)
	if err != nil {
		return nil, err
	}
	unsigned.MetadataHash = metaHash

	sigBytes, err := signUnsigned(s.priv, unsigned)
	if err != nil {
		return nil, err
	}

	full := Receipt{
		ReceiptSchemaVersion: unsigned.ReceiptSchemaVersion,
		ReceiptID:            unsigned.ReceiptID,
		CreatedAt:            unsigned.CreatedAt,
		Tool:                 unsigned.Tool,
		ProvenanceClass:      unsigned.ProvenanceClass,
		CanonicalByteLength:  unsigned.CanonicalByteLength,
		InputHash:            unsigned.InputHash,
		OutputHash:           unsigned.OutputHash,
		MetadataHash:         unsigned.MetadataHash,
		ExecutionContext:     unsigned.ExecutionContext,
		TaintGuardExt:        unsigned.TaintGuardExt,
		Signature: Signature{
			Alg:       SignatureAlg,
			DomainSep: DomainSep,
			KeyID:     s.keyID,
			Sig:       approval.FormatSignature(sigBytes),
		},
	}

	canonicalFull, err := jcs.Marshal(full)
	if err != nil {
		return nil, err
	}
	rawLeaf := sha256.Sum256(canonicalFull)
	leafHash := "sha256:" + hex.EncodeToString(rawLeaf[:])

	if s.file != nil {
		line := append(canonicalFull, '\n')
		if _, err := s.file.Write(line); err != nil {
			return nil, fmt.Errorf("receipt: append: %w", err)
		}
		if err := s.file.Sync(); err != nil {
			return nil, fmt.Errorf("receipt: sync: %w", err)
		}
	}

	ch.prevHash = leafHash
	ch.leaves = append(ch.leaves, rawLeaf)
	s.totalReceipts++
	if s.path != "" {
		if err := s.writeCheckpointLocked(); err != nil {
			return nil, fmt.Errorf("receipt: write checkpoint: %w", err)
		}
	}
	return &full, nil
}

func (s *Store) writeCheckpointLocked() error {
	sessions := make(map[string]CheckpointSession, len(s.chains))
	for k, ch := range s.chains {
		sessions[k] = CheckpointSession{
			LastSeq:      len(ch.leaves),
			LastLeafHash: ch.prevHash,
			MerkleRoot:   ComputeMerkleRoot(ch.leaves),
		}
	}
	unsigned := UnsignedCheckpoint{
		TotalReceipts: s.totalReceipts,
		Sessions:      sessions,
	}
	canonicalUnsigned, err := jcs.Marshal(unsigned)
	if err != nil {
		return err
	}
	msg := make([]byte, 0, len(CheckpointDomainSep)+1+len(canonicalUnsigned))
	msg = append(msg, CheckpointDomainSep...)
	msg = append(msg, 0x00)
	msg = append(msg, canonicalUnsigned...)
	sigBytes := ed25519.Sign(s.priv, msg)

	cp := Checkpoint{
		TotalReceipts: unsigned.TotalReceipts,
		Sessions:      unsigned.Sessions,
		Signature: Signature{
			Alg:       SignatureAlg,
			DomainSep: CheckpointDomainSep,
			KeyID:     s.keyID,
			Sig:       approval.FormatSignature(sigBytes),
		},
	}
	data, err := jcs.Marshal(cp)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	headPath := HeadPath(s.path)
	dir := filepath.Dir(headPath)
	tmp, err := os.CreateTemp(dir, ".head-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, headPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ComputeMetadataHash computes sha256(JCS({schema,id,created_at,tool,provenance,ctx,ext})).
func ComputeMetadataHash(u UnsignedReceipt) (string, error) {
	mp := metadataPayload{
		ReceiptSchemaVersion: u.ReceiptSchemaVersion,
		ReceiptID:            u.ReceiptID,
		CreatedAt:            u.CreatedAt,
		Tool:                 u.Tool,
		ProvenanceClass:      u.ProvenanceClass,
		ExecutionContext:     u.ExecutionContext,
		TaintGuardExt:        u.TaintGuardExt,
	}
	hash, _, err := jcs.HashValue(mp)
	return hash, err
}

// ComputeMerkleRoot computes the binary SHA-256 Merkle root over raw 32-byte
// receipt leaf hashes: leaf_i = sha256(0x00 || rawLeaf_i),
// node = sha256(0x01 || left || right), duplicating the last node on odd levels.
// An empty slice returns GenesisHash.
func ComputeMerkleRoot(rawLeaves [][32]byte) string {
	if len(rawLeaves) == 0 {
		return GenesisHash
	}
	level := make([][32]byte, len(rawLeaves))
	for i, lf := range rawLeaves {
		h := sha256.New()
		h.Write([]byte{0x00})
		h.Write(lf[:])
		h.Sum(level[i][:0])
	}
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([][32]byte, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			h := sha256.New()
			h.Write([]byte{0x01})
			h.Write(level[i][:])
			h.Write(level[i+1][:])
			h.Sum(next[i/2][:0])
		}
		level = next
	}
	return "sha256:" + hex.EncodeToString(level[0][:])
}

func signUnsigned(priv ed25519.PrivateKey, u UnsignedReceipt) ([]byte, error) {
	canonical, err := jcs.Marshal(u)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 0, len(DomainSep)+1+len(canonical))
	msg = append(msg, DomainSep...)
	msg = append(msg, 0x00)
	msg = append(msg, canonical...)
	return ed25519.Sign(priv, msg), nil
}

// VerifyReport summarizes offline verification of a receipts JSONL file.
type VerifyReport struct {
	Valid    bool
	Receipts int
	Sessions int
}

type replayResult struct {
	report    *VerifyReport
	chains    map[string]*sessionChain
	recovered *RecoveredState
}

// VerifyJSONLFile verifies every receipt line's schema, Ed25519 signature,
// metadata_hash, per-session seq & prev_receipt_hash continuity, and recomputed
// workflow_merkle_root. It rejects unexpected blank lines and automatically
// verifies <path>.head.json if it exists alongside the JSONL file.
func VerifyJSONLFile(path string, pubKey ed25519.PublicKey) (*VerifyReport, error) {
	return VerifyJSONLFileWithHead(path, "", pubKey)
}

// VerifyJSONLFileWithHead verifies a receipts JSONL file and its signed
// checkpoint anchor. If headPath is non-empty, that checkpoint file MUST exist
// and verify. If headPath is empty, <path>.head.json is verified when present.
func VerifyJSONLFileWithHead(path, headPath string, pubKey ed25519.PublicKey) (*VerifyReport, error) {
	res, err := verifyAndReplayJSONL(path, headPath, pubKey)
	if err != nil {
		return nil, err
	}
	return res.report, nil
}

func verifyAndReplayJSONL(path, headPath string, pubKey ed25519.PublicKey) (*replayResult, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, errors.New("receipt: invalid Ed25519 public key size")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("receipt: open %s: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Allow up to 4 MiB per JSONL line.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	chains := make(map[string]*sessionChain)
	recovered := &RecoveredState{
		Sessions:     make(map[string]SessionRecovery),
		BurnedNonces: make(map[string]time.Time),
	}
	lineNo := 0
	count := 0

	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			return nil, fmt.Errorf("line %d: unexpected blank line", lineNo)
		}
		count++

		if err := jcs.RejectDuplicateKeys(line); err != nil {
			return nil, fmt.Errorf("line %d: malformed JSON: %w", lineNo, err)
		}

		var rcpt Receipt
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		dec.UseNumber()
		if err := dec.Decode(&rcpt); err != nil {
			return nil, fmt.Errorf("line %d: decode receipt: %w", lineNo, err)
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return nil, fmt.Errorf("line %d: trailing data after receipt JSON", lineNo)
		}

		if err := verifySingleReceipt(&rcpt, pubKey, chains); err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", lineNo, rcpt.ReceiptID, err)
		}

		// Accumulate durable state for crash/restart replay.
		key := rcpt.ExecutionContext.TenantID + "\x00" + rcpt.ExecutionContext.SessionID
		sr := recovered.Sessions[key]
		sr.TenantID = rcpt.ExecutionContext.TenantID
		sr.SessionID = rcpt.ExecutionContext.SessionID
		sr.TaintState = joinTaintStateName(sr.TaintState, rcpt.TaintGuardExt.TaintTransition.To)
		if rcpt.TaintGuardExt.SessionDeclassifiedBitsTotal > sr.DeclassifiedBits {
			sr.DeclassifiedBits = rcpt.TaintGuardExt.SessionDeclassifiedBitsTotal
		}
		if rcpt.Tool.Name == "quarantine.extract" && rcpt.TaintGuardExt.PolicyDecision == "ALLOW" {
			sr.QuarantineCalls++
		}
		ch := chains[key]
		sr.LastSeq = len(ch.leaves)
		sr.LastLeafHash = ch.prevHash
		sr.MerkleRoot = ComputeMerkleRoot(ch.leaves)
		recovered.Sessions[key] = sr

		if rcpt.TaintGuardExt.ApprovalNonce != nil && *rcpt.TaintGuardExt.ApprovalNonce != "" {
			nonce := *rcpt.TaintGuardExt.ApprovalNonce
			ts := parseReceiptTime(rcpt.CreatedAt)
			if prev, exists := recovered.BurnedNonces[nonce]; !exists || ts.After(prev) {
				recovered.BurnedNonces[nonce] = ts
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("receipt: scan %s: %w", path, err)
	}
	if count == 0 {
		return nil, errors.New("receipt: no receipts found in file")
	}
	recovered.TotalReceipts = count

	targetHead := headPath
	if targetHead == "" {
		candidate := HeadPath(path)
		if _, err := os.Stat(candidate); err == nil {
			targetHead = candidate
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("receipt: stat checkpoint %s: %w", candidate, err)
		}
	}
	if targetHead != "" {
		if err := verifyCheckpointFile(targetHead, pubKey, count, chains); err != nil {
			return nil, fmt.Errorf("checkpoint %s: %w", targetHead, err)
		}
	}

	return &replayResult{
		report: &VerifyReport{
			Valid:    true,
			Receipts: count,
			Sessions: len(chains),
		},
		chains:    chains,
		recovered: recovered,
	}, nil
}

func verifyCheckpointFile(path string, pubKey ed25519.PublicKey, totalCount int, chains map[string]*sessionChain) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return errors.New("empty checkpoint file")
	}
	if err := jcs.RejectDuplicateKeys(raw); err != nil {
		return fmt.Errorf("malformed JSON: %w", err)
	}
	var cp Checkpoint
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&cp); err != nil {
		return fmt.Errorf("decode checkpoint: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data after checkpoint JSON")
	}
	if cp.Signature.Alg != SignatureAlg || cp.Signature.DomainSep != CheckpointDomainSep {
		return errors.New("invalid checkpoint signature alg or domain_sep")
	}
	sigBytes, err := approval.ParseSignature(cp.Signature.Sig)
	if err != nil {
		return fmt.Errorf("invalid checkpoint signature encoding: %w", err)
	}
	if cp.Sessions == nil {
		return errors.New("checkpoint missing sessions map")
	}

	unsigned := UnsignedCheckpoint{
		TotalReceipts: cp.TotalReceipts,
		Sessions:      cp.Sessions,
	}
	canonicalUnsigned, err := jcs.Marshal(unsigned)
	if err != nil {
		return fmt.Errorf("canonicalize checkpoint: %w", err)
	}
	msg := make([]byte, 0, len(CheckpointDomainSep)+1+len(canonicalUnsigned))
	msg = append(msg, CheckpointDomainSep...)
	msg = append(msg, 0x00)
	msg = append(msg, canonicalUnsigned...)
	if !ed25519.Verify(pubKey, msg, sigBytes) {
		return errors.New("Ed25519 checkpoint signature verification failed")
	}

	if cp.TotalReceipts != totalCount {
		return fmt.Errorf("total_receipts mismatch: log has %d, checkpoint expects %d (possible tail truncation)", totalCount, cp.TotalReceipts)
	}
	if len(cp.Sessions) != len(chains) {
		return fmt.Errorf("session count mismatch: log has %d, checkpoint expects %d", len(chains), len(cp.Sessions))
	}
	for k, want := range cp.Sessions {
		ch, ok := chains[k]
		if !ok {
			return fmt.Errorf("session %q missing from receipt log", k)
		}
		gotSeq := len(ch.leaves)
		if gotSeq != want.LastSeq {
			return fmt.Errorf("session %q last_seq mismatch: log has %d, checkpoint expects %d", k, gotSeq, want.LastSeq)
		}
		if ch.prevHash != want.LastLeafHash {
			return fmt.Errorf("session %q last_leaf_hash mismatch: log has %s, checkpoint expects %s", k, ch.prevHash, want.LastLeafHash)
		}
		gotRoot := ComputeMerkleRoot(ch.leaves)
		if gotRoot != want.MerkleRoot {
			return fmt.Errorf("session %q merkle_root mismatch: log has %s, checkpoint expects %s", k, gotRoot, want.MerkleRoot)
		}
	}
	return nil
}

func taintStateMask(s string) uint8 {
	switch s {
	case "PRIV":
		return 1
	case "UNTRUSTED":
		return 2
	case "TAINTED_PRIV":
		return 3
	default:
		return 0
	}
}

func joinTaintStateName(a, b string) string {
	switch taintStateMask(a) | taintStateMask(b) {
	case 1:
		return "PRIV"
	case 2:
		return "UNTRUSTED"
	case 3:
		return "TAINTED_PRIV"
	default:
		return "CLEAN"
	}
}

func parseReceiptTime(s string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Now().UTC()
}

func verifySingleReceipt(r *Receipt, pubKey ed25519.PublicKey, chains map[string]*sessionChain) error {
	if r.ReceiptSchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported receipt_schema_version %q", r.ReceiptSchemaVersion)
	}
	if r.ReceiptID == "" || r.CreatedAt == "" {
		return errors.New("missing receipt_id or created_at")
	}
	if r.ProvenanceClass != ProvenanceClass {
		return fmt.Errorf("invalid provenance_class %q", r.ProvenanceClass)
	}
	if r.CanonicalByteLength < 0 {
		return errors.New("negative canonical_byte_length")
	}
	if !IsValidSHA256Prefixed(r.InputHash) || !IsValidSHA256Prefixed(r.OutputHash) || !IsValidSHA256Prefixed(r.MetadataHash) {
		return errors.New("invalid sha256 digest format")
	}
	if r.Signature.Alg != SignatureAlg || r.Signature.DomainSep != DomainSep {
		return errors.New("invalid signature alg or domain_sep")
	}
	sigBytes, err := approval.ParseSignature(r.Signature.Sig)
	if err != nil {
		return fmt.Errorf("invalid signature encoding: %w", err)
	}

	unsigned := UnsignedReceipt{
		ReceiptSchemaVersion: r.ReceiptSchemaVersion,
		ReceiptID:            r.ReceiptID,
		CreatedAt:            r.CreatedAt,
		Tool:                 r.Tool,
		ProvenanceClass:      r.ProvenanceClass,
		CanonicalByteLength:  r.CanonicalByteLength,
		InputHash:            r.InputHash,
		OutputHash:           r.OutputHash,
		MetadataHash:         r.MetadataHash,
		ExecutionContext:     r.ExecutionContext,
		TaintGuardExt:        r.TaintGuardExt,
	}

	// 1. Verify domain-separated JCS Ed25519 signature.
	canonicalUnsigned, err := jcs.Marshal(unsigned)
	if err != nil {
		return fmt.Errorf("canonicalize unsigned receipt: %w", err)
	}
	signingInput := make([]byte, 0, len(DomainSep)+1+len(canonicalUnsigned))
	signingInput = append(signingInput, DomainSep...)
	signingInput = append(signingInput, 0x00)
	signingInput = append(signingInput, canonicalUnsigned...)
	if !ed25519.Verify(pubKey, signingInput, sigBytes) {
		return errors.New("Ed25519 signature verification failed")
	}

	// 2. Verify metadata_hash integrity.
	expectedMetaHash, err := ComputeMetadataHash(unsigned)
	if err != nil {
		return fmt.Errorf("compute metadata_hash: %w", err)
	}
	if r.MetadataHash != expectedMetaHash {
		return fmt.Errorf("metadata_hash mismatch: got %s want %s", r.MetadataHash, expectedMetaHash)
	}

	// 3. Verify per-session seq, prev_receipt_hash, and workflow_merkle_root.
	key := r.ExecutionContext.TenantID + "\x00" + r.ExecutionContext.SessionID
	ch, ok := chains[key]
	if !ok {
		ch = &sessionChain{prevHash: GenesisHash}
		chains[key] = ch
	}
	expectedSeq := len(ch.leaves) + 1
	if r.TaintGuardExt.Chain.Seq != expectedSeq {
		return fmt.Errorf("chain seq gap/mismatch: got %d want %d", r.TaintGuardExt.Chain.Seq, expectedSeq)
	}
	if r.TaintGuardExt.Chain.PrevReceiptHash != ch.prevHash {
		return fmt.Errorf("prev_receipt_hash mismatch: got %s want %s", r.TaintGuardExt.Chain.PrevReceiptHash, ch.prevHash)
	}
	expectedRoot := ComputeMerkleRoot(ch.leaves)
	if r.TaintGuardExt.Chain.WorkflowMerkleRoot != expectedRoot {
		return fmt.Errorf("workflow_merkle_root mismatch: got %s want %s", r.TaintGuardExt.Chain.WorkflowMerkleRoot, expectedRoot)
	}

	// Advance session chain using full signed receipt leaf hash.
	canonicalFull, err := jcs.Marshal(r)
	if err != nil {
		return fmt.Errorf("canonicalize full receipt: %w", err)
	}
	rawLeaf := sha256.Sum256(canonicalFull)
	ch.prevHash = "sha256:" + hex.EncodeToString(rawLeaf[:])
	ch.leaves = append(ch.leaves, rawLeaf)
	return nil
}

// IsValidSHA256Prefixed checks exact format "sha256:" + 64 lowercase hex chars.
func IsValidSHA256Prefixed(s string) bool {
	if !strings.HasPrefix(s, "sha256:") || len(s) != 71 {
		return false
	}
	for i := 7; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func randomPrefixedID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("receipt: rand: %w", err)
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
