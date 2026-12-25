// Package server exposes the TaintGuard v0.1 HTTP sidecar API:
// GET /healthz, POST /v1/evaluate, POST /v1/commit, POST /v1/declassify.
package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hamzaimran/taintguard/internal/approval"
	"github.com/hamzaimran/taintguard/internal/declassify"
	"github.com/hamzaimran/taintguard/internal/jcs"
	"github.com/hamzaimran/taintguard/internal/lattice"
	"github.com/hamzaimran/taintguard/internal/policy"
	"github.com/hamzaimran/taintguard/internal/receipt"
)

const (
	maxBodyBytes     = 1 << 20 // 1 MiB
	defaultKeyID     = "tg-sidecar-2026-01"
	declassifyVer    = "1.0.0"
	declassifyScope  = "DECLASSIFY"
	unknownToolScope = "UNKNOWN"
)

var emptySHA256 = jcs.SHA256Prefixed(nil)

// Config configures a Server instance.
type Config struct {
	Policy   *policy.Policy
	KeyID    string
	Receipts *receipt.Store
	Verifier *approval.Verifier
}

type execTicket struct {
	tenantID            string
	sessionID           string
	tool                receipt.Tool
	model               receipt.Model
	inputHash           string
	canonicalByteLength int
	prevState           lattice.State
	nextState           lattice.State
	ruleID              string
	approvalNonce       *string
	approverID          *string
	committed           bool
}

// Server serves the TaintGuard sidecar HTTP API.
type Server struct {
	pol      *policy.Policy
	keyID    string
	lattice  *lattice.Engine
	decl     *declassify.Tracker
	verifier *approval.Verifier
	receipts *receipt.Store

	ticketMu sync.Mutex
	tickets  map[string]*execTicket

	sessMuLock sync.Mutex
	sessMus    map[string]*sync.Mutex

	mux *http.ServeMux
}

// ValidateListenAddr enforces default-deny on non-loopback HTTP bind addresses.
// Only 127.0.0.0/8, ::1, and localhost are accepted unless allowNonLoopback is true.
func ValidateListenAddr(addr string, allowNonLoopback bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("invalid listen address %q: port is required", addr)
	}
	if allowNonLoopback {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to bind non-loopback address %q (use --allow-non-loopback to override)", addr)
}

// New constructs a Server from Config and replays any durable state recovered
// from cfg.Receipts so restarts never reset taint, nonces, or declass budgets.
func New(cfg Config) (*Server, error) {
	if cfg.Policy == nil {
		return nil, errors.New("server: policy is required")
	}
	if err := cfg.Policy.Validate(); err != nil {
		return nil, err
	}
	if cfg.Receipts == nil {
		return nil, errors.New("server: receipt store is required")
	}
	lat, err := lattice.New(cfg.Policy.Mode)
	if err != nil {
		return nil, err
	}
	ver := cfg.Verifier
	if ver == nil {
		ver = approval.NewVerifier(
			nil,
			time.Duration(cfg.Policy.Approval.MaxTTLSeconds)*time.Second,
			time.Duration(cfg.Policy.Approval.ClockSkewSeconds)*time.Second,
		)
	}
	decl := declassify.NewTracker(cfg.Policy.Declassification)
	if rec := cfg.Receipts.Recovered(); rec != nil {
		for _, sr := range rec.Sessions {
			lat.Advance(sr.TenantID, sr.SessionID, lattice.State(sr.TaintState))
			decl.RestoreSession(sr.TenantID, sr.SessionID, sr.DeclassifiedBits, sr.QuarantineCalls)
		}
		maxTTL := time.Duration(cfg.Policy.Approval.MaxTTLSeconds) * time.Second
		if maxTTL <= 0 || maxTTL > approval.DefaultMaxTTL {
			maxTTL = approval.DefaultMaxTTL
		}
		clockSkew := time.Duration(cfg.Policy.Approval.ClockSkewSeconds) * time.Second
		if clockSkew < 0 || clockSkew > approval.DefaultClockSkew {
			clockSkew = approval.DefaultClockSkew
		}
		for nonce, createdAt := range rec.BurnedNonces {
			ver.RestoreBurnedNonce(nonce, createdAt.Add(maxTTL+clockSkew))
		}
	}
	keyID := cfg.KeyID
	if keyID == "" {
		keyID = defaultKeyID
	}

	s := &Server{
		pol:      cfg.Policy,
		keyID:    keyID,
		lattice:  lat,
		decl:     decl,
		verifier: ver,
		receipts: cfg.Receipts,
		tickets:  make(map[string]*execTicket),
		sessMus:  make(map[string]*sync.Mutex),
		mux:      http.NewServeMux(),
	}
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/v1/evaluate", s.handleEvaluate)
	s.mux.HandleFunc("/v1/commit", s.handleCommit)
	s.mux.HandleFunc("/v1/declassify", s.handleDeclassify)
	return s, nil
}

// Handler returns the server's HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.mux
}

// Verifier returns the approval verifier (useful for security assertions).
func (s *Server) Verifier() *approval.Verifier {
	return s.verifier
}

func (s *Server) sessionMutex(tenantID, sessionID string) *sync.Mutex {
	key := tenantID + "\x00" + sessionID
	s.sessMuLock.Lock()
	defer s.sessMuLock.Unlock()
	m, ok := s.sessMus[key]
	if !ok {
		m = &sync.Mutex{}
		s.sessMus[key] = m
	}
	return m
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "GET required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":      "ok",
		"policy_mode": s.pol.Mode,
		"key_id":      s.keyID,
	})
}

// EvaluateRequest matches docs/CONTRACT_v0.1.md. No effect_class field exists,
// so strict JSON decoding rejects any caller-supplied effect_class with HTTP 400.
type EvaluateRequest struct {
	TenantID      string          `json:"tenant_id"`
	SessionID     string          `json:"session_id"`
	ToolName      string          `json:"tool_name"`
	Args          map[string]any  `json:"args"`
	Model         receipt.Model   `json:"model"`
	ApprovalToken *approval.Token `json:"approval_token,omitempty"`
}

// EvaluateResponse is returned by POST /v1/evaluate.
type EvaluateResponse struct {
	Decision     string           `json:"decision"`
	RuleID       string           `json:"rule_id"`
	PrevState    lattice.State    `json:"prev_state"`
	NextState    lattice.State    `json:"next_state"`
	ExecTicketID string           `json:"exec_ticket_id"`
	LatencyMS    float64          `json:"latency_ms"`
	Receipt      *receipt.Receipt `json:"receipt"`
}

func (s *Server) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST required")
		return
	}

	var req EvaluateRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if err := validateIdentifier("tenant_id", req.TenantID); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if err := validateIdentifier("session_id", req.SessionID); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if err := validateIdentifier("tool_name", req.ToolName); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if req.Args == nil {
		req.Args = map[string]any{}
	}
	model := normalizeModel(req.Model)

	argsHash, canonicalArgs, err := jcs.HashValue(req.Args)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGS", fmt.Sprintf("canonicalize args: %v", err))
		return
	}
	canonLen := len(canonicalArgs)

	sm := s.sessionMutex(req.TenantID, req.SessionID)
	sm.Lock()
	defer sm.Unlock()

	curState := s.lattice.State(req.TenantID, req.SessionID)
	bitsTotal, _ := s.decl.SessionUsage(req.TenantID, req.SessionID)

	emitDeny := func(decision, ruleID string, tool receipt.Tool, nonce, approver *string) {
		rcpt, err := s.receipts.Emit(receipt.EmitInput{
			Tool:                         tool,
			CanonicalByteLength:          canonLen,
			InputHash:                    argsHash,
			OutputHash:                   emptySHA256,
			TenantID:                     req.TenantID,
			SessionID:                    req.SessionID,
			Model:                        model,
			PolicyMode:                   s.pol.Mode,
			PolicyDecision:               decision,
			RuleID:                       ruleID,
			TaintFrom:                    string(curState),
			TaintTo:                      string(curState),
			SessionDeclassifiedBitsTotal: bitsTotal,
			ApprovalNonce:                nonce,
			ApproverID:                   approver,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "RECEIPT_ERROR", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, EvaluateResponse{
			Decision:     decision,
			RuleID:       ruleID,
			PrevState:    curState,
			NextState:    curState,
			ExecTicketID: "",
			LatencyMS:    elapsedMS(start),
			Receipt:      rcpt,
		})
	}

	// 1. Authoritative policy registry lookup (unknown tools fail closed).
	toolPol, ok := s.pol.LookupTool(req.ToolName)
	if !ok {
		emitDeny(
			lattice.DecisionDeny,
			lattice.RuleUnknownTool,
			receipt.Tool{Name: req.ToolName, Version: "unknown", Scope: unknownToolScope},
			nil,
			nil,
		)
		return
	}
	toolMeta := receipt.Tool{Name: toolPol.Name, Version: toolPol.Version, Scope: toolPol.EffectClass}

	// 2. If a step-up approval token is presented, verify Ed25519 signature, TTL,
	// and exact request binding BEFORE touching the consumed-nonce store.
	var verifiedTok *approval.VerifiedToken
	if req.ApprovalToken != nil {
		vt, ruleID, _ := s.verifier.VerifyWithoutBurn(req.ApprovalToken, approval.BindingRequest{
			TenantID:      req.TenantID,
			SessionID:     req.SessionID,
			ToolName:      toolPol.Name,
			ToolVersion:   toolPol.Version,
			ArgsJCSSHA256: argsHash,
		})
		if ruleID != "" {
			emitDeny(lattice.DecisionDeny, ruleID, toolMeta, nil, nil)
			return
		}
		verifiedTok = vt
	}

	// 3. Evaluate monotonic lattice transition and static argument bounds.
	latRes := s.lattice.Evaluate(req.TenantID, req.SessionID, toolPol.EffectClass)
	boundRes := policy.CheckArgBounds(toolPol, req.Args)

	// Hard non-overridable blocks (strict Rule-of-Two or invalid/hard_max args).
	// Do NOT burn a valid approval nonce on a hard block.
	if latRes.Decision != lattice.DecisionAllow && !latRes.Overridable {
		emitDeny(latRes.Decision, latRes.RuleID, toolMeta, nil, nil)
		return
	}
	if boundRes.Status == policy.BoundDeny {
		emitDeny(lattice.DecisionDeny, lattice.RuleArgBoundExceeded, toolMeta, nil, nil)
		return
	}

	needsApproval := latRes.Decision != lattice.DecisionAllow || boundRes.Status == policy.BoundRequireApproval
	finalRule := lattice.RulePolicyAllow
	var approvalNonce, approverID *string

	if needsApproval && verifiedTok == nil {
		if latRes.Decision != lattice.DecisionAllow {
			emitDeny(latRes.Decision, latRes.RuleID, toolMeta, nil, nil)
		} else {
			emitDeny(lattice.DecisionRequireApproval, lattice.RuleArgBoundExceeded, toolMeta, nil, nil)
		}
		return
	}

	// 4. Phase-1 crash-safety invariant: atomically burn any verified approval nonce
	// AND monotonically advance session taint BEFORE returning ALLOW + exec_ticket_id.
	if verifiedTok != nil {
		if ruleID, _ := s.verifier.BurnNonce(verifiedTok.Payload.ApprovalNonce, verifiedTok.ExpiresAt); ruleID != "" {
			n := verifiedTok.Payload.ApprovalNonce
			a := verifiedTok.Payload.ApproverID
			emitDeny(lattice.DecisionDeny, ruleID, toolMeta, &n, &a)
			return
		}
		n := verifiedTok.Payload.ApprovalNonce
		a := verifiedTok.Payload.ApproverID
		approvalNonce = &n
		approverID = &a
		if needsApproval {
			finalRule = lattice.RuleStepUpApprovalAllow
		}
	}

	nextState := s.lattice.Advance(req.TenantID, req.SessionID, latRes.NextState)
	ticketID, err := randomTicketID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TICKET_ERROR", err.Error())
		return
	}

	s.ticketMu.Lock()
	s.tickets[ticketID] = &execTicket{
		tenantID:            req.TenantID,
		sessionID:           req.SessionID,
		tool:                toolMeta,
		model:               model,
		inputHash:           argsHash,
		canonicalByteLength: canonLen,
		prevState:           curState,
		nextState:           nextState,
		ruleID:              finalRule,
		approvalNonce:       approvalNonce,
		approverID:          approverID,
	}
	s.ticketMu.Unlock()

	writeJSON(w, http.StatusOK, EvaluateResponse{
		Decision:     lattice.DecisionAllow,
		RuleID:       finalRule,
		PrevState:    curState,
		NextState:    nextState,
		ExecTicketID: ticketID,
		LatencyMS:    elapsedMS(start),
		Receipt:      nil,
	})
}

// CommitRequest matches POST /v1/commit in docs/CONTRACT_v0.1.md.
type CommitRequest struct {
	ExecTicketID string           `json:"exec_ticket_id"`
	Status       string           `json:"status"`
	Output       *json.RawMessage `json:"output"`
	OutputSHA256 string           `json:"output_sha256"`
}

// CommitResponse is returned by POST /v1/commit.
type CommitResponse struct {
	Committed bool             `json:"committed"`
	Receipt   *receipt.Receipt `json:"receipt"`
}

func (s *Server) handleCommit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST required")
		return
	}

	var req CommitRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if req.ExecTicketID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "exec_ticket_id is required")
		return
	}
	if req.Status != "ok" && req.Status != "error" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "status must be \"ok\" or \"error\"")
		return
	}

	var outputHash string
	if req.OutputSHA256 != "" {
		if !receipt.IsValidSHA256Prefixed(req.OutputSHA256) {
			writeError(w, http.StatusBadRequest, "INVALID_OUTPUT_HASH", "output_sha256 must be sha256:<64 lowercase hex>")
			return
		}
		outputHash = req.OutputSHA256
	} else if req.Output != nil {
		canon, err := jcs.Canonicalize(*req.Output)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_OUTPUT", fmt.Sprintf("canonicalize output: %v", err))
			return
		}
		outputHash = jcs.SHA256Prefixed(canon)
	} else {
		outputHash = emptySHA256
	}

	s.ticketMu.Lock()
	tkt, exists := s.tickets[req.ExecTicketID]
	if !exists {
		s.ticketMu.Unlock()
		writeError(w, http.StatusNotFound, "TICKET_NOT_FOUND", "unknown exec_ticket_id")
		return
	}
	if tkt.committed {
		s.ticketMu.Unlock()
		writeError(w, http.StatusConflict, "TICKET_ALREADY_COMMITTED", "exec_ticket_id already committed")
		return
	}
	tkt.committed = true
	s.ticketMu.Unlock()

	bitsTotal, _ := s.decl.SessionUsage(tkt.tenantID, tkt.sessionID)
	rcpt, err := s.receipts.Emit(receipt.EmitInput{
		Tool:                         tkt.tool,
		CanonicalByteLength:          tkt.canonicalByteLength,
		InputHash:                    tkt.inputHash,
		OutputHash:                   outputHash,
		TenantID:                     tkt.tenantID,
		SessionID:                    tkt.sessionID,
		Model:                        tkt.model,
		PolicyMode:                   s.pol.Mode,
		PolicyDecision:               lattice.DecisionAllow,
		RuleID:                       tkt.ruleID,
		TaintFrom:                    string(tkt.prevState),
		TaintTo:                      string(tkt.nextState),
		SessionDeclassifiedBitsTotal: bitsTotal,
		ApprovalNonce:                tkt.approvalNonce,
		ApproverID:                   tkt.approverID,
	})
	if err != nil {
		s.ticketMu.Lock()
		tkt.committed = false
		s.ticketMu.Unlock()
		writeError(w, http.StatusInternalServerError, "RECEIPT_ERROR", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, CommitResponse{
		Committed: true,
		Receipt:   rcpt,
	})
}

// DeclassifyRequest matches POST /v1/declassify in docs/CONTRACT_v0.1.md.
type DeclassifyRequest struct {
	TenantID       string                   `json:"tenant_id"`
	SessionID      string                   `json:"session_id"`
	Model          receipt.Model            `json:"model"`
	SchemaFields   []declassify.SchemaField `json:"schema_fields"`
	ExtractedValue map[string]any           `json:"extracted_value"`
}

// DeclassifyResponse matches POST /v1/declassify in docs/CONTRACT_v0.1.md.
type DeclassifyResponse struct {
	Decision          string           `json:"decision"`
	RuleID            string           `json:"rule_id"`
	BitsCharged       int              `json:"bits_charged"`
	SessionBitsTotal  int              `json:"session_bits_total"`
	SessionCallsTotal int              `json:"session_calls_total"`
	SchemaHash        string           `json:"schema_hash"`
	Receipt           *receipt.Receipt `json:"receipt"`
}

func (s *Server) handleDeclassify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST required")
		return
	}

	var req DeclassifyRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if err := validateIdentifier("tenant_id", req.TenantID); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if err := validateIdentifier("session_id", req.SessionID); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if req.ExtractedValue == nil {
		req.ExtractedValue = map[string]any{}
	}
	model := normalizeModel(req.Model)

	sm := s.sessionMutex(req.TenantID, req.SessionID)
	sm.Lock()
	defer sm.Unlock()

	res := s.decl.EvaluateAndCharge(req.TenantID, req.SessionID, req.SchemaFields, req.ExtractedValue)
	rollback := func() {
		if res.Decision == declassify.DecisionAllow {
			s.decl.Rollback(req.TenantID, req.SessionID, res.BitsCharged, 1)
		}
	}

	inputHash, canonIn, err := jcs.HashValue(map[string]any{
		"schema_fields":   req.SchemaFields,
		"extracted_value": req.ExtractedValue,
	})
	if err != nil {
		rollback()
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("canonicalize input: %v", err))
		return
	}
	outputHash := emptySHA256
	if res.Decision == declassify.DecisionAllow {
		outputHash, _, err = jcs.HashValue(req.ExtractedValue)
		if err != nil {
			rollback()
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("canonicalize output: %v", err))
			return
		}
	}

	// Declassification never adds UNTRUSTED taint.
	curState := s.lattice.State(req.TenantID, req.SessionID)
	schemaHash := res.SchemaHash
	rcpt, err := s.receipts.Emit(receipt.EmitInput{
		Tool:                         receipt.Tool{Name: "quarantine.extract", Version: declassifyVer, Scope: declassifyScope},
		CanonicalByteLength:          len(canonIn),
		InputHash:                    inputHash,
		OutputHash:                   outputHash,
		TenantID:                     req.TenantID,
		SessionID:                    req.SessionID,
		Model:                        model,
		PolicyMode:                   s.pol.Mode,
		PolicyDecision:               res.Decision,
		RuleID:                       res.RuleID,
		TaintFrom:                    string(curState),
		TaintTo:                      string(curState),
		DeclassificationSchemaHash:   &schemaHash,
		DeclassifiedBitsCharged:      res.BitsCharged,
		SessionDeclassifiedBitsTotal: res.SessionBitsTotal,
	})
	if err != nil {
		rollback()
		writeError(w, http.StatusInternalServerError, "RECEIPT_ERROR", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, DeclassifyResponse{
		Decision:          res.Decision,
		RuleID:            res.RuleID,
		BitsCharged:       res.BitsCharged,
		SessionBitsTotal:  res.SessionBitsTotal,
		SessionCallsTotal: res.SessionCallsTotal,
		SchemaHash:        res.SchemaHash,
		Receipt:           rcpt,
	})
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return errors.New("empty JSON body")
	}
	if err := jcs.RejectDuplicateKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func validateIdentifier(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains control characters", field)
		}
	}
	return nil
}

func normalizeModel(m receipt.Model) receipt.Model {
	if m.Name == "" {
		m.Name = "unknown"
	}
	if m.Version == "" {
		m.Version = "0.0"
	}
	return m
}

func randomTicketID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "tkt_" + hex.EncodeToString(b[:]), nil
}

func elapsedMS(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{
		"code":  code,
		"error": msg,
	})
}
