// Package lattice implements the thread-safe 4-state monotonic Lethal-Trifecta
// join-semilattice supporting strict (Rule-of-Two) and standard modes.
package lattice

import (
	"fmt"
	"sync"

	"github.com/hamzaimran/taintguard/internal/policy"
)

// State represents an element in P({PRIV, UNTRUSTED}).
type State string

const (
	Clean       State = "CLEAN"
	Priv        State = "PRIV"
	Untrusted   State = "UNTRUSTED"
	TaintedPriv State = "TAINTED_PRIV"
)

const (
	DecisionAllow           = "ALLOW"
	DecisionDeny            = "DENY"
	DecisionRequireApproval = "REQUIRE_APPROVAL"
)

const (
	RuleUnknownTool                    = "UNKNOWN_TOOL"
	RuleArgBoundExceeded               = "ARG_BOUND_EXCEEDED"
	RuleStrictRuleOfTwo                = "STRICT_RULE_OF_TWO"
	RuleLethalTrifectaBlockWrite       = "LETHAL_TRIFECTA_BLOCK_WRITE"
	RuleLethalTrifectaBlockEgress      = "LETHAL_TRIFECTA_BLOCK_EGRESS"
	RuleUntrustedWriteRequiresApproval = "UNTRUSTED_WRITE_REQUIRES_APPROVAL"
	RuleInvalidApprovalSignature       = "INVALID_APPROVAL_SIGNATURE"
	RuleApprovalExpiredOrTTLExceeded   = "APPROVAL_EXPIRED_OR_TTL_EXCEEDED"
	RuleApprovalBindingMismatch        = "APPROVAL_BINDING_MISMATCH"
	RuleNonceAlreadyConsumed           = "NONCE_ALREADY_CONSUMED"
	RuleStepUpApprovalAllow            = "STEP_UP_APPROVAL_ALLOW"
	RulePolicyAllow                    = "POLICY_ALLOW"
)

func stateMask(s State) uint8 {
	switch s {
	case Priv:
		return 1
	case Untrusted:
		return 2
	case TaintedPriv:
		return 3
	default:
		return 0
	}
}

func maskState(m uint8) State {
	switch m & 3 {
	case 1:
		return Priv
	case 2:
		return Untrusted
	case 3:
		return TaintedPriv
	default:
		return Clean
	}
}

// Join returns the least upper bound (monotonic join) of a and b.
func Join(a, b State) State {
	return maskState(stateMask(a) | stateMask(b))
}

// EvalResult describes the lattice policy decision for a single tool call.
type EvalResult struct {
	Decision    string
	RuleID      string
	PrevState   State
	NextState   State
	Overridable bool // true when a valid single-use step-up approval can unlock this action
	Reason      string
}

// Engine tracks monotonic per-(tenant, session) taint states.
type Engine struct {
	mode     string
	mu       sync.RWMutex
	sessions map[string]State
}

// New creates a new lattice engine configured for "strict" or "standard" mode.
func New(mode string) (*Engine, error) {
	if mode != policy.ModeStrict && mode != policy.ModeStandard {
		return nil, fmt.Errorf("lattice: invalid mode %q", mode)
	}
	return &Engine{
		mode:     mode,
		sessions: make(map[string]State),
	}, nil
}

// Mode returns the configured lattice enforcement mode.
func (e *Engine) Mode() string {
	return e.mode
}

func sessionKey(tenantID, sessionID string) string {
	return tenantID + "\x00" + sessionID
}

// State returns the current taint state for (tenantID, sessionID), defaulting to CLEAN.
func (e *Engine) State(tenantID, sessionID string) State {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if s, ok := e.sessions[sessionKey(tenantID, sessionID)]; ok {
		return s
	}
	return Clean
}

// Evaluate computes the lattice decision and candidate next state without mutating state.
func (e *Engine) Evaluate(tenantID, sessionID, effectClass string) EvalResult {
	cur := e.State(tenantID, sessionID)
	return EvaluateState(e.mode, cur, effectClass)
}

// EvaluateState is the pure lattice transition function.
func EvaluateState(mode string, cur State, effectClass string) EvalResult {
	switch effectClass {
	case policy.EffectReadPrivate:
		if cur == Untrusted && mode == policy.ModeStrict {
			return EvalResult{
				Decision:    DecisionDeny,
				RuleID:      RuleStrictRuleOfTwo,
				PrevState:   cur,
				NextState:   cur,
				Overridable: false,
				Reason:      "strict Rule-of-Two forbids READ_PRIVATE after UNTRUSTED input",
			}
		}
		return EvalResult{
			Decision:  DecisionAllow,
			RuleID:    RulePolicyAllow,
			PrevState: cur,
			NextState: Join(cur, Priv),
		}

	case policy.EffectReadUntrusted:
		return EvalResult{
			Decision:  DecisionAllow,
			RuleID:    RulePolicyAllow,
			PrevState: cur,
			NextState: Join(cur, Untrusted),
		}

	case policy.EffectWritePrivileged:
		switch cur {
		case TaintedPriv:
			return EvalResult{
				Decision:    DecisionDeny,
				RuleID:      RuleLethalTrifectaBlockWrite,
				PrevState:   cur,
				NextState:   cur,
				Overridable: true,
				Reason:      "TAINTED_PRIV session blocks WRITE_PRIVILEGED without step-up approval",
			}
		case Untrusted:
			return EvalResult{
				Decision:    DecisionRequireApproval,
				RuleID:      RuleUntrustedWriteRequiresApproval,
				PrevState:   cur,
				NextState:   cur,
				Overridable: true,
				Reason:      "UNTRUSTED session requires step-up approval for WRITE_PRIVILEGED",
			}
		default:
			return EvalResult{
				Decision:  DecisionAllow,
				RuleID:    RulePolicyAllow,
				PrevState: cur,
				NextState: cur,
			}
		}

	case policy.EffectEgressExternal:
		if cur == TaintedPriv {
			return EvalResult{
				Decision:    DecisionDeny,
				RuleID:      RuleLethalTrifectaBlockEgress,
				PrevState:   cur,
				NextState:   cur,
				Overridable: true,
				Reason:      "TAINTED_PRIV session blocks EGRESS_EXTERNAL without step-up approval",
			}
		}
		return EvalResult{
			Decision:  DecisionAllow,
			RuleID:    RulePolicyAllow,
			PrevState: cur,
			NextState: cur,
		}

	default:
		return EvalResult{
			Decision:    DecisionDeny,
			RuleID:      RuleUnknownTool,
			PrevState:   cur,
			NextState:   cur,
			Overridable: false,
			Reason:      fmt.Sprintf("unknown effect_class %q", effectClass),
		}
	}
}

// Advance monotonically joins target into the session's current state and returns
// the resulting state. State can never regress.
func (e *Engine) Advance(tenantID, sessionID string, target State) State {
	key := sessionKey(tenantID, sessionID)
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := Clean
	if s, ok := e.sessions[key]; ok {
		cur = s
	}
	next := Join(cur, target)
	e.sessions[key] = next
	return next
}
