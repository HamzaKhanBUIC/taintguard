// Package policy loads and validates the authoritative TaintGuard policy.yaml
// tool registry and evaluates static argument bounds.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"

	"gopkg.in/yaml.v3"
)

const (
	ModeStrict   = "strict"
	ModeStandard = "standard"

	EffectReadPrivate     = "READ_PRIVATE"
	EffectReadUntrusted   = "READ_UNTRUSTED"
	EffectWritePrivileged = "WRITE_PRIVILEGED"
	EffectEgressExternal  = "EGRESS_EXTERNAL"

	DefaultMaxDeclassifiedBits  = 64
	DefaultMaxQuarantineCalls   = 3
	DefaultMaxRegexFieldBits    = 40
	DefaultMaxRegexLength       = 32
	DefaultMaxApprovalTTLSecs   = 300
	DefaultApprovalClockSkewSec = 30
)

// Policy is the authoritative runtime policy parsed from policy.yaml.
type Policy struct {
	Mode             string                 `yaml:"mode"`
	Declassification DeclassificationPolicy `yaml:"declassification"`
	Approval         ApprovalPolicy         `yaml:"approval"`
	Tools            map[string]ToolPolicy  `yaml:"tools"`
}

// DeclassificationPolicy holds per-session and per-field quarantine limits.
type DeclassificationPolicy struct {
	MaxDeclassifiedBitsPerSession int `yaml:"max_declassified_bits_per_session"`
	MaxQuarantineCallsPerSession  int `yaml:"max_quarantine_calls_per_session"`
	MaxRegexFieldBits             int `yaml:"max_regex_field_bits"`
	MaxRegexLength                int `yaml:"max_regex_length"`
}

// ApprovalPolicy holds TTL and clock-skew caps for step-up Ed25519 approvals.
type ApprovalPolicy struct {
	MaxTTLSeconds    int `yaml:"max_ttl_seconds"`
	ClockSkewSeconds int `yaml:"clock_skew_seconds"`
}

// ToolPolicy maps a tool name to its immutable version, effect class, and bounds.
type ToolPolicy struct {
	Name        string              `yaml:"-"`
	Version     string              `yaml:"version"`
	EffectClass string              `yaml:"effect_class"`
	ArgBounds   map[string]ArgBound `yaml:"arg_bounds"`
}

// ArgBound defines numeric policy ceilings for a tool argument.
type ArgBound struct {
	Min                  *int64 `yaml:"min"`
	MaxAutoAllow         *int64 `yaml:"max_auto_allow"`
	RequireApprovalAbove *int64 `yaml:"require_approval_above"`
	HardMax              *int64 `yaml:"hard_max"`
}

// BoundStatus is the outcome of static argument-bound validation.
type BoundStatus int

const (
	BoundOK BoundStatus = iota
	BoundRequireApproval
	BoundDeny
)

// BoundResult carries the outcome and diagnostic message from CheckArgBounds.
type BoundResult struct {
	Status BoundStatus
	Reason string
}

// Load reads, strictly parses, defaults, and validates a policy.yaml file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return Parse(data)
}

// Parse strictly parses and validates YAML policy bytes.
func Parse(data []byte) (*Policy, error) {
	p := &Policy{
		Mode: ModeStrict,
		Declassification: DeclassificationPolicy{
			MaxDeclassifiedBitsPerSession: DefaultMaxDeclassifiedBits,
			MaxQuarantineCallsPerSession:  DefaultMaxQuarantineCalls,
			MaxRegexFieldBits:             DefaultMaxRegexFieldBits,
			MaxRegexLength:                DefaultMaxRegexLength,
		},
		Approval: ApprovalPolicy{
			MaxTTLSeconds:    DefaultMaxApprovalTTLSecs,
			ClockSkewSeconds: DefaultApprovalClockSkewSec,
		},
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(p); err != nil {
		return nil, fmt.Errorf("policy: decode yaml: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	for name, tool := range p.Tools {
		tool.Name = name
		p.Tools[name] = tool
	}
	return p, nil
}

// Validate enforces policy invariants and fails closed on invalid configurations.
func (p *Policy) Validate() error {
	if p == nil {
		return errors.New("policy: nil policy")
	}
	if p.Mode != ModeStrict && p.Mode != ModeStandard {
		return fmt.Errorf("policy: invalid mode %q (must be %q or %q)", p.Mode, ModeStrict, ModeStandard)
	}
	d := p.Declassification
	if d.MaxDeclassifiedBitsPerSession <= 0 {
		return errors.New("policy: max_declassified_bits_per_session must be > 0")
	}
	if d.MaxQuarantineCallsPerSession <= 0 {
		return errors.New("policy: max_quarantine_calls_per_session must be > 0")
	}
	if d.MaxRegexFieldBits <= 0 || d.MaxRegexFieldBits > DefaultMaxRegexFieldBits {
		return fmt.Errorf("policy: max_regex_field_bits must be in [1, %d]", DefaultMaxRegexFieldBits)
	}
	if d.MaxRegexLength <= 0 || d.MaxRegexLength > DefaultMaxRegexLength {
		return fmt.Errorf("policy: max_regex_length must be in [1, %d]", DefaultMaxRegexLength)
	}
	if p.Approval.MaxTTLSeconds <= 0 || p.Approval.MaxTTLSeconds > DefaultMaxApprovalTTLSecs {
		return fmt.Errorf("policy: approval.max_ttl_seconds must be in [1, %d]", DefaultMaxApprovalTTLSecs)
	}
	if p.Approval.ClockSkewSeconds < 0 || p.Approval.ClockSkewSeconds > DefaultApprovalClockSkewSec {
		return fmt.Errorf("policy: approval.clock_skew_seconds must be in [0, %d]", DefaultApprovalClockSkewSec)
	}
	if len(p.Tools) == 0 {
		return errors.New("policy: tools registry must not be empty")
	}
	for name, tool := range p.Tools {
		if name == "" {
			return errors.New("policy: empty tool name")
		}
		if tool.Version == "" {
			return fmt.Errorf("policy: tool %q missing version", name)
		}
		switch tool.EffectClass {
		case EffectReadPrivate, EffectReadUntrusted, EffectWritePrivileged, EffectEgressExternal:
		default:
			return fmt.Errorf("policy: tool %q has invalid effect_class %q", name, tool.EffectClass)
		}
		for argName, b := range tool.ArgBounds {
			if argName == "" {
				return fmt.Errorf("policy: tool %q has empty arg_bound name", name)
			}
			if b.Min != nil && b.HardMax != nil && *b.Min > *b.HardMax {
				return fmt.Errorf("policy: tool %q arg %q has min > hard_max", name, argName)
			}
			if b.MaxAutoAllow != nil && b.HardMax != nil && *b.MaxAutoAllow > *b.HardMax {
				return fmt.Errorf("policy: tool %q arg %q has max_auto_allow > hard_max", name, argName)
			}
			if b.RequireApprovalAbove != nil && b.HardMax != nil && *b.RequireApprovalAbove > *b.HardMax {
				return fmt.Errorf("policy: tool %q arg %q has require_approval_above > hard_max", name, argName)
			}
		}
	}
	return nil
}

// WithMode returns a shallow copy of p with Mode overridden after validation.
func (p *Policy) WithMode(mode string) (*Policy, error) {
	if mode != ModeStrict && mode != ModeStandard {
		return nil, fmt.Errorf("policy: invalid mode override %q (must be %q or %q)", mode, ModeStrict, ModeStandard)
	}
	cp := *p
	cp.Mode = mode
	return &cp, nil
}

// LookupTool returns the authoritative ToolPolicy for name.
// Unknown tools return (ToolPolicy{}, false) and MUST fail closed.
func (p *Policy) LookupTool(name string) (ToolPolicy, bool) {
	if p == nil || name == "" {
		return ToolPolicy{}, false
	}
	t, ok := p.Tools[name]
	return t, ok
}

// CheckArgBounds validates all configured argument bounds for tool against args.
func CheckArgBounds(tool ToolPolicy, args map[string]any) BoundResult {
	needApproval := false
	approvalReason := ""

	for argName, bound := range tool.ArgBounds {
		raw, exists := args[argName]
		if !exists {
			return BoundResult{
				Status: BoundDeny,
				Reason: fmt.Sprintf("required bounded argument %q missing", argName),
			}
		}
		val, err := extractExactInt64(raw)
		if err != nil {
			return BoundResult{
				Status: BoundDeny,
				Reason: fmt.Sprintf("argument %q must be an exact integer: %v", argName, err),
			}
		}
		if bound.Min != nil {
			if val < *bound.Min {
				return BoundResult{
					Status: BoundDeny,
					Reason: fmt.Sprintf("argument %q value %d below minimum %d", argName, val, *bound.Min),
				}
			}
		} else if val < 0 {
			return BoundResult{
				Status: BoundDeny,
				Reason: fmt.Sprintf("argument %q value %d must be non-negative", argName, val),
			}
		}
		if bound.HardMax != nil && val > *bound.HardMax {
			return BoundResult{
				Status: BoundDeny,
				Reason: fmt.Sprintf("argument %q value %d exceeds hard_max %d", argName, val, *bound.HardMax),
			}
		}
		if bound.RequireApprovalAbove != nil && val > *bound.RequireApprovalAbove {
			needApproval = true
			approvalReason = fmt.Sprintf("argument %q value %d exceeds require_approval_above %d", argName, val, *bound.RequireApprovalAbove)
			continue
		}
		if bound.MaxAutoAllow != nil && val > *bound.MaxAutoAllow {
			return BoundResult{
				Status: BoundDeny,
				Reason: fmt.Sprintf("argument %q value %d exceeds max_auto_allow %d", argName, val, *bound.MaxAutoAllow),
			}
		}
	}

	if needApproval {
		return BoundResult{Status: BoundRequireApproval, Reason: approvalReason}
	}
	return BoundResult{Status: BoundOK}
}

func extractExactInt64(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			// Reject fractional or out-of-range numbers.
			return 0, fmt.Errorf("invalid integer %q", n.String())
		}
		return i, nil
	case int:
		return int64(n), nil
	case int64:
		return n, nil
	case int32:
		return int64(n), nil
	case uint:
		if uint64(n) > math.MaxInt64 {
			return 0, errors.New("integer overflow")
		}
		return int64(n), nil
	case uint64:
		if n > math.MaxInt64 {
			return 0, errors.New("integer overflow")
		}
		return int64(n), nil
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n {
			return 0, fmt.Errorf("non-integer float %v", n)
		}
		if n < float64(math.MinInt64) || n >= float64(math.MaxInt64) {
			return 0, errors.New("float outside safe int64 range")
		}
		// Ensure exact round-trip formatting as integer.
		s := strconv.FormatFloat(n, 'f', 0, 64)
		return strconv.ParseInt(s, 10, 64)
	default:
		return 0, fmt.Errorf("unexpected type %T", v)
	}
}
