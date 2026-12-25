// Package declassify enforces strict typed declassification schemas,
// conservative Shannon bit-entropy caps, wildcard/whitespace-free regex_id
// validation, and per-(tenant, session) quarantine budgets.
package declassify

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/hamzaimran/taintguard/internal/jcs"
	"github.com/hamzaimran/taintguard/internal/policy"
)

const (
	DecisionAllow = "ALLOW"
	DecisionDeny  = "DENY"

	RuleDeclassifyAllow                       = "DECLASSIFY_ALLOW"
	RuleDisallowedFieldKind                   = "DISALLOWED_FIELD_KIND"
	RuleUnsafeRegexPattern                    = "UNSAFE_REGEX_PATTERN"
	RuleFieldEntropyExceeded                  = "FIELD_ENTROPY_EXCEEDED"
	RuleDeclassificationBudgetExceeded        = "DECLASSIFICATION_BUDGET_EXCEEDED"
	maxEnumValues                             = 32
	maxBoundedIntSpan                  uint64 = 1048576
	maxISODateYearSpan                        = 100
	maxCharClassRangeSpan                     = 256
	defaultISODateMinYear                     = 1970
	defaultISODateMaxYear                     = 2069
)

// SchemaField describes a single typed field allowed in quarantine.extract().
type SchemaField struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Values    []string `json:"values,omitempty"`
	Min       *int64   `json:"min,omitempty"`
	Max       *int64   `json:"max,omitempty"`
	MinYear   *int     `json:"min_year,omitempty"`
	MaxYear   *int     `json:"max_year,omitempty"`
	Pattern   string   `json:"pattern,omitempty"`
	MaxLength *int     `json:"max_length,omitempty"`
}

// Result is returned by Tracker.EvaluateAndCharge.
type Result struct {
	Decision          string `json:"decision"`
	RuleID            string `json:"rule_id"`
	Reason            string `json:"reason,omitempty"`
	BitsCharged       int    `json:"bits_charged"`
	SessionBitsTotal  int    `json:"session_bits_total"`
	SessionCallsTotal int    `json:"session_calls_total"`
	SchemaHash        string `json:"schema_hash"`
}

type sessionBudget struct {
	bits  int
	calls int
}

// Tracker validates declassification schemas/values and enforces per-session
// Shannon bit and call budgets without modifying session taint state.
type Tracker struct {
	cfg      policy.DeclassificationPolicy
	mu       sync.Mutex
	sessions map[string]sessionBudget
}

// NewTracker constructs a Tracker governed by policy.DeclassificationPolicy.
func NewTracker(cfg policy.DeclassificationPolicy) *Tracker {
	return &Tracker{
		cfg:      cfg,
		sessions: make(map[string]sessionBudget),
	}
}

func sessionKey(tenantID, sessionID string) string {
	return tenantID + "\x00" + sessionID
}

// SessionUsage returns the current consumed bits and call count for a session.
func (t *Tracker) SessionUsage(tenantID, sessionID string) (bitsUsed, callsUsed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.sessions[sessionKey(tenantID, sessionID)]
	return b.bits, b.calls
}

// RestoreSession monotonically restores consumed bits and call counts recovered
// from durable receipt storage.
func (t *Tracker) RestoreSession(tenantID, sessionID string, bitsUsed, callsUsed int) {
	if bitsUsed <= 0 && callsUsed <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	key := sessionKey(tenantID, sessionID)
	cur := t.sessions[key]
	if bitsUsed > cur.bits {
		cur.bits = bitsUsed
	}
	if callsUsed > cur.calls {
		cur.calls = callsUsed
	}
	t.sessions[key] = cur
}

// Rollback reverts a previously charged declassification allowance (e.g. if
// receipt emission fails before returning ALLOW to the caller).
func (t *Tracker) Rollback(tenantID, sessionID string, bitsCharged, callsCharged int) {
	if bitsCharged <= 0 && callsCharged <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	key := sessionKey(tenantID, sessionID)
	cur := t.sessions[key]
	cur.bits -= bitsCharged
	if cur.bits < 0 {
		cur.bits = 0
	}
	cur.calls -= callsCharged
	if cur.calls < 0 {
		cur.calls = 0
	}
	t.sessions[key] = cur
}

// EvaluateAndCharge validates schemaFields and extractedValue, checks session
// budgets, and atomically charges bits & call count on ALLOW.
func (t *Tracker) EvaluateAndCharge(tenantID, sessionID string, schemaFields []SchemaField, extractedValue map[string]any) Result {
	schemaHash, _, hashErr := jcs.HashValue(schemaFields)
	if hashErr != nil {
		schemaHash = jcs.SHA256Prefixed(nil)
	}

	deny := func(ruleID, reason string) Result {
		bUsed, cUsed := t.SessionUsage(tenantID, sessionID)
		return Result{
			Decision:          DecisionDeny,
			RuleID:            ruleID,
			Reason:            reason,
			BitsCharged:       0,
			SessionBitsTotal:  bUsed,
			SessionCallsTotal: cUsed,
			SchemaHash:        schemaHash,
		}
	}

	if hashErr != nil {
		return deny(RuleDisallowedFieldKind, fmt.Sprintf("invalid schema encoding: %v", hashErr))
	}
	if len(schemaFields) == 0 {
		return deny(RuleDisallowedFieldKind, "schema_fields must not be empty")
	}

	seenFields := make(map[string]struct{}, len(schemaFields))
	totalBits := 0

	for _, f := range schemaFields {
		if f.Name == "" {
			return deny(RuleDisallowedFieldKind, "schema field name must not be empty")
		}
		if _, dup := seenFields[f.Name]; dup {
			return deny(RuleDisallowedFieldKind, fmt.Sprintf("duplicate schema field %q", f.Name))
		}
		seenFields[f.Name] = struct{}{}

		val, ok := extractedValue[f.Name]
		if !ok {
			return deny(RuleDisallowedFieldKind, fmt.Sprintf("extracted_value missing field %q", f.Name))
		}

		fieldBits, ruleID, reason := t.validateField(f, val)
		if ruleID != "" {
			return deny(ruleID, reason)
		}
		totalBits += fieldBits
	}

	// Reject any undeclared keys in extracted_value to block side-channel smuggling.
	for k := range extractedValue {
		if _, ok := seenFields[k]; !ok {
			return deny(RuleDisallowedFieldKind, fmt.Sprintf("extracted_value contains undeclared field %q", k))
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	key := sessionKey(tenantID, sessionID)
	cur := t.sessions[key]
	if cur.calls+1 > t.cfg.MaxQuarantineCallsPerSession {
		return Result{
			Decision:          DecisionDeny,
			RuleID:            RuleDeclassificationBudgetExceeded,
			Reason:            fmt.Sprintf("quarantine call limit exceeded (%d/%d)", cur.calls+1, t.cfg.MaxQuarantineCallsPerSession),
			BitsCharged:       0,
			SessionBitsTotal:  cur.bits,
			SessionCallsTotal: cur.calls,
			SchemaHash:        schemaHash,
		}
	}
	if cur.bits+totalBits > t.cfg.MaxDeclassifiedBitsPerSession {
		return Result{
			Decision:          DecisionDeny,
			RuleID:            RuleDeclassificationBudgetExceeded,
			Reason:            fmt.Sprintf("declassification bit budget exceeded (%d+%d > %d)", cur.bits, totalBits, t.cfg.MaxDeclassifiedBitsPerSession),
			BitsCharged:       0,
			SessionBitsTotal:  cur.bits,
			SessionCallsTotal: cur.calls,
			SchemaHash:        schemaHash,
		}
	}

	cur.bits += totalBits
	cur.calls++
	t.sessions[key] = cur
	return Result{
		Decision:          DecisionAllow,
		RuleID:            RuleDeclassifyAllow,
		BitsCharged:       totalBits,
		SessionBitsTotal:  cur.bits,
		SessionCallsTotal: cur.calls,
		SchemaHash:        schemaHash,
	}
}

func (t *Tracker) validateField(f SchemaField, val any) (fieldBits int, ruleID, reason string) {
	switch f.Kind {
	case "enum":
		if len(f.Values) < 1 || len(f.Values) > maxEnumValues {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q enum must have 1..%d values", f.Name, maxEnumValues)
		}
		allowed := make(map[string]struct{}, len(f.Values))
		for _, v := range f.Values {
			if _, dup := allowed[v]; dup {
				return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q enum contains duplicate value %q", f.Name, v)
			}
			allowed[v] = struct{}{}
		}
		s, ok := val.(string)
		if !ok {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q enum value must be string", f.Name)
		}
		if _, match := allowed[s]; !match {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q enum value %q not in allowed set", f.Name, s)
		}
		if len(f.Values) == 1 {
			return 1, "", ""
		}
		return bits.Len64(uint64(len(f.Values) - 1)), "", ""

	case "boolean":
		if _, ok := val.(bool); !ok {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q boolean value must be bool", f.Name)
		}
		return 1, "", ""

	case "bounded_int":
		if f.Min == nil || f.Max == nil || *f.Max < *f.Min {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q bounded_int requires valid min <= max", f.Name)
		}
		span := uint64(*f.Max) - uint64(*f.Min)
		if span > maxBoundedIntSpan {
			return 0, RuleFieldEntropyExceeded, fmt.Sprintf("field %q bounded_int span %d exceeds %d", f.Name, span, maxBoundedIntSpan)
		}
		iv, err := extractExactInt64(val)
		if err != nil {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q bounded_int value invalid: %v", f.Name, err)
		}
		if iv < *f.Min || iv > *f.Max {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q value %d outside [%d, %d]", f.Name, iv, *f.Min, *f.Max)
		}
		if span == 0 {
			return 1, "", ""
		}
		return bits.Len64(span), "", ""

	case "iso_date":
		minYear, maxYear := defaultISODateMinYear, defaultISODateMaxYear
		if (f.MinYear == nil) != (f.MaxYear == nil) {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q iso_date must specify both min_year and max_year or neither", f.Name)
		}
		if f.MinYear != nil {
			minYear, maxYear = *f.MinYear, *f.MaxYear
		}
		if minYear < 1 || maxYear > 9999 || maxYear < minYear || maxYear-minYear > maxISODateYearSpan {
			return 0, RuleFieldEntropyExceeded, fmt.Sprintf("field %q iso_date range [%d..%d] invalid or exceeds %d years", f.Name, minYear, maxYear, maxISODateYearSpan)
		}
		s, ok := val.(string)
		if !ok || len(s) != 10 {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q iso_date must be YYYY-MM-DD", f.Name)
		}
		dt, err := time.Parse("2006-01-02", s)
		if err != nil || dt.Format("2006-01-02") != s {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q iso_date invalid calendar date %q", f.Name, s)
		}
		if dt.Year() < minYear || dt.Year() > maxYear {
			return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q iso_date year %d outside [%d..%d]", f.Name, dt.Year(), minYear, maxYear)
		}
		start := time.Date(minYear, time.January, 1, 0, 0, 0, 0, time.UTC)
		end := time.Date(maxYear, time.December, 31, 0, 0, 0, 0, time.UTC)
		days := int(end.Sub(start)/(24*time.Hour)) + 1
		if days <= 1 {
			return 1, "", ""
		}
		return bits.Len64(uint64(days - 1)), "", ""

	case "regex_id":
		return t.validateRegexID(f, val)

	default:
		// Free-text "string", arrays, objects, URLs, and unknown kinds are strictly forbidden.
		return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q kind %q is disallowed", f.Name, f.Kind)
	}
}

func (t *Tracker) validateRegexID(f SchemaField, val any) (int, string, string) {
	maxLen := t.cfg.MaxRegexLength
	if f.MaxLength != nil {
		if *f.MaxLength <= 0 || *f.MaxLength > t.cfg.MaxRegexLength {
			return 0, RuleUnsafeRegexPattern, fmt.Sprintf("field %q max_length %d outside [1, %d]", f.Name, *f.MaxLength, t.cfg.MaxRegexLength)
		}
		maxLen = *f.MaxLength
	}
	if len(f.Pattern) < 2 || !strings.HasPrefix(f.Pattern, "^") || !endsWithUnescapedDollar(f.Pattern) {
		return 0, RuleUnsafeRegexPattern, fmt.Sprintf("field %q regex_id pattern must be anchored ^...$", f.Name)
	}
	body := f.Pattern[1 : len(f.Pattern)-1]
	if body == "" {
		return 0, RuleUnsafeRegexPattern, fmt.Sprintf("field %q regex_id pattern body must not be empty", f.Name)
	}

	entropyBits, parsedMaxLen, ruleID, reason := analyzeSafeRegex(body, maxLen, t.cfg.MaxRegexFieldBits)
	if ruleID != "" {
		return 0, ruleID, fmt.Sprintf("field %q: %s", f.Name, reason)
	}
	if parsedMaxLen > maxLen {
		return 0, RuleUnsafeRegexPattern, fmt.Sprintf("field %q regex max match length %d exceeds max_length %d", f.Name, parsedMaxLen, maxLen)
	}

	re, err := regexp.Compile(f.Pattern)
	if err != nil {
		return 0, RuleUnsafeRegexPattern, fmt.Sprintf("field %q invalid regex: %v", f.Name, err)
	}

	s, ok := val.(string)
	if !ok {
		return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q regex_id value must be string", f.Name)
	}
	if len(s) > maxLen || len(s) > t.cfg.MaxRegexLength {
		return 0, RuleUnsafeRegexPattern, fmt.Sprintf("field %q value length %d exceeds %d", f.Name, len(s), maxLen)
	}
	for _, r := range s {
		if unicode.IsSpace(r) {
			return 0, RuleUnsafeRegexPattern, fmt.Sprintf("field %q value must not contain whitespace", f.Name)
		}
	}
	if !re.MatchString(s) {
		return 0, RuleDisallowedFieldKind, fmt.Sprintf("field %q value does not match pattern", f.Name)
	}
	return entropyBits, "", ""
}

func endsWithUnescapedDollar(s string) bool {
	if !strings.HasSuffix(s, "$") {
		return false
	}
	backslashes := 0
	for i := len(s) - 2; i >= 0 && s[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 0
}

type regexStats struct {
	count  *big.Int
	maxLen int
}

type regexParser struct {
	s          string
	pos        int
	maxLenCap  int
	maxBitsCap int
}

func analyzeSafeRegex(body string, maxLenCap, maxBitsCap int) (entropyBits, maxLen int, ruleID, reason string) {
	for _, r := range body {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return 0, 0, RuleUnsafeRegexPattern, "pattern contains whitespace or control characters"
		}
	}
	p := &regexParser{
		s:          body,
		maxLenCap:  maxLenCap,
		maxBitsCap: maxBitsCap,
	}
	st, rule, errMsg := p.parseAlt()
	if rule != "" {
		return 0, 0, rule, errMsg
	}
	if p.pos != len(p.s) {
		return 0, 0, RuleUnsafeRegexPattern, fmt.Sprintf("unexpected character %q at offset %d", p.s[p.pos], p.pos)
	}
	if st.count.Sign() <= 0 {
		return 0, 0, RuleUnsafeRegexPattern, "pattern matches empty language"
	}
	bitsNeeded := 1
	if st.count.Cmp(big.NewInt(1)) > 0 {
		minusOne := new(big.Int).Sub(st.count, big.NewInt(1))
		bitsNeeded = minusOne.BitLen()
	}
	if bitsNeeded > maxBitsCap {
		return 0, 0, RuleFieldEntropyExceeded, fmt.Sprintf("regex entropy %d bits exceeds cap %d", bitsNeeded, maxBitsCap)
	}
	return bitsNeeded, st.maxLen, "", ""
}

func (p *regexParser) tooManyBits(c *big.Int) bool {
	return c.BitLen() > p.maxBitsCap+2
}

func (p *regexParser) parseAlt() (regexStats, string, string) {
	cur, rule, msg := p.parseConcat()
	if rule != "" {
		return regexStats{}, rule, msg
	}
	for p.pos < len(p.s) && p.s[p.pos] == '|' {
		p.pos++
		next, rule, msg := p.parseConcat()
		if rule != "" {
			return regexStats{}, rule, msg
		}
		sum := new(big.Int).Add(cur.count, next.count)
		if p.tooManyBits(sum) {
			return regexStats{}, RuleFieldEntropyExceeded, "regex alternation entropy exceeds cap"
		}
		maxL := cur.maxLen
		if next.maxLen > maxL {
			maxL = next.maxLen
		}
		cur = regexStats{count: sum, maxLen: maxL}
	}
	return cur, "", ""
}

func (p *regexParser) parseConcat() (regexStats, string, string) {
	res := regexStats{count: big.NewInt(1), maxLen: 0}
	for p.pos < len(p.s) {
		ch := p.s[p.pos]
		if ch == '|' || ch == ')' {
			break
		}
		piece, rule, msg := p.parsePiece()
		if rule != "" {
			return regexStats{}, rule, msg
		}
		res.maxLen += piece.maxLen
		if res.maxLen > p.maxLenCap {
			return regexStats{}, RuleUnsafeRegexPattern, fmt.Sprintf("regex match length exceeds %d", p.maxLenCap)
		}
		res.count.Mul(res.count, piece.count)
		if p.tooManyBits(res.count) {
			return regexStats{}, RuleFieldEntropyExceeded, "regex entropy exceeds cap"
		}
	}
	return res, "", ""
}

func (p *regexParser) parsePiece() (regexStats, string, string) {
	atom, rule, msg := p.parseAtom()
	if rule != "" {
		return regexStats{}, rule, msg
	}
	if p.pos >= len(p.s) {
		return atom, "", ""
	}
	switch p.s[p.pos] {
	case '*', '+':
		return regexStats{}, RuleUnsafeRegexPattern, fmt.Sprintf("unbounded quantifier %q is disallowed", p.s[p.pos])
	case '?':
		p.pos++
		return p.applyQuantifier(atom, 0, 1)
	case '{':
		m, n, rule, msg := p.parseBracesQuantifier()
		if rule != "" {
			return regexStats{}, rule, msg
		}
		return p.applyQuantifier(atom, m, n)
	default:
		return atom, "", ""
	}
}

func (p *regexParser) parseBracesQuantifier() (int, int, string, string) {
	p.pos++ // consume '{'
	m, ok := p.readUint()
	if !ok {
		return 0, 0, RuleUnsafeRegexPattern, "invalid brace quantifier"
	}
	if p.pos >= len(p.s) {
		return 0, 0, RuleUnsafeRegexPattern, "unterminated brace quantifier"
	}
	if p.s[p.pos] == '}' {
		p.pos++
		if m > p.maxLenCap {
			return 0, 0, RuleUnsafeRegexPattern, "quantifier exceeds max_length"
		}
		return m, m, "", ""
	}
	if p.s[p.pos] != ',' {
		return 0, 0, RuleUnsafeRegexPattern, "invalid brace quantifier separator"
	}
	p.pos++ // consume ','
	if p.pos < len(p.s) && p.s[p.pos] == '}' {
		return 0, 0, RuleUnsafeRegexPattern, "open quantifier {n,} is disallowed"
	}
	n, ok := p.readUint()
	if !ok || p.pos >= len(p.s) || p.s[p.pos] != '}' {
		return 0, 0, RuleUnsafeRegexPattern, "invalid bounded quantifier {m,n}"
	}
	p.pos++ // consume '}'
	if m > n || n > p.maxLenCap {
		return 0, 0, RuleUnsafeRegexPattern, "invalid quantifier bounds"
	}
	return m, n, "", ""
}

func (p *regexParser) readUint() (int, bool) {
	start := p.pos
	for p.pos < len(p.s) && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
		p.pos++
	}
	if p.pos == start {
		return 0, false
	}
	v, err := strconv.Atoi(p.s[start:p.pos])
	if err != nil || v < 0 || v > 1000 {
		return 0, false
	}
	return v, true
}

func (p *regexParser) applyQuantifier(atom regexStats, m, n int) (regexStats, string, string) {
	if n == 0 {
		return regexStats{count: big.NewInt(1), maxLen: 0}, "", ""
	}
	maxL := atom.maxLen * n
	if maxL > p.maxLenCap {
		return regexStats{}, RuleUnsafeRegexPattern, fmt.Sprintf("quantified match length %d exceeds %d", maxL, p.maxLenCap)
	}
	// Total matched strings for atom{m,n} = sum_{i=m..n} atom.count^i.
	total := new(big.Int)
	pow := new(big.Int).Exp(atom.count, big.NewInt(int64(m)), nil)
	if p.tooManyBits(pow) {
		return regexStats{}, RuleFieldEntropyExceeded, "regex entropy exceeds cap"
	}
	for i := m; i <= n; i++ {
		total.Add(total, pow)
		if p.tooManyBits(total) {
			return regexStats{}, RuleFieldEntropyExceeded, "regex entropy exceeds cap"
		}
		if i < n {
			pow.Mul(pow, atom.count)
		}
	}
	return regexStats{count: total, maxLen: maxL}, "", ""
}

func (p *regexParser) parseAtom() (regexStats, string, string) {
	if p.pos >= len(p.s) {
		return regexStats{}, RuleUnsafeRegexPattern, "unexpected end of pattern"
	}
	ch := p.s[p.pos]
	switch ch {
	case '.':
		return regexStats{}, RuleUnsafeRegexPattern, "unescaped wildcard '.' is disallowed"
	case '*', '+', '?', '{', '}':
		return regexStats{}, RuleUnsafeRegexPattern, fmt.Sprintf("unexpected quantifier %q", ch)
	case '^', '$':
		return regexStats{}, RuleUnsafeRegexPattern, "nested anchors ^ or $ are disallowed"
	case '\\':
		return p.parseEscapeAtom()
	case '[':
		return p.parseCharClass()
	case '(':
		p.pos++
		if p.pos+1 < len(p.s) && p.s[p.pos] == '?' {
			if p.s[p.pos+1] != ':' {
				return regexStats{}, RuleUnsafeRegexPattern, "unsupported group construct (?...)"
			}
			p.pos += 2
		}
		inner, rule, msg := p.parseAlt()
		if rule != "" {
			return regexStats{}, rule, msg
		}
		if p.pos >= len(p.s) || p.s[p.pos] != ')' {
			return regexStats{}, RuleUnsafeRegexPattern, "unclosed group '('"
		}
		p.pos++
		return inner, "", ""
	default:
		r := rune(ch)
		if ch >= 0x80 {
			var size int
			r, size = decodeRuneAt(p.s, p.pos)
			p.pos += size
		} else {
			p.pos++
		}
		if unicode.IsSpace(r) {
			return regexStats{}, RuleUnsafeRegexPattern, "whitespace literal is disallowed"
		}
		return regexStats{count: big.NewInt(1), maxLen: 1}, "", ""
	}
}

func (p *regexParser) parseEscapeAtom() (regexStats, string, string) {
	p.pos++ // consume '\'
	if p.pos >= len(p.s) {
		return regexStats{}, RuleUnsafeRegexPattern, "trailing backslash in pattern"
	}
	esc := p.s[p.pos]
	p.pos++
	switch esc {
	case 'd':
		return regexStats{count: big.NewInt(10), maxLen: 1}, "", ""
	case 'w':
		return regexStats{count: big.NewInt(63), maxLen: 1}, "", ""
	case 's', 'S', 'D', 'W', 't', 'n', 'r', 'f', 'v', 'b', 'B', 'p', 'P', 'x', 'u', 'Q', 'E':
		return regexStats{}, RuleUnsafeRegexPattern, fmt.Sprintf("escape \\%c is disallowed", esc)
	case '-', '.', '_', '/', '\\', '[', ']', '(', ')', '{', '}', '+', '*', '?', '^', '$', '|':
		return regexStats{count: big.NewInt(1), maxLen: 1}, "", ""
	default:
		return regexStats{}, RuleUnsafeRegexPattern, fmt.Sprintf("unsupported escape \\%c", esc)
	}
}

func (p *regexParser) parseCharClass() (regexStats, string, string) {
	p.pos++ // consume '['
	if p.pos >= len(p.s) {
		return regexStats{}, RuleUnsafeRegexPattern, "unterminated character class"
	}
	if p.s[p.pos] == '^' {
		return regexStats{}, RuleUnsafeRegexPattern, "negated character class [^...] is disallowed"
	}

	chars := make(map[rune]struct{})
	addRune := func(r rune) error {
		if unicode.IsSpace(r) || r < 0x21 || r == 0x7f {
			return fmt.Errorf("character class includes whitespace or control char U+%04X", r)
		}
		chars[r] = struct{}{}
		return nil
	}

	first := true
	for p.pos < len(p.s) {
		if p.s[p.pos] == ']' && !first {
			p.pos++
			if len(chars) == 0 {
				return regexStats{}, RuleUnsafeRegexPattern, "empty character class"
			}
			return regexStats{count: big.NewInt(int64(len(chars))), maxLen: 1}, "", ""
		}
		first = false

		if p.s[p.pos] == '[' && p.pos+1 < len(p.s) && p.s[p.pos+1] == ':' {
			return regexStats{}, RuleUnsafeRegexPattern, "POSIX character classes are disallowed"
		}

		lo, isClass, classRunes, rule, msg := p.parseClassElement()
		if rule != "" {
			return regexStats{}, rule, msg
		}
		if isClass {
			for _, r := range classRunes {
				chars[r] = struct{}{}
			}
			continue
		}

		// Range lo-hi if followed by '-' and not closing ']'.
		if p.pos+1 < len(p.s) && p.s[p.pos] == '-' && p.s[p.pos+1] != ']' {
			p.pos++ // consume '-'
			hi, hiIsClass, _, rule, msg := p.parseClassElement()
			if rule != "" {
				return regexStats{}, rule, msg
			}
			if hiIsClass || hi < lo {
				return regexStats{}, RuleUnsafeRegexPattern, "invalid character class range"
			}
			if hi-lo > maxCharClassRangeSpan {
				return regexStats{}, RuleUnsafeRegexPattern, "character class range too broad"
			}
			for r := lo; r <= hi; r++ {
				if err := addRune(r); err != nil {
					return regexStats{}, RuleUnsafeRegexPattern, err.Error()
				}
			}
			continue
		}

		if err := addRune(lo); err != nil {
			return regexStats{}, RuleUnsafeRegexPattern, err.Error()
		}
	}
	return regexStats{}, RuleUnsafeRegexPattern, "unterminated character class"
}

func (p *regexParser) parseClassElement() (r rune, isClass bool, classRunes []rune, ruleID, reason string) {
	if p.pos >= len(p.s) {
		return 0, false, nil, RuleUnsafeRegexPattern, "unterminated character class"
	}
	if p.s[p.pos] == '\\' {
		p.pos++
		if p.pos >= len(p.s) {
			return 0, false, nil, RuleUnsafeRegexPattern, "trailing backslash in character class"
		}
		esc := p.s[p.pos]
		p.pos++
		switch esc {
		case 'd':
			return 0, true, digitRunes(), "", ""
		case 'w':
			return 0, true, wordRunes(), "", ""
		case 's', 'S', 'D', 'W', 't', 'n', 'r', 'f', 'v', 'p', 'P', 'x', 'u', 'Q', 'E':
			return 0, false, nil, RuleUnsafeRegexPattern, fmt.Sprintf("escape \\%c in character class is disallowed", esc)
		case '-', '.', '_', '/', '\\', '[', ']', '(', ')', '{', '}', '+', '*', '?', '^', '$', '|':
			return rune(esc), false, nil, "", ""
		default:
			return 0, false, nil, RuleUnsafeRegexPattern, fmt.Sprintf("unsupported escape \\%c in character class", esc)
		}
	}
	ch := p.s[p.pos]
	if ch >= 0x80 {
		rn, size := decodeRuneAt(p.s, p.pos)
		p.pos += size
		return rn, false, nil, "", ""
	}
	p.pos++
	return rune(ch), false, nil, "", ""
}

func decodeRuneAt(s string, pos int) (rune, int) {
	for i, r := range s[pos:] {
		if i == 0 {
			return r, len(string(r))
		}
	}
	return rune(s[pos]), 1
}

func digitRunes() []rune {
	out := make([]rune, 0, 10)
	for r := '0'; r <= '9'; r++ {
		out = append(out, r)
	}
	return out
}

func wordRunes() []rune {
	out := make([]rune, 0, 63)
	for r := '0'; r <= '9'; r++ {
		out = append(out, r)
	}
	for r := 'A'; r <= 'Z'; r++ {
		out = append(out, r)
	}
	for r := 'a'; r <= 'z'; r++ {
		out = append(out, r)
	}
	out = append(out, '_')
	return out
}

func extractExactInt64(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		return n.Int64()
	case int:
		return int64(n), nil
	case int64:
		return n, nil
	case int32:
		return int64(n), nil
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n {
			return 0, fmt.Errorf("non-integer float %v", n)
		}
		if n < float64(math.MinInt64) || n >= float64(math.MaxInt64) {
			return 0, fmt.Errorf("float out of range")
		}
		return strconv.ParseInt(strconv.FormatFloat(n, 'f', 0, 64), 10, 64)
	default:
		return 0, fmt.Errorf("expected integer, got %T", v)
	}
}
