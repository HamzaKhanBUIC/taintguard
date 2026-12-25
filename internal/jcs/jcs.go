// Package jcs implements RFC 8785 JSON Canonicalization Scheme (JCS) using only
// the Go standard library, plus domain-helper SHA-256 hex digest formatting.
package jcs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	errInvalidUTF8   = errors.New("jcs: invalid UTF-8 string")
	errInvalidNumber = errors.New("jcs: non-finite or invalid JSON number")
	errDuplicateKey  = errors.New("jcs: duplicate object key")
	errTrailingData  = errors.New("jcs: trailing data after JSON value")
)

// SHA256Prefixed returns "sha256:" followed by the lowercase hex SHA-256 digest.
func SHA256Prefixed(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Marshal encodes v into RFC 8785 canonical JSON bytes.
func Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("jcs: marshal: %w", err)
	}
	return Canonicalize(raw)
}

// HashValue canonicalizes v using RFC 8785 JCS and returns its prefixed SHA-256
// digest along with the canonical bytes.
func HashValue(v any) (string, []byte, error) {
	canonical, err := Marshal(v)
	if err != nil {
		return "", nil, err
	}
	return SHA256Prefixed(canonical), canonical, nil
}

// Canonicalize transforms a single JSON document into RFC 8785 canonical JSON,
// rejecting duplicate object keys, invalid numbers, invalid UTF-8, and trailing data.
func Canonicalize(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, errInvalidUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeStrictValue(dec)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("jcs: %w", err)
		}
		return nil, fmt.Errorf("%w: unexpected token %v", errTrailingData, tok)
	}

	var buf bytes.Buffer
	if err := encodeValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeStrictValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("jcs: decode: %w", err)
	}
	return decodeFromToken(dec, tok)
}

func decodeFromToken(dec *json.Decoder, tok json.Token) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("jcs: object key: %w", err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("jcs: expected string object key")
				}
				if _, exists := obj[key]; exists {
					return nil, fmt.Errorf("%w: %q", errDuplicateKey, key)
				}
				val, err := decodeStrictValue(dec)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("jcs: object end: %w", err)
			}
			if endTok != json.Delim('}') {
				return nil, errors.New("jcs: expected '}'")
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, err := decodeStrictValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("jcs: array end: %w", err)
			}
			if endTok != json.Delim(']') {
				return nil, errors.New("jcs: expected ']'")
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("jcs: unexpected delimiter %q", t)
		}
	case nil, bool, string, json.Number:
		return t, nil
	default:
		return nil, fmt.Errorf("jcs: unsupported token type %T", tok)
	}
}

func encodeValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		return encodeString(buf, x)
	case json.Number:
		return encodeNumberString(buf, x.String())
	case float64:
		return encodeFloat64(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return lessUTF16(keys[i], keys[j])
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := encodeValue(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("jcs: unsupported value type %T", v)
	}
	return nil
}

// lessUTF16 compares strings by UTF-16 code units as mandated by RFC 8785 §3.2.3.
func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	minLen := len(ua)
	if len(ub) < minLen {
		minLen = len(ub)
	}
	for i := 0; i < minLen; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// encodeString encodes a JSON string per RFC 8785 §3.2.2.2 without HTML escaping.
func encodeString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errInvalidUTF8
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

func encodeNumberString(buf *bytes.Buffer, s string) error {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("%w: %s", errInvalidNumber, s)
	}
	return encodeFloat64(buf, f)
}

// encodeFloat64 formats IEEE 754 binary64 numbers per ECMAScript Number::toString
// (RFC 8785 §3.2.2.3).
func encodeFloat64(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errInvalidNumber
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}

	// Shortest round-trip decimal representation in scientific form: d(.d*)e±exp.
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, expStr, ok := strings.Cut(sci, "e")
	if !ok {
		return fmt.Errorf("%w: %s", errInvalidNumber, sci)
	}
	exp, err := strconv.Atoi(expStr)
	if err != nil {
		return fmt.Errorf("%w: %s", errInvalidNumber, sci)
	}

	digits := strings.ReplaceAll(mantissa, ".", "")
	digits = strings.TrimRight(digits, "0")
	k := len(digits)
	n := exp + 1 // value = 0.<digits> * 10^n

	switch {
	case k <= n && n <= 21:
		buf.WriteString(digits)
		for i := 0; i < n-k; i++ {
			buf.WriteByte('0')
		}
	case 0 < n && n <= 21:
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
	case -6 < n && n <= 0:
		buf.WriteString("0.")
		for i := 0; i < -n; i++ {
			buf.WriteByte('0')
		}
		buf.WriteString(digits)
	default:
		buf.WriteByte(digits[0])
		if k > 1 {
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		if n-1 >= 0 {
			buf.WriteByte('+')
			buf.WriteString(strconv.Itoa(n - 1))
		} else {
			buf.WriteByte('-')
			buf.WriteString(strconv.Itoa(-(n - 1)))
		}
	}
	return nil
}

// RejectDuplicateKeys verifies that raw JSON contains no duplicate object keys
// anywhere in the document.
func RejectDuplicateKeys(raw []byte) error {
	if !utf8.Valid(raw) {
		return errInvalidUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if _, err := decodeStrictValue(dec); err != nil {
		return err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return fmt.Errorf("jcs: %w", err)
		}
		return fmt.Errorf("%w: unexpected token %v", errTrailingData, tok)
	}
	return nil
}
