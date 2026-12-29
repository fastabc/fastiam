package ldap

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// --- Filter Compiler (RFC 4515 subset: AND &, OR |, NOT !, present =*, equality =) ---

// EncodeFilter compiles an RFC 4515 search filter expression into RFC 4511 BER bytes.
func EncodeFilter(f string) ([]byte, error) {
	return compileFilter(f, 0)
}

func compileFilter(f string, depth int) ([]byte, error) {
	if depth >= maxFilterDepth {
		return nil, errors.New("ldap: filter too deeply nested")
	}
	f = strings.TrimSpace(f)
	if len(f) < 2 || f[0] != '(' || f[len(f)-1] != ')' {
		return nil, fmt.Errorf("ldap: invalid filter %q", f)
	}
	inner := strings.TrimSpace(f[1 : len(f)-1])
	if inner == "" {
		return nil, errors.New("ldap: empty filter")
	}
	switch inner[0] {
	case '&', '|':
		parts, err := splitSubFilters(inner[1:])
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		for _, p := range parts {
			enc, err := compileFilter(p, depth+1)
			if err != nil {
				return nil, err
			}
			buf.Write(enc)
		}
		tag := byte(0xa0) // AND
		if inner[0] == '|' {
			tag = 0xa1 // OR
		}
		return berWrap(tag, buf.Bytes()), nil
	case '!':
		sub, err := compileFilter(strings.TrimSpace(inner[1:]), depth+1)
		if err != nil {
			return nil, err
		}
		return berWrap(0xa2, sub), nil
	default:
		k, v, ok := strings.Cut(inner, "=")
		attrName := strings.TrimSpace(k)
		if !ok || !validAttribute.MatchString(attrName) {
			return nil, fmt.Errorf("ldap: unsupported filter expression %q", inner)
		}
		if v == "*" {
			return berWrap(0x87, []byte(attrName)), nil // present
		}
		var buf bytes.Buffer
		buf.Write(berOctetString(attrName))
		value, err := unescapeFilterValue(v)
		if err != nil {
			return nil, err
		}
		buf.Write(berWrap(0x04, value))
		return berWrap(0xa3, buf.Bytes()), nil // equalityMatch
	}
}

func splitSubFilters(s string) ([]string, error) {
	var parts []string
	depth := 0
	start := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			if depth == 0 {
				start = i
			}
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, errors.New("ldap: unbalanced parentheses")
			}
			if depth == 0 && start >= 0 {
				parts = append(parts, s[start:i+1])
				start = -1
			}
		default:
			if depth == 0 && s[i] != ' ' {
				return nil, errors.New("ldap: unexpected filter delimiter")
			}
		}
	}
	if depth != 0 || len(parts) == 0 {
		return nil, fmt.Errorf("ldap: malformed compound filter %q", s)
	}
	return parts, nil
}

// Equality assertions in BER carry raw bytes, not RFC 4515 filter text.
func unescapeFilterValue(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+2 >= len(s) {
				return nil, errors.New("ldap: truncated filter escape")
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return nil, errors.New("ldap: invalid filter escape")
			}
			out = append(out, byte(v))
			i += 2
		case '*', '(', ')', 0:
			return nil, errors.New("ldap: unsupported filter assertion")
		default:
			out = append(out, s[i])
		}
	}
	return out, nil
}

// EscapeFilterValue escapes special characters in a search filter assertion value per RFC 4515.
func EscapeFilterValue(v string) string {
	r := strings.NewReplacer(
		`\`, `\5c`,
		`*`, `\2a`,
		`(`, `\28`,
		`)`, `\29`,
		"\x00", `\00`,
	)
	return r.Replace(v)
}
