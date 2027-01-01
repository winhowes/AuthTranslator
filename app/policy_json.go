package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Read each object member before inserting it into a map. Unmarshal into a
// map would silently discard duplicate members and round large integer IDs.
func decodePolicyBody(body []byte) (map[string]any, bool) {
	if !utf8.Valid(body) {
		return nil, false
	}
	d := policyDecoder{Decoder: json.NewDecoder(bytes.NewReader(body)), remaining: 100_000}
	d.UseNumber()
	value, ok := d.value(0)
	if !ok {
		return nil, false
	}
	obj, object := value.(map[string]any)
	_, err := d.Token()
	return obj, object && err == io.EOF
}

// Bound materialized values as well as bytes. Small JSON elements in a
// wide array otherwise require far more memory than the original body.
type policyDecoder struct {
	*json.Decoder
	remaining int
}

func (d *policyDecoder) value(depth int) (any, bool) {
	if depth > 128 || d.remaining == 0 {
		return nil, false
	}
	d.remaining--
	t, err := d.Token()
	if err != nil {
		return nil, false
	}
	switch t {
	case json.Delim('{'):
		obj := make(map[string]any)
		for d.More() {
			token, err := d.Token()
			key, ok := token.(string)
			if err != nil || !ok {
				return nil, false
			}
			if _, duplicate := obj[key]; duplicate {
				return nil, false
			}
			value, ok := d.value(depth + 1)
			if !ok {
				return nil, false
			}
			obj[key] = value
		}
		end, err := d.Token()
		return obj, err == nil && end == json.Delim('}')
	case json.Delim('['):
		var list []any
		for d.More() {
			value, ok := d.value(depth + 1)
			if !ok {
				return nil, false
			}
			list = append(list, value)
		}
		end, err := d.Token()
		return list, err == nil && end == json.Delim(']')
	default:
		if n, ok := t.(json.Number); ok {
			// Bound the cost of exact decimal comparisons even for a
			// short number with an extremely large exponent.
			if len(n) > 256 {
				return nil, false
			}
			if pos := strings.IndexAny(string(n), "eE"); pos != -1 {
				if exp, err := strconv.ParseInt(string(n)[pos+1:], 10, 16); err != nil || exp < -1024 || exp > 1024 {
					return nil, false
				}
			}
		}
		return t, true
	}
}

// Numeric rules are decoded by YAML with their native integer or float type.
// Compare the round-trippable decimal representations without reducing both
// numbers to float64. A quoted numeric identifier remains a string.
func numericText(v any) (string, bool) {
	switch n := v.(type) {
	case json.Number:
		return string(n), true
	case int:
		return strconv.Itoa(n), true
	case int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return fmt.Sprint(v), true
	}
	return "", false
}

func numericEqual(data, rule any) bool {
	a, ok := numericText(data)
	if !ok {
		return false
	}
	b, ok := numericText(rule)
	if !ok {
		return false
	}
	if a == b {
		return true
	}
	// Unequal canonical integers need no arbitrary-precision parsing.
	if a != "-0" && b != "-0" && !strings.ContainsAny(a, ".eE") && !strings.ContainsAny(b, ".eE") {
		return false
	}
	return exactDecimal(a) == exactDecimal(b)
}

// A finite decimal has a unique sign, significant digits and power of ten
// once leading and trailing zeroes are removed. Never expand the exponent.
// The input is a bounded JSON number or the formatted form of a Go number.
type decimal struct {
	negative bool
	digits   string
	power    int
}

func exactDecimal(s string) decimal {
	s, negative := strings.CutPrefix(s, "-")
	power := 0
	if pos := strings.IndexAny(s, "eE"); pos != -1 {
		// The policy decoder already validated and bounded the exponent.
		power, _ = strconv.Atoi(s[pos+1:])
		s = s[:pos]
	}
	if whole, fraction, ok := strings.Cut(s, "."); ok {
		fraction = strings.TrimRight(fraction, "0")
		power -= len(fraction)
		s = whole + fraction
	}
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return decimal{} // all forms of signed zero
	}
	digits := strings.TrimRight(s, "0")
	return decimal{negative, digits, power + len(s) - len(digits)}
}
