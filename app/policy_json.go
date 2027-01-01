package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/go-json-experiment/json/jsontext"
	"github.com/winhowes/AuthTranslator/internal/configfile"
)

// jsontext checks duplicate names and Unicode before values can take part
// in authorization. It reads directly from the buffered request body.
func decodePolicyBody(body []byte) (map[string]any, bool) {
	d := policyDecoder{Decoder: jsontext.NewDecoder(bytes.NewBuffer(body)), remaining: 100_000}
	value, ok := d.value(0)
	obj, object := value.(map[string]any)
	if !ok || !object {
		return nil, false
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return nil, false
	}
	return obj, true
}

// Bound materialized values as well as bytes. Small JSON elements in a
// wide array otherwise require far more memory than the original body.
type policyDecoder struct {
	*jsontext.Decoder
	remaining int
}

func (d *policyDecoder) value(depth int) (any, bool) {
	if depth > 128 || d.remaining == 0 {
		return nil, false
	}
	d.remaining--
	t, err := d.ReadToken()
	if err != nil {
		return nil, false
	}
	switch t.Kind() {
	case '{':
		obj := make(map[string]any)
		for d.PeekKind() != '}' {
			token, err := d.ReadToken()
			if err != nil {
				return nil, false
			}
			key := token.String()
			value, ok := d.value(depth + 1)
			if !ok {
				return nil, false
			}
			obj[key] = value
		}
		_, err := d.ReadToken()
		return obj, err == nil
	case '[':
		list := []any{}
		for d.PeekKind() != ']' {
			value, ok := d.value(depth + 1)
			if !ok {
				return nil, false
			}
			list = append(list, value)
		}
		_, err := d.ReadToken()
		return list, err == nil
	case '0':
		n := t.String()
		return json.Number(n), configfile.NumberInRange(n)
	case '"':
		return t.String(), true
	case 't', 'f':
		return t.Bool(), true
	default:
		return nil, t.Kind() == 'n'
	}
}

// JSON literals retain their full precision. Generated rules can use Go numbers.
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
