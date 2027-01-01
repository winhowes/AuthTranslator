package endpoint

import "strings"

// IntegrationName returns the canonical routing key or "" for an invalid
// name. Check the ASCII spelling before case folding so a Unicode character
// such as K cannot select an integration called k.
func IntegrationName(raw string) string {
	upper := false
	for i := range len(raw) {
		c := raw[i]
		switch {
		case 'A' <= c && c <= 'Z':
			upper = true
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '.', c == '_', c == '-':
		default:
			return ""
		}
	}
	if upper {
		return strings.ToLower(raw)
	}
	return raw
}
