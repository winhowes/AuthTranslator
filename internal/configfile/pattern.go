package configfile

import (
	"errors"
	"regexp"
	"regexp/syntax"
)

// Pattern is an optional selector. An explicit empty selector must not be
// mistaken for an omitted caller ID, which selects the wildcard caller.
type Pattern string

func (p *Pattern) UnmarshalText(text []byte) error {
	if len(text) == 0 {
		return errors.New("empty pattern")
	}
	*p = Pattern(text)
	return nil
}

// CompilePattern matches the entire input, including for alternation and
// multiline flags. Parse the expression on its own before adding anchors so
// parentheses or a trailing \Q cannot change the surrounding expression.
func CompilePattern(expr string) (*regexp.Regexp, error) {
	parsed, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil, err
	}
	return regexp.Compile(`\A(?:` + parsed.String() + `)\z`)
}
