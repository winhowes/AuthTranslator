package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/winhowes/AuthTranslator/internal/configfile"
)

// TestMatchPath verifies wildcard path matching
func TestMatchPath(t *testing.T) {
	cases := []struct {
		patt string
		path string
		ok   bool
	}{
		{"/foo/*", "/foo/bar", true},
		{"/foo/*", "/foo/bar/baz", false},
		{"/foo/**", "/foo/bar/baz", true},
		{"/bar/**", "/bar", true},
		{"**", "/any/thing", true},
		{"**/bar", "foo/bar", true},
		{"**/bar", "bar", true},
		{"foo/**/baz", "foo/bar/baz", true},
		{"foo/**/baz", "foo/baz", true},
		{"foo/**/baz", "foo/a/b/c/baz", true},
	}
	for _, c := range cases {
		if got := matchPath(c.patt, c.path); got != c.ok {
			t.Errorf("matchPath(%q,%q)=%v want %v", c.patt, c.path, got, c.ok)
		}
	}
}

// helper to build request with body preserved
func newRequest(method, urlStr, ct string, body []byte) *http.Request {
	r := httptest.NewRequest(method, urlStr, bytes.NewReader(body))
	r.Header.Set("Content-Type", ct)
	return r
}

func TestValidateRequestHeaders(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://x", nil)
	r.Header.Set("X-Test", "val")
	if !validateRequest(r, RequestConstraint{Headers: map[string][]string{"X-Test": {"val"}}}) {
		t.Fatal("expected header match")
	}
	r2 := httptest.NewRequest(http.MethodGet, "http://x", nil)
	if validateRequest(r2, RequestConstraint{Headers: map[string][]string{"X-Test": {"val"}}}) {
		t.Fatal("expected failure without header")
	}

	r3 := httptest.NewRequest(http.MethodGet, "http://x", nil)
	r3.Header.Set("X-Test", "v")
	if !validateRequest(r3, RequestConstraint{Headers: map[string][]string{"x-test": {"v"}}}) {
		t.Fatal("expected case-insensitive header match")
	}
}

func TestValidateRequestJSONBody(t *testing.T) {
	body := []byte(`{"a":"b","arr":[1,2]}`)
	r := newRequest(http.MethodPost, "http://x", "application/json", body)
	cons := RequestConstraint{Body: map[string]interface{}{"a": "b", "arr": []interface{}{float64(1)}}}
	if !validateRequest(r, cons) {
		t.Fatal("expected body match")
	}
}

func TestValidateRequestFormBody(t *testing.T) {
	form := url.Values{"a": {"1", "3"}, "b": {"2"}}
	r := newRequest(http.MethodPost, "http://x", "application/x-www-form-urlencoded", []byte(form.Encode()))
	cons := RequestConstraint{Body: map[string]interface{}{"a": []interface{}{"1", "3"}, "b": "2"}}
	if !validateRequest(r, cons) {
		t.Fatal("expected form match")
	}
}

func TestValidateRequestQuery(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://x?a=1&a=2&b=3", nil)
	cons := RequestConstraint{Query: map[string][]string{"a": {"1", "2"}, "b": {"3"}}}
	if !validateRequest(r, cons) {
		t.Fatal("expected query match")
	}
	r2 := httptest.NewRequest(http.MethodGet, "http://x?a=1", nil)
	if validateRequest(r2, cons) {
		t.Fatal("expected missing query to fail")
	}
}

func TestValidateRequestBodyMismatch(t *testing.T) {
	body := []byte(`{"a":"x"}`)
	r := newRequest(http.MethodPost, "http://x", "application/json", body)
	cons := RequestConstraint{Body: map[string]interface{}{"a": "b"}}
	if validateRequest(r, cons) {
		t.Fatal("expected body mismatch to fail")
	}
}

func TestValidateRequestUnknownContentType(t *testing.T) {
	r := newRequest(http.MethodPost, "http://x", "text/plain", []byte("ignored"))
	cons := RequestConstraint{Body: map[string]interface{}{"foo": "bar"}}
	if validateRequest(r, cons) {
		t.Fatal("unsupported content type must not satisfy a body constraint")
	}
}

func TestSplitPathEmpty(t *testing.T) {
	got := splitPath("")
	if len(got) != 0 {
		t.Fatalf("expected empty slice, got %v", got)
	}
}

// errReadCloser returns an error when read to trigger GetBody failures.
type errReadCloser struct{}

func (errReadCloser) Read(p []byte) (int, error) { return 0, errors.New("boom") }
func (errReadCloser) Close() error               { return nil }

func TestValidateRequestBodyErrors(t *testing.T) {
	// read error
	r := httptest.NewRequest(http.MethodPost, "http://x", nil)
	r.Body = errReadCloser{}
	r.Header.Set("Content-Type", "application/json")
	if validateRequest(r, RequestConstraint{Body: map[string]interface{}{"a": "b"}}) {
		t.Fatal("expected false on body read error")
	}

	// bad JSON
	r2 := httptest.NewRequest(http.MethodPost, "http://x", strings.NewReader("{"))
	r2.Header.Set("Content-Type", "application/json")
	if validateRequest(r2, RequestConstraint{Body: map[string]interface{}{"a": "b"}}) {
		t.Fatal("expected false on json parse error")
	}

	// bad form encoding
	r3 := httptest.NewRequest(http.MethodPost, "http://x", strings.NewReader("%zz"))
	r3.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if validateRequest(r3, RequestConstraint{Body: map[string]interface{}{"a": "1"}}) {
		t.Fatal("expected false on form parse error")
	}

	// no constraints should succeed
	r4 := httptest.NewRequest(http.MethodGet, "http://x", nil)
	if !validateRequest(r4, RequestConstraint{}) {
		t.Fatal("expected success with no constraints")
	}
}

func TestMatchSegmentsEdgeCases(t *testing.T) {
	cases := []struct {
		pattern []string
		path    []string
		ok      bool
	}{
		{[]string{}, []string{}, true},
		{[]string{"a"}, []string{}, false},
		{[]string{"**"}, []string{}, true},
		{[]string{"**"}, []string{"a"}, true},
		{[]string{"**", "b"}, []string{"a", "b"}, true},
		{[]string{"**", "b"}, []string{"**", "nested", "b"}, true},
		{[]string{"*", "b"}, []string{"a", "b"}, true},
		{[]string{"a", "b"}, []string{"a"}, false},
		{[]string{"**", "**", "b"}, []string{"a", "b"}, true},
		{[]string{"a", "**", "b", "**", "c"}, []string{"a", "x", "b", "y", "z", "c"}, true},
		{[]string{"**", "a", "**", "b"}, []string{"x", "a", "y", "c"}, false},
	}
	for i, tt := range cases {
		if got := matchSegments(tt.pattern, tt.path); got != tt.ok {
			t.Errorf("case %d: got %v want %v", i, got, tt.ok)
		}
	}
}

func TestMatchSegmentsDoubleStarPathologicalFailure(t *testing.T) {
	pattern := make([]string, 0, 65)
	for i := 0; i < 32; i++ {
		pattern = append(pattern, "**", "a")
	}
	pattern = append(pattern, "c")

	path := make([]string, 33)
	for i := range path {
		path[i] = "a"
	}
	path[len(path)-1] = "b"

	if matchSegments(pattern, path) {
		t.Fatal("expected pathological double-star pattern to fail")
	}
}

func TestMatchSegmentsMatchesRecursiveSemantics(t *testing.T) {
	patterns := segmentPermutations([]string{"a", "b", "*", "**"}, 5)
	paths := segmentPermutations([]string{"a", "b"}, 4)

	for _, pattern := range patterns {
		for _, path := range paths {
			got := matchSegments(pattern, path)
			want := recursiveMatchSegments(pattern, path)
			if got != want {
				t.Fatalf("matchSegments(%v, %v)=%v want %v", pattern, path, got, want)
			}
		}
	}
}

func segmentPermutations(tokens []string, maxLen int) [][]string {
	var out [][]string
	var build func([]string, int)
	build = func(prefix []string, remaining int) {
		cp := append([]string(nil), prefix...)
		out = append(out, cp)
		if remaining == 0 {
			return
		}
		for _, token := range tokens {
			build(append(prefix, token), remaining-1)
		}
	}
	build(nil, maxLen)
	return out
}

func recursiveMatchSegments(pattern, path []string) bool {
	if len(pattern) == 0 {
		return len(path) == 0
	}
	if pattern[0] == "**" {
		return recursiveMatchSegments(pattern[1:], path) ||
			(len(path) > 0 && recursiveMatchSegments(pattern, path[1:]))
	}
	if len(path) == 0 {
		return false
	}
	if pattern[0] == "*" || pattern[0] == path[0] {
		return recursiveMatchSegments(pattern[1:], path[1:])
	}
	return false
}

func TestNumericPolicyTypes(t *testing.T) {
	cases := []struct {
		val  interface{}
		want float64
		ok   bool
	}{
		{int(1), 1, true},
		{int8(2), 2, true},
		{int16(3), 3, true},
		{int32(4), 4, true},
		{int64(5), 5, true},
		{uint(6), 6, true},
		{uint8(7), 7, true},
		{uint16(8), 8, true},
		{uint32(9), 9, true},
		{uint64(10), 10, true},
		{float32(11.5), 11.5, true},
		{float64(12.5), 12.5, true},
		{"nope", 0, false},
	}
	for i, tt := range cases {
		if numericEqual(tt.val, tt.want) != tt.ok {
			t.Errorf("case %d: numeric comparison failed for %T", i, tt.val)
		}
	}
}

func TestMatchBodyMapReasonSuccess(t *testing.T) {
	data := map[string]interface{}{
		"a":   "b",
		"arr": []interface{}{float64(1), float64(2)},
	}
	rule := map[string]interface{}{
		"a":   "b",
		"arr": []interface{}{float64(1)},
	}
	ok, reason := matchBodyMapReason(data, rule)
	if !ok || reason != "" {
		t.Fatalf("expected success, got ok=%v reason=%q", ok, reason)
	}
}

func TestMatchBodyMapReasonMissingField(t *testing.T) {
	data := map[string]interface{}{"a": "b"}
	rule := map[string]interface{}{"a": "b", "c": "d"}
	ok, reason := matchBodyMapReason(data, rule)
	if ok || reason != "missing body field c" {
		t.Fatalf("expected missing field failure, got ok=%v reason=%q", ok, reason)
	}
}

func TestMatchBodyMapReasonNestedMismatch(t *testing.T) {
	data := map[string]interface{}{"a": map[string]interface{}{"b": "c"}}
	rule := map[string]interface{}{"a": map[string]interface{}{"b": "d"}}
	ok, reason := matchBodyMapReason(data, rule)
	if ok || reason != "body field a.b value mismatch" {
		t.Fatalf("expected mismatch failure, got ok=%v reason=%q", ok, reason)
	}
}

func TestMatchBodyMapSuccess(t *testing.T) {
	data := map[string]interface{}{
		"a":   "b",
		"arr": []interface{}{float64(1), float64(2)},
	}
	rule := map[string]interface{}{
		"a":   "b",
		"arr": []interface{}{float64(1)},
	}
	if !matchBodyMap(data, rule) {
		t.Fatal("expected matchBodyMap to succeed")
	}
}

func TestMatchBodyMapFailure(t *testing.T) {
	data := map[string]interface{}{"a": "b"}
	rule := map[string]interface{}{"a": "b", "c": "d"}
	if matchBodyMap(data, rule) {
		t.Fatal("expected matchBodyMap to fail")
	}
}

func TestPolicyJSONNumbers(t *testing.T) {
	for _, tc := range []struct {
		json string
		rule any
		want bool
	}{
		{"9007199254740993", int64(9007199254740993), true},
		{"9007199254740992", int64(9007199254740993), false},
		{"9007199254740993", int64(9007199254740992), false},
		{"18446744073709551615", uint64(18446744073709551615), true},
		{"9.007199254740993e15", int64(9007199254740993), true},
		{"1.000", 1, true}, {"1.00000000000000001", 1, false},
		{"-0", 0, true}, {"0.3", float64(0.3), true}, {"1e-25", 0, false},
		{`"123"`, 123, false}, {"123", "123", false}, {"false", false, true}, {"null", nil, true},
	} {
		r := newRequest("POST", "http://test", "application/json", []byte(`{"id":`+tc.json+`}`))
		if got := validateRequest(r, RequestConstraint{Body: map[string]any{"id": tc.rule}}); got != tc.want {
			t.Errorf("%s vs %#v matched %t", tc.json, tc.rule, got)
		}
	}
}

func TestPolicyJSONRequiresUnambiguousObjects(t *testing.T) {
	for _, body := range []string{
		`{"a":1,"a":2}`, `{"a":null,"\u0061":2}`, `{"nested":[{"a":1,"a":1}]}`,
		`{"a":{},"b":{"x":1,"x":2}}`, `{"a":1} {"a":2}`, `{"a":1} null`, `{"a":1} junk`,
		`{"a":tr`, `{not-a-key}`, `{"a":[}`, `{"a":[1,]}`, `{"a":1`, "null", "[]", "", "{\"\xff\":1}",
		`{"\ud800":"ok"}`, `{"a":["\udfff"]}`, `{"x":"\ud800\ud800"}`,
		`{"n":2e}`, `{"n":1e99999999}`, `{"n":` + strings.Repeat("1", 257) + "}",
		`{"x":` + strings.Repeat("[", 129) + strings.Repeat("]", 129) + "}",
		`{"x":[` + strings.Repeat("0,", 100_000) + "0]}",
	} {
		if _, ok := decodePolicyBody([]byte(body)); ok {
			t.Errorf("accepted %.70q", body)
		}
	}
	if _, ok := decodePolicyBody([]byte(`{"a":[{},true,0,null],"b":{"a":1}}`)); !ok {
		t.Fatal("different objects can reuse a key")
	}
}

func TestPolicyJSONUnicodeAndLimits(t *testing.T) {
	rule := RequestConstraint{Body: map[string]any{"id": "\ufffd"}}
	for _, tc := range []struct {
		text string
		want bool
	}{
		{`{"id":"\ud800"}`, false}, {`{"id":"\udfff"}`, false},
		{`{"id":"\ufffd"}`, true}, {"{\"id\":\"\ufffd\"}", true},
	} {
		r := newRequest("POST", "http://test", "application/json", []byte(tc.text))
		if validateRequest(r, rule) != tc.want {
			t.Errorf("incorrect Unicode comparison for %q", tc.text)
		}
	}
	obj, ok := decodePolicyBody([]byte(`{"\ud83d\ude80":"\\ud800","flags":[true,false,null],"id":1.200e2}`))
	if !ok || obj["\U0001f680"] != `\ud800` || obj["id"] != json.Number("1.200e2") ||
		!matchValue(obj["flags"], []any{true, false, nil}) {
		t.Error("valid Unicode pair, literal escape, scalar values or precise number lost")
	}
	// The root object and its immediate child both count as values.
	for _, count := range []int{99_998, 99_999} {
		body := `{"x":[` + strings.Repeat("0,", count-1) + "0]}"
		if _, ok := decodePolicyBody([]byte(body)); ok != (count == 99_998) {
			t.Errorf("wrong result for %d values", count+2)
		}
	}
	for _, depth := range []int{127, 128} {
		body := `{"x":` + strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth) + "}"
		if _, ok := decodePolicyBody([]byte(body)); ok != (depth == 127) {
			t.Errorf("wrong result for depth %d", depth+1)
		}
	}
}

func FuzzPolicyStringRoundTrip(f *testing.F) {
	f.Add("id", "\U0001f680\ufffd")
	f.Add("\x00", `\ud800`)
	f.Fuzz(func(t *testing.T, key, value string) {
		if !utf8.ValidString(key) || !utf8.ValidString(value) {
			return
		}
		body, err := json.Marshal(map[string]string{key: value})
		if err != nil {
			t.Fatal(err)
		}
		wire := bytes.Clone(body)
		obj, ok := decodePolicyBody(body)
		if !ok || len(obj) != 1 || obj[key] != value || !bytes.Equal(wire, body) {
			t.Fatal("valid name, value or original wire bytes changed")
		}
	})
}

func BenchmarkDecodePolicyBody(b *testing.B) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"small", `{"id":9007199254740993,"op":"write","allow":true}`},
		{"numbers", `{"items":[` + strings.Repeat("1.000123,", 1023) + `0]}`},
		{"objects", `{"items":[` + strings.Repeat(`{"role":"read","id":42},`, 1023) + `{"role":"write"}]}`},
		{"largeString", `{"content":"` + strings.Repeat("a", 128<<10) + `"}`},
	} {
		b.Run(tc.name, func(b *testing.B) {
			body := []byte(tc.body)
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := decodePolicyBody(body); !ok {
					b.Fatal("invalid fixture")
				}
			}
		})
	}
}

func TestPolicyRepeatedFields(t *testing.T) {
	for _, tc := range []struct {
		got, want   []string
		allow, deny bool
	}{
		{[]string{"1", "2"}, []string{"1"}, false, true},
		{[]string{"2", "1"}, []string{"1", "2"}, true, true},
		{[]string{"1", "1"}, []string{"1"}, false, true},
		{[]string{"1", "2"}, []string{"1", "1"}, false, false},
		{[]string{"1", "1"}, []string{"1", "1"}, true, true},
		{[]string{"1", "1", "2"}, []string{"1", "2"}, false, true},
		{[]string{"1"}, []string{"1", "2"}, false, false},
		{[]string{"1", "2"}, nil, true, true},
		{nil, nil, false, false},
	} {
		if allowMode.valuesMatch(tc.got, tc.want) != tc.allow || denyMode.valuesMatch(tc.got, tc.want) != tc.deny {
			t.Errorf("got %v vs %v", tc.got, tc.want)
		}
	}
	for _, tc := range []struct {
		r *http.Request
		c RequestConstraint
	}{
		{httptest.NewRequest("GET", "/?env=prod&env=dev", nil), RequestConstraint{Query: map[string][]string{"env": {"prod"}}}},
		{newRequest("POST", "/", "application/x-www-form-urlencoded", []byte("env=prod&env=dev")), RequestConstraint{Body: map[string]any{"env": "prod"}}},
		{&http.Request{Header: http.Header{"X-Env": []string{"dev", "prod"}}}, RequestConstraint{Headers: map[string][]string{"X-Env": {"prod"}}}},
	} {
		check := requestCheck{r: tc.r}
		if ok, _ := check.matches(tc.c, allowMode); ok {
			t.Error("extra value allowed")
		}
		if ok, _ := check.matches(tc.c, denyMode); !ok {
			t.Error("extra value canceled a block")
		}
	}
}

func testPolicy(t testing.TB, rules []CallRule) *policy {
	t.Helper()
	p, err := buildAllowlist("reports", []CallerConfig{{Rules: rules}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEscapedSegmentPolicy(t *testing.T) {
	for _, tc := range []struct {
		target, pattern string
		allow, deny     bool
	}{
		{"/events/a%2Fb", "/events/**", true, true},
		{"/events/a%2fb", "/events/*", false, true},
		{"/events/a%2Fb", "/events/a/b", false, true},
		{"/events/a%2fb", "/events/a/*", false, true},
		{"/events/x%2Fy", "/events/a/*", false, false},
		{"/events/%61", "/events/a", true, true},
	} {
		r := httptest.NewRequest("GET", tc.target, nil)
		rule := CallRule{Path: tc.pattern, Methods: map[string]RequestConstraint{"GET": {}}}
		rules := testPolicy(t, []CallRule{rule})
		check := requestCheck{r: r}
		denied, _ := check.denied(rules, "alice")
		_, allowed, _ := check.allowed(rules, "alice", r.URL.Path, "GET")
		if allowed != tc.allow || denied != tc.deny {
			t.Errorf("%s vs %s got allow %t deny %t", tc.target, tc.pattern, allowed, denied)
		}
	}
}

func BenchmarkBodyArrayMatch(b *testing.B) {
	for _, tc := range []struct {
		name        string
		other, want string
		rule        any
	}{
		{"strings", `"green"`, `"blue"`, "blue"},
		{"objects", `{"data":{"role":"read"}}`, `{"data":{"role":"write"}}`, map[string]any{"data": map[string]any{"role": "write"}}},
		{"ids", "9007199254740992", "9007199254740993", int64(9007199254740993)},
		{"decimal", "1.0000000000000001", "1.000", 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			data, ok := decodePolicyBody([]byte(`{"items":[` + strings.Repeat(tc.other+",", 1023) + tc.want + `]}`))
			if !ok {
				b.Fatal("invalid fixture")
			}
			rule := map[string]any{"items": []any{tc.rule}}
			b.ReportAllocs()
			for b.Loop() {
				if ok, reason := matchBodyMapReason(data, rule); !ok {
					b.Fatal(reason)
				}
			}
		})
	}
}

func TestBodyMatchReportsOnlyFinalMismatch(t *testing.T) {
	rule := map[string]any{"items": []any{
		map[string]any{"payload": map[string]any{"role": "allowed"}},
	}}
	data := map[string]any{"items": []any{
		map[string]any{"payload": map[string]any{"role": "other"}},
		map[string]any{"payload": map[string]any{"extra": "ignored"}},
	}}
	if ok, reason := matchValueReason(data, rule, "request"); ok || reason != "body field request.items missing element" {
		t.Fatalf("wrong array result %t %q", ok, reason)
	}
	data["items"] = append(data["items"].([]any), map[string]any{"payload": map[string]any{"role": "allowed", "extra": true}})
	if ok, reason := matchValueReason(data, rule, "request"); !ok || reason != "" {
		t.Fatalf("lost a later matching element %t %q", ok, reason)
	}
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{"items":[9007199254740992,9.007199254740993e15]}`, true},
		{`{"items":[9007199254740992,"9007199254740993"]}`, false},
		{`{"items":[9007199254740993.0001]}`, false},
	} {
		body, ok := decodePolicyBody([]byte(tc.raw))
		if !ok || matchBodyMap(body, map[string]any{"items": []any{int64(9007199254740993)}}) != tc.want {
			t.Errorf("wrong ID result for %s", tc.raw)
		}
	}
}

func FuzzExactPolicyNumbers(f *testing.F) {
	for _, pair := range [][2]string{
		{"1.00000000000000001", "1"}, {"1.000", "1"},
		{"-0.0", "0e+1024"}, {"-0", "0"}, {"0.00120", "12e-4"},
		{"3.123e-3", "3123e-6"}, {"-15.00", "-1.5E+01"}, {"-1.2", "1.2"},
		{"0.12e+1024", "12e+1022"}, {"1.2e-1024", "12e-1023"},
		{"100", "1e2"}, {"9007199254740992", "9007199254740993"},
		{"18446744073709551615", "18446744073709551615.0"},
		{"9.007199254740993e15", "9007199254740993"},
	} {
		f.Add(pair[0], pair[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		if len(a) > 256 || len(b) > 256 {
			return
		}
		body, ok := decodePolicyBody([]byte(`{"a":` + a + `,"b":` + b + `}`))
		if !ok {
			return
		}
		x, xok := body["a"].(json.Number)
		y, yok := body["b"].(json.Number)
		if !xok || !yok {
			return
		}
		left, lok := new(big.Rat).SetString(x.String())
		right, rok := new(big.Rat).SetString(y.String())
		if !lok || !rok || numericEqual(x, y) != (left.Cmp(right) == 0) {
			t.Fatalf("decimal comparison disagrees with exact rationals for %s and %s", x, y)
		}
	})
}

func TestPolicyAlternativeDiagnostics(t *testing.T) {
	// Include a literal %s in a field name. Diagnostics include the
	// configured field, never the submitted or configured value.
	for _, tc := range []struct {
		name, media, body string
		first, last       RequestConstraint
		reason            string
	}{
		{"nested", "application/json", `{"settings":{"team%s":"blue"}}`,
			RequestConstraint{Body: map[string]any{"settings": map[string]any{"team%s": "red"}}},
			RequestConstraint{Body: map[string]any{"settings": map[string]any{"team%s": "blue"}}},
			"body field settings.team%s value mismatch"},
		{"query", "", "",
			RequestConstraint{Query: map[string][]string{"team": {"red"}}},
			RequestConstraint{Query: map[string][]string{"team": {"blue"}}},
			"query param team value mismatch"},
		{"header", "", "",
			RequestConstraint{Headers: map[string][]string{"X-Team": {"red"}}},
			RequestConstraint{Headers: map[string][]string{"X-Team": {"blue"}}},
			"header X-Team value mismatch"},
		{"form", "application/x-www-form-urlencoded", "team=blue",
			RequestConstraint{Body: map[string]any{"team": "red"}},
			RequestConstraint{Body: map[string]any{"team": "blue"}},
			"form field team value mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRequest("POST", "/jobs?team=blue", tc.media, []byte(tc.body))
			r.Header.Set("X-Team", "blue")
			rule := func(c RequestConstraint) CallRule {
				return CallRule{Path: "/jobs", Segments: []string{"jobs"}, Methods: map[string]RequestConstraint{"POST": c}}
			}
			rules := []CallRule{rule(tc.first), rule(RequestConstraint{Headers: map[string][]string{"Other": {}}}), rule(tc.last)}
			check := requestCheck{r: r}
			for _, n := range []int{2, 3} {
				want := n == 3
				p := testPolicy(t, rules[:n])
				_, granted, why := check.allowed(p, "user", "/jobs", "POST")
				denied, _ := check.denied(p, "user")
				reason := tc.reason
				if want {
					reason = ""
				}
				if granted != want || denied != want || why != reason {
					t.Fatalf("%d rules: granted=%t denied=%t reason=%q, want %t and %q", n, granted, denied, why, want, reason)
				}
			}
		})
	}
}

func BenchmarkPolicyAlternatives(b *testing.B) {
	// Exercise the policy scan separately from request parsing. A route
	// may have many grants for the same operation, each for a different team.
	for _, kind := range []string{"json", "nested", "query", "header", "form", "deny", "single"} {
		b.Run(kind, func(b *testing.B) {
			total := 64
			if kind == "single" {
				total = 1
			}
			rules := make([]CallRule, total)
			for j := range rules {
				team := "other-" + strconv.Itoa(j)
				if j == total-1 && kind != "deny" {
					team = "target"
				}
				c := RequestConstraint{}
				switch kind {
				case "header":
					c.Headers = map[string][]string{"X-Team": {team}}
				case "query":
					c.Query = map[string][]string{"team": {team}}
				case "nested":
					c.Body = map[string]any{"settings": map[string]any{"team": team}}
				default:
					c.Body = map[string]any{"team": team}
				}
				rules[j] = CallRule{Path: "/jobs", Segments: []string{"jobs"}, Methods: map[string]RequestConstraint{"POST": c}}
			}
			p := testPolicy(b, rules)
			r := httptest.NewRequest("POST", "/jobs?team=target", nil)
			r.Header.Set("X-Team", "target")
			check := requestCheck{r: r, bodyRead: true, query: r.URL.Query(),
				jsonBody: map[string]any{"team": "target", "settings": map[string]any{"team": "target"}}}
			if kind == "form" {
				check.form = r.URL.Query()
			}
			b.ReportAllocs()
			for b.Loop() {
				if kind == "deny" {
					if match, _ := check.denied(p, "user"); match {
						b.Fatal("unexpected denial")
					}
				} else if _, ok, reason := check.allowed(p, "user", "/jobs", "POST"); !ok || reason != "" {
					b.Fatal("final grant missed", reason)
				}
			}
		})
	}
}

// Measure a whole policy lookup, including request-path preparation.
// Route counts vary independently of the number of matching constraints.
func BenchmarkPolicyPaths(b *testing.B) {
	for _, n := range []int{1, 16, 512, 4096} {
		rules := make([]CallRule, n)
		for i := range rules {
			rules[i] = CallRule{Path: "/v1/jobs/" + strconv.Itoa(i), Methods: map[string]RequestConstraint{"GET": {}}}
		}
		allow, err := buildAllowlist("reports", []CallerConfig{{ID: "worker", Rules: rules}})
		if err != nil {
			b.Fatal(err)
		}
		deny, err := buildDenylist("reports", []DenylistCaller{{ID: "worker", Rules: rules}})
		if err != nil {
			b.Fatal(err)
		}
		b.Run("last/"+strconv.Itoa(n), func(b *testing.B) {
			r := httptest.NewRequest("GET", rules[n-1].Path, nil)
			b.ReportAllocs()
			for b.Loop() {
				c := requestCheck{r: r}
				if _, ok, _ := c.allowed(allow, "worker", r.URL.Path, r.Method); !ok {
					b.Fatal("missed last path")
				}
			}
		})
		b.Run("miss/"+strconv.Itoa(n), func(b *testing.B) {
			r := httptest.NewRequest("GET", "/v1/jobs/other", nil)
			b.ReportAllocs()
			for b.Loop() {
				c := requestCheck{r: r}
				if ok, _ := c.denied(deny, "worker"); ok {
					b.Fatal("unexpected denial")
				}
			}
		})
	}
}

func TestPolicyCallerPrecedence(t *testing.T) {
	grant := func(path string) []CallRule {
		return []CallRule{{Path: path, Methods: map[string]RequestConstraint{"GET": {}}}}
	}
	rules := []CallerConfig{
		{Rules: grant("/fallback")},
		{IDRegex: `svc-.*`, Rules: grant("/group")},
		{IDRegex: `.*-42`, Rules: grant("/second")},
		{IDRegex: "empty", Rules: []CallRule{}},
		{ID: "svc-fixed", Rules: grant("/direct")},
		{ID: "svc-empty", Rules: []CallRule{}},
	}
	p, err := buildAllowlist("test", rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, path    string
		allow, deny bool
	}{
		{"svc-42", "/group", true, true},
		{"svc-42", "/second", true, true},
		{"svc-42", "/fallback", false, true},
		{"svc-fixed", "/group", false, true},
		{"svc-fixed", "/direct", true, true},
		{"svc-fixed", "/fallback", false, true},
		{"svc-empty", "/group", false, true},
		{"empty", "/fallback", false, true},
		{"a-svc-test", "/fallback", true, true},
		{"a-svc-test", "/group", false, false},
		{"", "/fallback", true, true},
		{"*", "/fallback", true, true},
	} {
		r := httptest.NewRequest("GET", tc.path, nil)
		check := requestCheck{r: r}
		_, ok, _ := check.allowed(p, tc.id, tc.path, "get")
		denied, _ := check.denied(p, tc.id)
		if ok != tc.allow || denied != tc.deny {
			t.Errorf("%q on %s: allow=%t deny=%t", tc.id, tc.path, ok, denied)
		}
	}
	named, err := buildAllowlist("test", []CallerConfig{{IDRegex: ".*", Rules: grant("/")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "*"} {
		check := requestCheck{r: httptest.NewRequest("GET", "/", nil)}
		if _, ok, _ := check.allowed(named, id, "/", "GET"); ok {
			t.Error("an anonymous request used a named grant")
		}
		if denied, _ := check.denied(named, id); denied {
			t.Error("anonymous request matched a named denial")
		}
	}
}

func TestPolicyRegexPaths(t *testing.T) {
	for _, tc := range []struct {
		expr, target string
		allow, deny  bool
	}{
		{`/a|/b`, "/a", true, true},
		{`/a|/b`, "/b/", false, false},
		{`/a|/b`, "/admin", false, false},
		{`/a|/b`, "/xx/b", false, false},
		{`/jobs/\d+`, "/jobs/%31%32?q=3", true, true},
		{`/jobs/\d+`, "/jobs//12", false, false},
		{`/jobs/.*`, "/jobs/a%2Fb", true, true},
		{`/jobs/[^/]+`, "/jobs/a%2fb", false, true},
		{`/jobs/a/b`, "/jobs/a%2fb", false, true},
		{`/jobs/a%2Fb`, "/jobs/%61%2fb", false, true},
		{`/jobs/a%2Fb`, "/jobs/a%252Fb", true, true},
		{`/jobs/a(?:/|%2F)b`, "/jobs/%61%2Fb", true, true},
		{`/jobs/a%2Fb`, "/jobs/a/b", false, false},
	} {
		p := testPolicy(t, []CallRule{{PathRegex: configfile.Pattern(tc.expr), Methods: map[string]RequestConstraint{"GET": {}}}})
		req := httptest.NewRequest("GET", tc.target, nil)
		check := requestCheck{r: req}
		_, allowed, _ := check.allowed(p, "a", req.URL.Path, "GET")
		denied, _ := check.denied(p, "a")
		if allowed != tc.allow || denied != tc.deny {
			t.Errorf("pattern %s on %s: allow=%t deny=%t", tc.expr, tc.target, allowed, denied)
		}
	}
}

func TestRegexAndExactValuesMatchOneArrayItem(t *testing.T) {
	cons := RequestConstraint{BodyRegex: map[string]any{
		"jobs": []any{map[string]any{"name": `build-\d+`, "active": true, "attempt": 2}},
	}}
	p := testPolicy(t, []CallRule{{Path: "/", Methods: map[string]RequestConstraint{"POST": cons}}})
	for _, tc := range []struct {
		items string
		want  bool
	}{
		{`{"name":"build-7","active":true,"attempt":2}`, true},
		{`{},{"name":"build-8","active":true,"attempt":2.0,"extra":true}`, true},
		{`{"name":"build-7","active":false,"attempt":2},{"name":"test-7","active":true,"attempt":2}`, false},
		{`{"name":"build-7","active":"true","attempt":2}`, false},
		{`{"name":"build-7","active":true,"attempt":"2"}`, false},
		{`{"name":"build-7","active":true,"attempt":3}`, false},
	} {
		r := newRequest("POST", "/", "application/json", []byte(`{"jobs":[`+tc.items+`]}`))
		check := requestCheck{r: r}
		_, allowed, _ := check.allowed(p, "a", "/", "POST")
		denied, _ := check.denied(p, "a")
		if allowed != tc.want || denied != tc.want {
			t.Errorf("jobs %s: allow=%t deny=%t, want %t", tc.items, allowed, denied, tc.want)
		}
	}
}

func TestPolicyRegexForm(t *testing.T) {
	p := testPolicy(t, []CallRule{{Path: "/", Methods: map[string]RequestConstraint{"POST": {
		Body: map[string]any{"type": "job"}, BodyRegex: map[string]any{"region": "us|eu"},
	}}}})
	for _, tc := range []struct {
		body        string
		allow, deny bool
	}{
		{"type=job&region=us", true, true},
		{"type=job&region=eu&region=us", true, true},
		{"type=job&region=us&region=uk", false, true},
		{"type=job&region=uk", false, false},
		{"type=job", false, false},
		{"type=other&region=us", false, false},
		{"region=%XX", false, true},
	} {
		req := newRequest("POST", "/", "application/x-www-form-urlencoded", []byte(tc.body))
		check := requestCheck{r: req}
		_, allowed, _ := check.allowed(p, "a", "/", "POST")
		denied, _ := check.denied(p, "a")
		if allowed != tc.allow || denied != tc.deny {
			t.Errorf("form %s: allow=%t deny=%t", tc.body, allowed, denied)
		}
	}
}

func TestIndexedRuleOrder(t *testing.T) {
	rule := func(path, pattern, header string) CallRule {
		return CallRule{Path: path, PathRegex: configfile.Pattern(pattern), Methods: map[string]RequestConstraint{
			"GET": {Headers: map[string][]string{header: {}}},
		}}
	}
	glob := rule("/jobs/*", "", "Glob")
	exact := rule("/jobs/7", "", "Exact")
	pattern := rule("", `/jobs/\d+`, "Pattern")
	unrelated := rule("/jobs/8", "", "Wrong")
	for _, tc := range []struct {
		rules []CallRule
		first string
	}{
		{[]CallRule{unrelated, rule("/other/*", "", "WrongGlob"), glob, exact, pattern}, "Glob"},
		{[]CallRule{rule("", "/jobs/[a-z]+", "WrongRegex"), exact, pattern, glob}, "Exact"},
		{[]CallRule{exact, pattern, unrelated, glob}, "Exact"},
		{[]CallRule{pattern, glob, exact}, "Pattern"},
	} {
		p := testPolicy(t, tc.rules)
		req := httptest.NewRequest("GET", "/jobs/7", nil)
		check := requestCheck{r: req}
		if _, ok, why := check.allowed(p, "", req.URL.Path, req.Method); ok || why != "missing header "+tc.first {
			t.Errorf("first failure %s, want %s", why, tc.first)
		}
		for _, header := range []string{"Glob", "Pattern", "Exact"} {
			req.Header.Set(header, "1")
			if _, ok, why := check.allowed(p, "", req.URL.Path, req.Method); !ok || why != "" {
				t.Errorf("missed %s: %s", header, why)
			}
			req.Header.Del(header)
		}
	}
}

func TestSinglePathMethodPredicates(t *testing.T) {
	for _, multi := range []bool{false, true} {
		rules := []CallRule{{Path: "/items", Methods: map[string]RequestConstraint{
			"GET":  {},
			"PUT":  {QueryRegex: map[string]string{"scope": "write|all"}},
			"POST": {Query: map[string][]string{"scope": {"new"}}},
		}}}
		if multi {
			rules = append(rules, CallRule{Path: "/more", Methods: map[string]RequestConstraint{"GET": {}}})
		}
		p := testPolicy(t, rules)
		for _, tc := range []struct {
			method, target string
			ok             bool
		}{
			{"GET", "/items", true},
			{"GET", "/items/", true},
			{"GET", "/item", false},
			{"PUT", "/items", false},
			{"PUT", "/items?scope=all", true},
			{"PUT", "/items?scope=new", false},
			{"POST", "/items?scope=all", false},
			{"POST", "/items?scope=new", true},
			{"PATCH", "/items?scope=new", false},
		} {
			r := httptest.NewRequest(tc.method, tc.target, nil)
			check := requestCheck{r: r}
			_, ok, _ := check.allowed(p, "abc", r.URL.Path, r.Method)
			denied, _ := check.denied(p, "abc")
			if ok != tc.ok || denied != tc.ok {
				t.Errorf("%s %s multiple paths=%v allow=%v deny=%v", tc.method, tc.target, multi, ok, denied)
			}
		}
	}
}

func TestPolicyBodyCharsetLabels(t *testing.T) {
	cons := RequestConstraint{BodyRegex: map[string]any{"team": "café"}}
	for _, tc := range []struct{ media, body string }{
		{"application/json", `{"team":"café"}`},
		{"application/vnd.api+json", `{"team":"café"}`},
		{"application/x-www-form-urlencoded", "team=caf%C3%A9"},
	} {
		for _, charset := range []string{"utf8", "UTF8", `"Utf-8"`, "iso-8859-1", "UTF-16"} {
			r := newRequest("POST", "/", tc.media+"; charset="+charset, []byte(tc.body))
			want := !strings.HasPrefix(charset, "iso-") && charset != "UTF-16"
			if allowed, why := validateRequestReason(r, cons); allowed != want {
				t.Errorf("%s %s: allowed=%t reason=%q", tc.media, charset, allowed, why)
			}
		}
	}
}

func TestEncodedPathViewsAreLazy(t *testing.T) {
	r := httptest.NewRequest("GET", "/files/a%2Fb", nil)
	check := requestCheck{r: r}
	methods := map[string]RequestConstraint{"GET": {}}
	exact := testPolicy(t, []CallRule{{Path: "/files/a/b", Methods: methods}, {Path: "/other", Methods: methods}})
	if _, ok, _ := check.allowed(exact, "", r.URL.Path, r.Method); ok {
		t.Fatal("ambiguous exact grant")
	}
	if denied, _ := check.denied(exact, ""); !denied {
		t.Fatal("missed decoded denial")
	}
	if check.path.escaped != "" || check.path.escapedSegments != nil || check.path.segments != nil {
		t.Fatal("eagerly split an encoded literal")
	}
	mixed := testPolicy(t, []CallRule{
		{PathRegex: "/files/a/b", Methods: methods},
		{Path: "/files/a/*", Methods: methods},
		{PathRegex: "/files/.*", Methods: methods},
	})
	if _, ok, _ := check.allowed(mixed, "", r.URL.Path, r.Method); !ok || check.path.escaped != "/files/a%2Fb" || len(check.path.escapedSegments) != 2 {
		t.Fatal("failed to check both path interpretations on demand")
	}
}
