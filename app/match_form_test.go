package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestMatchForm(t *testing.T) {
	vals := url.Values{"a": {"1", "2"}, "b": {"x"}}
	rule := map[string]interface{}{"a": []interface{}{"2", "1"}, "b": "x"}
	if ok, _ := allowMode.matchFormReason(vals, rule); !ok {
		t.Fatal("expected match")
	}
}

func TestMatchFormMissingKey(t *testing.T) {
	vals := url.Values{"a": {"1"}}
	rule := map[string]interface{}{"b": "x"}
	if ok, _ := allowMode.matchFormReason(vals, rule); ok {
		t.Fatal("expected missing key to fail")
	}
}

func TestMatchFormMissingValue(t *testing.T) {
	vals := url.Values{"a": {"1"}}
	rule := map[string]interface{}{"a": []interface{}{"1", "2"}}
	if ok, _ := allowMode.matchFormReason(vals, rule); ok {
		t.Fatal("expected missing value to fail")
	}
}

func TestMatchFormNonString(t *testing.T) {
	vals := url.Values{"a": {"1"}}
	rule := map[string]interface{}{"a": []interface{}{1}}
	if ok, _ := allowMode.matchFormReason(vals, rule); ok {
		t.Fatal("expected non-string to fail")
	}
}

func TestMatchFormStringValue(t *testing.T) {
	vals := url.Values{"a": {"1"}}
	rule := map[string]interface{}{"a": "1"}
	if ok, _ := allowMode.matchFormReason(vals, rule); !ok {
		t.Fatal("expected string value match")
	}
	rule = map[string]interface{}{"a": "2"}
	if ok, _ := allowMode.matchFormReason(vals, rule); ok {
		t.Fatal("expected string value mismatch to fail")
	}
}

func TestMatchFormInvalidType(t *testing.T) {
	vals := url.Values{"a": {"1"}}
	rule := map[string]interface{}{"a": 1}
	if ok, _ := allowMode.matchFormReason(vals, rule); ok {
		t.Fatal("expected invalid type to fail")
	}
}

func TestMatchQuerySuccess(t *testing.T) {
	vals := url.Values{"a": {"1", "2"}, "b": {"x"}}
	rule := map[string][]string{"a": {"2", "1"}, "b": {"x"}}
	if ok, _ := (&requestCheck{r: &http.Request{}, query: vals}).matches(RequestConstraint{Query: rule}, allowMode); !ok {
		t.Fatal("expected match")
	}
}

func TestMatchQueryMissingKey(t *testing.T) {
	vals := url.Values{"a": {"1"}}
	rule := map[string][]string{"a": {"1"}, "b": {"2"}}
	if ok, _ := (&requestCheck{r: &http.Request{}, query: vals}).matches(RequestConstraint{Query: rule}, allowMode); ok {
		t.Fatal("expected missing key to fail")
	}
}

func TestMatchQueryMissingValue(t *testing.T) {
	vals := url.Values{"a": {"1"}, "b": {"x"}}
	rule := map[string][]string{"a": {"1", "2"}}
	if ok, _ := (&requestCheck{r: &http.Request{}, query: vals}).matches(RequestConstraint{Query: rule}, allowMode); ok {
		t.Fatal("expected missing value to fail")
	}
}

func TestMatchValuePrimitive(t *testing.T) {
	if !matchValue("a", "a") {
		t.Fatal("expected primitive match")
	}
	if matchValue("a", "b") {
		t.Fatal("expected primitive mismatch")
	}
}

func TestMatchValueMap(t *testing.T) {
	data := map[string]interface{}{"a": "1", "b": "2"}
	rule := map[string]interface{}{"a": "1"}
	if !matchValue(data, rule) {
		t.Fatal("expected map match")
	}
	rule2 := map[string]interface{}{"c": "3"}
	if matchValue(data, rule2) {
		t.Fatal("expected missing key to fail")
	}
}

func TestMatchValueArray(t *testing.T) {
	data := []interface{}{"a", "b", "c"}
	rule := []interface{}{"a", "c"}
	if !matchValue(data, rule) {
		t.Fatal("expected array match")
	}
	rule2 := []interface{}{"a", "d"}
	if matchValue(data, rule2) {
		t.Fatal("expected array mismatch")
	}
}

func TestMatchValueNested(t *testing.T) {
	data := map[string]interface{}{
		"arr": []interface{}{
			map[string]interface{}{"x": "1"},
			map[string]interface{}{"x": "2"},
		},
	}
	rule := map[string]interface{}{
		"arr": []interface{}{
			map[string]interface{}{"x": "2"},
		},
	}
	if !matchValue(data, rule) {
		t.Fatal("expected nested match")
	}
}

func TestMatchFormReasonVariants(t *testing.T) {
	vals := url.Values{"a": {"1"}}

	if ok, reason := allowMode.matchFormReason(vals, map[string]interface{}{"a": "1"}); !ok || reason != "" {
		t.Fatalf("expected success, got %v %q", ok, reason)
	}

	if ok, reason := allowMode.matchFormReason(vals, map[string]interface{}{"b": "2"}); ok || !strings.Contains(reason, "missing form field b") {
		t.Fatalf("missing field: %v %q", ok, reason)
	}

	if ok, reason := allowMode.matchFormReason(vals, map[string]interface{}{"a": []interface{}{"1", "2"}}); ok || !strings.Contains(reason, "form field a value mismatch") {
		t.Fatalf("missing value: %v %q", ok, reason)
	}

	if ok, reason := allowMode.matchFormReason(vals, map[string]interface{}{"a": []interface{}{"1", 2}}); ok || reason != "invalid rule" {
		t.Fatalf("bad slice element: %v %q", ok, reason)
	}

	if ok, reason := allowMode.matchFormReason(vals, map[string]interface{}{"a": 1}); ok || reason != "invalid rule" {
		t.Fatalf("bad type: %v %q", ok, reason)
	}
}

func TestDenylistFormJSONOnlyPredicate(t *testing.T) {
	rule := map[string]any{"attributes": map[string]any{"active": true}, "env": "dev"}
	for _, env := range []string{"dev", "prod"} {
		fields := url.Values{"attributes": {"a"}, "env": {env}}
		if ok, _ := denyMode.matchFormReason(fields, rule); ok != (env == "dev") {
			t.Fatalf("incorrect check for %q", env)
		}
	}
}
