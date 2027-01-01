package authplugins

import (
	"encoding/json"
	"testing"
)

// sample struct for parsing
type sampleParams struct {
	A string `json:"a"`
	B int    `json:"b"`
}

func TestParseParamsSuccess(t *testing.T) {
	m := map[string]interface{}{"a": "foo", "b": 2}
	cfg, err := ParseParams[sampleParams](m)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.A != "foo" || cfg.B != 2 {
		t.Fatalf("unexpected result: %#v", cfg)
	}
}

func TestParseParamsUnknownField(t *testing.T) {
	m := map[string]interface{}{"a": "foo", "b": 2, "c": true}
	if _, err := ParseParams[sampleParams](m); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestParseParamsTypeMismatch(t *testing.T) {
	m := map[string]interface{}{"a": "foo", "b": "bad"}
	if _, err := ParseParams[sampleParams](m); err == nil {
		t.Fatal("expected type error")
	}
}

func TestParseParamsMarshalError(t *testing.T) {
	m := map[string]interface{}{"bad": make(chan int)}
	if _, err := ParseParams[sampleParams](m); err == nil {
		t.Fatal("expected marshal error")
	}
}

func TestParseParamsNumbers(t *testing.T) {
	cfg, err := ParseParams[struct {
		ID     int64 `json:"id"`
		Values []any `json:"values"`
	}](map[string]any{"id": int64(9007199254740993), "values": []any{uint64(18446744073709551615), json.Number("1.0000000000000001")}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ID != 9007199254740993 || cfg.Values[0] != json.Number("18446744073709551615") || cfg.Values[1] != json.Number("1.0000000000000001") {
		t.Fatalf("rounded config values: %#v", cfg)
	}
}
