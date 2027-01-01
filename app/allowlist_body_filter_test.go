package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	yaml "go.yaml.in/yaml/v4"
)

// helper to create request preserving body
func req(method string, body []byte) *http.Request {
	r := httptest.NewRequest(method, "http://x", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestBodyArrayMatching(t *testing.T) {
	body := []byte(`{"arr":[1,2,3]}`)
	tests := []struct {
		name string
		rule map[string]interface{}
		want bool
	}{
		{
			name: "exact",
			rule: map[string]interface{}{"arr": []interface{}{float64(1), float64(2), float64(3)}},
			want: true,
		},
		{
			name: "subset",
			rule: map[string]interface{}{"arr": []interface{}{float64(1), float64(3)}},
			want: true,
		},
		{
			name: "unordered subset",
			rule: map[string]interface{}{"arr": []interface{}{float64(3), float64(1)}},
			want: true,
		},
		{
			name: "missing element",
			rule: map[string]interface{}{"arr": []interface{}{float64(1), float64(4)}},
			want: false,
		},
	}

	for _, tt := range tests {
		r := req(http.MethodPost, body)
		if got := validateRequest(r, RequestConstraint{Body: tt.rule}); got != tt.want {
			t.Errorf("%s: got %v want %v", tt.name, got, tt.want)
		}
	}
}

func TestBodyArrayRuleRejectsScalarValue(t *testing.T) {
	body := []byte(`{"channel":"C123"}`)
	rule := map[string]interface{}{"channel": []interface{}{"C123", "C456"}}
	r := req(http.MethodPost, body)
	if validateRequest(r, RequestConstraint{Body: rule}) {
		t.Fatal("expected scalar body value to fail an array rule")
	}
}

func TestBodyObjectMatching(t *testing.T) {
	body := []byte(`{"foo":"bar","num":1,"extra":true}`)
	tests := []struct {
		name string
		rule map[string]interface{}
		want bool
	}{
		{
			name: "exact",
			rule: map[string]interface{}{"foo": "bar", "num": float64(1), "extra": true},
			want: true,
		},
		{
			name: "subset",
			rule: map[string]interface{}{"foo": "bar"},
			want: true,
		},
		{
			name: "missing",
			rule: map[string]interface{}{"foo": "bar", "missing": "x"},
			want: false,
		},
	}
	for _, tt := range tests {
		r := req(http.MethodPost, body)
		if got := validateRequest(r, RequestConstraint{Body: tt.rule}); got != tt.want {
			t.Errorf("%s: got %v want %v", tt.name, got, tt.want)
		}
	}
}

func TestBodyNestedMatching(t *testing.T) {
	body := []byte(`{"obj":{"inner":"x","arr":[1,2]}}`)
	tests := []struct {
		name string
		rule map[string]interface{}
		want bool
	}{
		{
			name: "nested object",
			rule: map[string]interface{}{"obj": map[string]interface{}{"inner": "x"}},
			want: true,
		},
		{
			name: "nested array subset",
			rule: map[string]interface{}{"obj": map[string]interface{}{"arr": []interface{}{float64(2)}}},
			want: true,
		},
		{
			name: "nested fail",
			rule: map[string]interface{}{"obj": map[string]interface{}{"inner": "y"}},
			want: false,
		},
	}
	for _, tt := range tests {
		r := req(http.MethodPost, body)
		if got := validateRequest(r, RequestConstraint{Body: tt.rule}); got != tt.want {
			t.Errorf("%s: got %v want %v", tt.name, got, tt.want)
		}
	}
}

func TestBodyNumericTypeMismatch(t *testing.T) {
	body := []byte(`{"num":1}`)
	var rule map[string]interface{}
	if err := yaml.Unmarshal([]byte("num: 1"), &rule); err != nil {
		t.Fatal(err)
	}

	r := req(http.MethodPost, body)
	if !validateRequest(r, RequestConstraint{Body: rule}) {
		t.Fatal("expected numeric types to match")
	}
}

func gzipFixture(t testing.TB, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if _, err := io.WriteString(z, data); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGzipPolicyBody(t *testing.T) {
	const media = "application/json"
	input := `{"role":"read","padding":"` + strings.Repeat("a", 512) + `"}`
	raw := gzipFixture(t, input)
	limit := int64(len(input))
	cons := RequestConstraint{Body: map[string]any{"role": "read"}}
	old := authplugins.MaxBodySize
	t.Cleanup(func() { authplugins.MaxBodySize = old })
	for _, tc := range []struct {
		name, ct string
		codings  []string
		data     []byte
		max      int64
		want     bool
	}{
		{"json at limit", media, []string{"gzip"}, raw, limit, true},
		{"vendor json", "application/vnd.items+json", []string{"GZip"}, raw, limit, true},
		{"form", "application/x-www-form-urlencoded", []string{"x-gzip"}, gzipFixture(t, "role=read"), limit, true},
		{"identity", media, []string{"identity"}, []byte(input), limit, true},
		{"disabled limit", media, []string{"gzip"}, raw, 0, true},
		{"expanded too large", media, []string{"gzip"}, raw, limit - 1, false},
		{"compressed too large", media, []string{"gzip"}, raw, int64(len(raw) - 1), false},
		{"bad header", media, []string{"gzip"}, []byte(input), limit, false},
		{"truncated", media, []string{"gzip"}, raw[:len(raw)-2], limit, false},
		{"checksum", media, []string{"gzip"}, append(bytes.Clone(raw[:len(raw)-1]), raw[len(raw)-1]^0xff), limit, false},
		{"trailing bytes", media, []string{"gzip"}, append(bytes.Clone(raw), 'x'), limit, false},
		{"multiple members", "application/x-www-form-urlencoded", []string{"gzip"}, append(gzipFixture(t, "role=re"), gzipFixture(t, "ad")...), limit, false},
		{"stacked", media, []string{"gzip, identity"}, raw, limit, false},
		{"separate", media, []string{"gzip", "identity"}, raw, limit, false},
		{"blank", media, []string{""}, raw, limit, false},
		{"other", media, []string{"br"}, raw, limit, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authplugins.MaxBodySize = tc.max
			r := newRequest("POST", "http://test", tc.ct, tc.data)
			r.Header["Content-Encoding"] = tc.codings
			check := requestCheck{r: r}
			if ok, why := check.matches(cons, allowMode); ok != tc.want {
				t.Errorf("allow=%t want=%t (%s)", ok, tc.want, why)
			}
			other := RequestConstraint{Body: map[string]any{"role": "write"}}
			if blocked, _ := check.matches(other, denyMode); blocked == tc.want {
				t.Errorf("deny=%t for nonmatching predicate", blocked)
			}
			remaining, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(remaining, tc.data) {
				t.Fatalf("original request changed: %v", err)
			}
		})
	}
}

func TestUnconstrainedEncodingIsStreamed(t *testing.T) {
	r := newRequest("POST", "/", "application/octet-stream", nil)
	r.Body = errReadCloser{}
	r.Header.Set("Content-Encoding", "custom")
	check := requestCheck{r: r}
	if ok, _ := check.matches(RequestConstraint{}, allowMode); !ok || check.bodyRead {
		t.Fatal("inspected an unfiltered body")
	}
}

func BenchmarkGzipPolicy(b *testing.B) {
	for _, size := range []int{256, 64 << 10} {
		wire := gzipFixture(b, `{"role":"read","v":"`+strings.Repeat("x", size)+`"}`)
		rule := RequestConstraint{Body: map[string]any{"role": "read"}}
		b.Run("padding="+strconv.Itoa(size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r := &http.Request{
					Header: http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}},
					Body:   io.NopCloser(bytes.NewReader(wire)), ContentLength: int64(len(wire)),
				}
				if !validateRequest(r, rule) {
					b.Fatal("policy rejected")
				}
				r.Body.Close()
			}
		})
	}
}
