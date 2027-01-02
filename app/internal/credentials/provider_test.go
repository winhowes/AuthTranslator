package credentials

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestProviderTokenReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var tokens ProviderTokens[string]
		started, release := make(chan struct{}), make(chan struct{})
		client := &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
			status := 200
			credential := req.Header.Get("Authorization")
			if credential == "Bearer old" {
				status = 401
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(credential))}, nil
		})}
		read := func(identity string, fetch FetchToken) (string, error) {
			req, _ := http.NewRequestWithContext(t.Context(), "GET", "https://vault.example/test", nil)
			data, err := tokens.ReadSecret(client, req, identity, fetch)
			return string(data), err
		}
		done := make(chan error)
		go func() {
			_, err := read("a", func() (string, time.Time, error) {
				close(started)
				<-release
				return "old", time.Now().Add(time.Hour), nil
			})
			done <- err
		}()
		<-started
		tokens.ClearProviderTokens()
		miss := errors.New("unexpected refresh")
		failure := func() (string, time.Time, error) { return "", time.Time{}, miss }
		newToken := func() (string, time.Time, error) { return "current", time.Now().Add(time.Hour), nil }
		if got, err := read("a", newToken); got != "Bearer current" || err != nil {
			t.Fatal("reload blocked on retired provider", err)
		}
		close(release)
		if err := <-done; err != StatusError(401) {
			t.Fatalf("lost original status: %v", err)
		}
		if got, err := read("a", failure); got != "Bearer current" || err != nil {
			t.Fatal("old response invalidated a fresh token", err)
		}
		if got, err := read("b", failure); got != "" || !errors.Is(err, miss) {
			t.Fatal("crossed provider identities")
		}
	})
}
