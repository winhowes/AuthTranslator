package plugins

import "testing"

func TestOktaIntegration(t *testing.T) {
	i, err := Okta("o", "okta.example.com/", "tok")
	if err != nil || i.Destination != "https://okta.example.com" {
		t.Fatalf("unexpected destination: %s", i.Destination)
	}
	if got := i.OutgoingAuth[0].Params["prefix"]; got != "SSWS " {
		t.Fatalf("unexpected prefix: %v", got)
	}
}
