package plugins

import "testing"

func TestWorkdayIntegration(t *testing.T) {
	i, err := Workday("w", "work.example.com/", "tok")
	if err != nil || i.Destination != "https://work.example.com/api" {
		t.Fatalf("unexpected destination: %s", i.Destination)
	}
	if got := i.OutgoingAuth[0].Params["prefix"]; got != "Bearer " {
		t.Fatalf("unexpected prefix: %v", got)
	}
}
