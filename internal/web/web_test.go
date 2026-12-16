package web

import "testing"

func TestFormatTime(t *testing.T) {
	if got, want := formatTime("2026-12-16T03:44:22Z"), "16 Dec 2026, 03:44 UTC"; got != want {
		t.Fatalf("formatTime = %q, want %q", got, want)
	}
	if got := formatTime("not-a-time"); got != "not-a-time" {
		t.Fatalf("invalid input should pass through unchanged, got %q", got)
	}
}
