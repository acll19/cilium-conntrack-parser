package main

import "testing"

func TestIsNewEntry(t *testing.T) {
	seen := map[string]struct{}{
		"existing-flow": {},
	}

	tests := []struct {
		name string
		id   string
		want bool
	}{
		{name: "new entry with zero counters", id: "new-flow", want: true},
		{name: "existing entry", id: "existing-flow", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isNewEntry(seen, tt.id); got != tt.want {
				t.Fatalf("isNewEntry(%q) = %t, want %t", tt.id, got, tt.want)
			}
		})
	}
}
