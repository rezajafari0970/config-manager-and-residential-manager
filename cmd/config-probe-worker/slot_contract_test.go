package main

import "testing"

func TestSupportedSlotCapacity(t *testing.T) {
	for _, tc := range []struct {
		value    string
		required int
		want     bool
	}{
		{"8\n", 20, false},
		{"12\n", 20, false},
		{"20\n", 20, true},
		{"21\n", 20, true},
		{"20x\n", 20, false},
		{"", 20, false},
		{"1000000000000000", 20, false},
	} {
		if got := supportedSlotCapacity([]byte(tc.value), tc.required); got != tc.want {
			t.Fatalf("slot capacity=%q required=%d got=%t want=%t", tc.value, tc.required, got, tc.want)
		}
	}
}
