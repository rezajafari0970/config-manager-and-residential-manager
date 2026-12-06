package main

import "testing"

func TestDefaultEgressWorkersBoundedByCPUs(t *testing.T) {
	for _, tc := range []struct{ cpus, want int }{{0, 3}, {1, 3}, {2, 6}, {4, 12}, {8, 24}, {64, 31}} {
		if got := defaultEgressWorkers(tc.cpus); got != tc.want {
			t.Fatalf("cpus %d got %d want %d", tc.cpus, got, tc.want)
		}
	}
}
