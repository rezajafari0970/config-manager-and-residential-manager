package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
)

func TestProbeLeaseRenewal(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []int
		wait     time.Duration
		wantLive bool
	}{
		{"transient failure followed by renewal", []int{500, 200}, 115 * time.Second, true},
		{"ownership withdrawn", []int{409}, 21 * time.Second, false},
		{"original grant expires", []int{503}, usableProbeLease + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				j := probe.Job{Identity: "sample", Hash: "source", Token: "lease", Revision: 2}
				var renews, completes int
				c := client{http: &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
					status := http.StatusOK
					switch r.URL.Path {
					case "/renew":
						var got probe.Job
						if err := json.NewDecoder(r.Body).Decode(&got); err != nil || got.Hash != j.Hash || got.Token != j.Token || got.Revision != j.Revision || got.Identity != j.Identity {
							t.Errorf("renewal did not use the claimed lease: %v", err)
						}
						status = tc.statuses[min(renews, len(tc.statuses)-1)]
						renews++
					case "/complete":
						completes++
					default:
						t.Errorf("unexpected path %q", r.URL.Path)
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("true"))}, nil
				})}}
				ctx, cancel := c.leaseContext(t.Context(), time.Now(), j)
				defer cancel()
				time.Sleep(tc.wait)
				synctest.Wait()
				if (ctx.Err() == nil) != tc.wantLive {
					t.Fatalf("lease state after %v: %v", tc.wait, ctx.Err())
				}
				c.complete(ctx, probe.Result{Hash: j.Hash, Token: j.Token, Revision: j.Revision})
				if tc.wantLive {
					if renews < 2 || completes != 1 {
						t.Fatalf("recovered lease: renewals=%d completions=%d", renews, completes)
					}
				} else if completes != 0 || renews == 0 || (tc.statuses[0] == 409 && renews != 1) {
					t.Fatalf("invalid lease: renewals=%d completions=%d", renews, completes)
				}
			})
		})
	}
}

func TestProbeLeaseIncludesElapsedClaimTime(t *testing.T) {
	c := client{}
	ctx, cancel := c.leaseContext(t.Context(), time.Now().Add(-usableProbeLease), probe.Job{})
	defer cancel()
	if ctx.Err() == nil {
		t.Fatal("accepted a grant already outside its local lease horizon")
	}
	c.complete(ctx, probe.Result{})
}
