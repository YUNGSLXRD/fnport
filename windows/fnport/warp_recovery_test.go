package main

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestWarpLocalSetupNotReportedAsDownload(t *testing.T) {
	// No key and invalid tunnel IP. No socket or external probe can be started.
	w, err := startWarp(warpSettings{Address: "bad-address", I1: "unused"})
	if w != nil || err == nil || strings.Contains(err.Error(), "1 МБ") || strings.Contains(err.Error(), "bad-address") {
		t.Fatalf("unexpected setup diagnosis: %v", err)
	}
}

func TestWarpSocketFailureStopsEndpointSearch(t *testing.T) {
	failure := &udpSocketError{stage: "IP_UNICAST_IF", code: 10022}
	for _, keep := range []bool{false, true} {
		calls := 0
		var valid *warpTunnel
		if keep {
			valid = newOfflineWarpTunnel(t)
		}
		got, err := selectWarpExit(context.Background(), []string{"first", "second", "unused"}, time.Second,
			func(ctx context.Context, ep string) (*warpTunnel, time.Duration, string, error) {
				calls++
				if keep && calls == 1 {
					return valid, time.Millisecond, "HEL", nil
				}
				return nil, 0, "", failure
			})
		if keep {
			if err != nil || got != valid || calls != 2 {
				t.Fatal(got, err, calls)
			}
		} else if err != failure || got != nil || calls != 1 {
			t.Fatal(got, err, calls)
		}
	}
}

func TestWarpReportsOnlyAttemptedChecks(t *testing.T) {
	for colo, want := range map[string]error{"": errWarpNoExit, "DME": errWarpExitRegion, "HEL": errWarpDownload} {
		_, err := selectWarpExit(context.Background(), []string{"one"}, time.Second,
			func(context.Context, string) (*warpTunnel, time.Duration, string, error) {
				return nil, 0, colo, nil
			})
		if err != want {
			t.Fatal(colo, err)
		}
	}
}

func TestWarpSocketRetryAndCancellation(t *testing.T) {
	for _, stop := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			relay := &tcpRelay{ctx: ctx}
			ready := &warpTunnel{}
			var attempts atomic.Int32
			done := make(chan *warpTunnel, 1)
			start := time.Now()
			go func() {
				done <- relay.connectWarp(warpSettings{ctx: ctx, servicesOff: true}, func(ws warpSettings) (*warpTunnel, error) {
					if attempts.Add(1) == 1 {
						return nil, &udpSocketError{stage: "bind", code: 10048}
					}
					return ready, nil
				})
			}()
			synctest.Wait()
			if attempts.Load() != 1 || relay.warpWait.Load() || !strings.Contains(relay.warpStatus(false), "10048") {
				t.Fatal("missing socket status or blocked during retry")
			}
			if stop {
				cancel()
			}
			got := <-done
			if stop {
				if got != nil || attempts.Load() != 1 || relay.warp.Load() != nil {
					t.Fatal("restarted a stopped session")
				}
			} else if got != ready || relay.warp.Load() != ready || attempts.Load() != 2 || time.Since(start) != 5*time.Second {
				t.Fatal("did not recover after a transient bind failure")
			}
		})
	}
	if warpRetryDelay(errWarpNoExit, 0) != 5*time.Minute || warpRetryDelay(errWarpDevice, 0) != 0 || warpRetryDelay(&udpSocketError{}, 10) != 5*time.Minute {
		t.Fatal("wrong retry limits")
	}
}
