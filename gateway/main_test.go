// Copyright 2026 Mark V Madsen
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func testGateway(mode string) *Gateway {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewGateway(Policy{
		Version:               "0.1",
		MaxHopDepth:           3,
		MaxFanoutPerLineage:   5,
		MaxUniqueDestinations: 2,
		WindowSeconds:         60,
		OnTrip:                "revoke_and_freeze",
		AllowedDestinations:   []string{"api.docs.internal", "hooks.example.com"},
		Mode:                  mode,
	}, []byte("test-signing-key"), logger)
}

func TestStripSpoofedHeadersAndEnforceDepth(t *testing.T) {
	gw := testGateway("enforce")
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL, nil)
	req.Header.Set("X-Target-Host", "api.docs.internal")
	req.Header.Set("X-Parent-Lineage-Id", "lineage-1")
	req.Header.Set("X-Parent-Depth", "3") // next hop = 4 > max_hop_depth (3)
	req.Header.Set("X-Agent-Depth", "0")   // spoofed header must be stripped

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
}

func TestFreezePreventsSubsequentCalls(t *testing.T) {
	gw := testGateway("enforce")
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	// Trip breaker with depth 4
	req1, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req1.Header.Set("X-Target-Host", "api.docs.internal")
	req1.Header.Set("X-Parent-Lineage-Id", "lineage-freeze")
	req1.Header.Set("X-Parent-Depth", "3")
	resp1, _ := http.DefaultClient.Do(req1)
	resp1.Body.Close()

	// Subsequent valid-looking call on same lineage should still be frozen
	req2, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req2.Header.Set("X-Target-Host", "api.docs.internal")
	req2.Header.Set("X-Parent-Lineage-Id", "lineage-freeze")
	req2.Header.Set("X-Parent-Depth", "1")
	resp2, _ := http.DefaultClient.Do(req2)
	resp2.Body.Close()

	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected frozen lineage to return 403, got %d", resp2.StatusCode)
	}
}