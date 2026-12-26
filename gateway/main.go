// Copyright 2026 Mark V Madsen
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Policy struct {
	Version               string   `json:"version"`
	MaxHopDepth           int      `json:"max_hop_depth"`
	MaxFanoutPerLineage   int      `json:"max_fanout_per_lineage"`
	MaxUniqueDestinations int      `json:"max_unique_destinations"`
	WindowSeconds         int      `json:"window_seconds"`
	AllowScopeExpansion   bool     `json:"allow_scope_expansion"`
	OnTrip                string   `json:"on_trip"`
	AllowedDestinations   []string `json:"allowed_destinations"`
	Mode                  string   `json:"mode"` // "shadow" or "enforce"
}

type LineageState struct {
	CreatedAt    time.Time
	FanoutCount  int
	Destinations map[string]struct{}
	Frozen       bool
	Quarantined  bool
}

type Gateway struct {
	policy     Policy
	signingKey []byte
	mu         sync.Mutex
	lineages   map[string]*LineageState
	logger     *slog.Logger
}

func NewGateway(policy Policy, signingKey []byte, logger *slog.Logger) *Gateway {
	if policy.Mode == "" {
		policy.Mode = "enforce"
	}
	if policy.WindowSeconds <= 0 {
		policy.WindowSeconds = 60
	}
	return &Gateway{
		policy:     policy,
		signingKey: signingKey,
		lineages:   make(map[string]*LineageState),
		logger:     logger,
	}
}

func loadPolicy(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return Policy{}, err
	}
	return p, nil
}

func newUUIDv4Like() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (g *Gateway) signLineage(lineageID string, depth int, dest string) string {
	mac := hmac.New(sha256.New, g.signingKey)
	fmt.Fprintf(mac, "%s|%d|%s", lineageID, depth, dest)
	return hex.EncodeToString(mac.Sum(nil))
}

func (g *Gateway) destinationAllowed(dest string) bool {
	if len(g.policy.AllowedDestinations) == 0 {
		return false
	}
	for _, allowed := range g.policy.AllowedDestinations {
		if dest == allowed {
			return true
		}
	}
	return false
}

func (g *Gateway) emitEvent(event string, fields map[string]any) {
	attrs := make([]any, 0, len(fields)*2+2)
	attrs = append(attrs, "event", event)
	for k, v := range fields {
		attrs = append(attrs, k, v)
	}
	g.logger.Info("gateway_telemetry", attrs...)
}

func stripUntrustedHeaders(h http.Header) (spoofed bool) {
	for _, k := range []string{
		"X-Agent-Lineage-Id",
		"X-Agent-Hop-Chain",
		"X-Agent-Depth",
		"X-Agent-Parent-Digest",
		"X-Gateway-Sig",
	} {
		if h.Get(k) != "" {
			spoofed = true
		}
		h.Del(k)
	}
	return spoofed
}

func (g *Gateway) evaluateRequest(r *http.Request) (lineageID string, depth int, dest string, reason string, err error) {
	// Untrusted agent headers are always stripped before evaluation.
	spoofed := stripUntrustedHeaders(r.Header)

	dest = r.Header.Get("X-Target-Host")
	if dest == "" {
		dest = r.URL.Host
	}
	if dest == "" {
		return "", 0, "", "missing_destination", errors.New("missing destination")
	}

	parentLineage := r.Header.Get("X-Parent-Lineage-Id")
	parentDepth := 0
	if raw := r.Header.Get("X-Parent-Depth"); raw != "" {
		parsed, parseErr := strconv.Atoi(raw)
		if parseErr != nil || parsed < 0 {
			return "", 0, dest, "invalid_parent_depth", errors.New("invalid parent depth")
		}
		parentDepth = parsed
	}

	now := time.Now().UTC()
	window := time.Duration(g.policy.WindowSeconds) * time.Second

	g.mu.Lock()
	defer g.mu.Unlock()

	if parentLineage == "" {
		lineageID = newUUIDv4Like()
		depth = 0
	} else {
		lineageID = parentLineage
		depth = parentDepth + 1
	}

	state, exists := g.lineages[lineageID]
	if !exists {
		state = &LineageState{
			CreatedAt:    now,
			Destinations: make(map[string]struct{}),
		}
		g.lineages[lineageID] = state
	} else if now.Sub(state.CreatedAt) > window {
		// Reset sliding/fixed window state for v0.1 simplicity.
		state.CreatedAt = now
		state.FanoutCount = 0
		state.Destinations = make(map[string]struct{})
	}

	if state.Frozen || state.Quarantined {
		return lineageID, depth, dest, "lineage_contained", errors.New("lineage frozen or quarantined")
	}

	if spoofed {
		g.emitEvent("spoof_detected", map[string]any{
			"lineage_id": lineageID,
			"depth":      depth,
			"dest":       dest,
		})
	}

	if !g.destinationAllowed(dest) {
		g.tripBreakerLocked(state, lineageID, depth, dest, "destination_not_allowed")
		return lineageID, depth, dest, "destination_not_allowed", errors.New("destination not allowed")
	}

	if depth > g.policy.MaxHopDepth {
		g.tripBreakerLocked(state, lineageID, depth, dest, "lineage_depth_exceeded")
		return lineageID, depth, dest, "lineage_depth_exceeded", errors.New("max hop depth exceeded")
	}

	state.FanoutCount++
	if state.FanoutCount > g.policy.MaxFanoutPerLineage {
		g.tripBreakerLocked(state, lineageID, depth, dest, "lineage_fanout_exceeded")
		return lineageID, depth, dest, "lineage_fanout_exceeded", errors.New("max fanout exceeded")
	}

	state.Destinations[dest] = struct{}{}
	if g.policy.MaxUniqueDestinations > 0 && len(state.Destinations) > g.policy.MaxUniqueDestinations {
		g.tripBreakerLocked(state, lineageID, depth, dest, "destination_novelty_burst")
		return lineageID, depth, dest, "destination_novelty_burst", errors.New("destination novelty burst")
	}

	return lineageID, depth, dest, "allowed", nil
}

func (g *Gateway) tripBreakerLocked(state *LineageState, lineageID string, depth int, dest, reason string) {
	switch g.policy.OnTrip {
	case "quarantine_lineage":
		state.Quarantined = true
		g.emitEvent("lineage_quarantined", map[string]any{"lineage_id": lineageID, "reason": reason, "dest": dest})
	case "revoke_and_freeze":
		state.Frozen = true
		g.emitEvent("lineage_frozen", map[string]any{"lineage_id": lineageID, "reason": reason, "dest": dest})
	default:
		g.emitEvent(reason, map[string]any{"lineage_id": lineageID, "depth": depth, "dest": dest})
	}
}

func (g *Gateway) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lineageID, depth, dest, reason, err := g.evaluateRequest(r)
		if err != nil {
			g.emitEvent(reason, map[string]any{
				"lineage_id": lineageID,
				"depth":      depth,
				"dest":       dest,
				"mode":       g.policy.Mode,
			})
			if strings.EqualFold(g.policy.Mode, "shadow") {
				w.Header().Set("X-Gateway-Shadow-Decision", "deny:"+reason)
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"allowed":    false,
				"reason":     reason,
				"lineage_id": lineageID,
				"depth":      depth,
			})
			return
		}

		// Out-of-band credential injection happens here in production (never expose raw keys to agent).
		sig := g.signLineage(lineageID, depth, dest)
		g.emitEvent("lineage_request_allowed", map[string]any{
			"lineage_id": lineageID,
			"depth":      depth,
			"dest":       dest,
		})

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Agent-Lineage-Id", lineageID)
		w.Header().Set("X-Agent-Depth", strconv.Itoa(depth))
		w.Header().Set("X-Gateway-Sig", sig)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"allowed":    true,
			"lineage_id": lineageID,
			"depth":      depth,
			"dest":       dest,
		})
	})
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	policyPath := os.Getenv("GATEWAY_POLICY_PATH")
	if policyPath == "" {
		policyPath = "../spec/lineage-policy.v0.1.json"
	}

	policy, err := loadPolicy(policyPath)
	if err != nil {
		logger.Error("failed_to_load_policy", "err", err)
		os.Exit(1)
	}

	key := []byte(os.Getenv("GATEWAY_SIGNING_KEY"))
	if len(key) == 0 {
		key = []byte("dev-only-replace-with-kms-key")
	}

	addr := os.Getenv("GATEWAY_LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}

	gw := NewGateway(policy, key, logger)
	logger.Info("gateway_starting", "addr", addr, "mode", policy.Mode)
	if err := http.ListenAndServe(addr, gw.Handler()); err != nil {
		logger.Error("gateway_stopped", "err", err)
		os.Exit(1)
	}
}