# ai-security-gateway
An AI Secure Gateway to protect the internet.
v0.1.0 — Initial Reference Baseline

First public baseline of AI Security Gateway (Apache 2.0), establishing the policy contract, conformance matrix, Go reference proxy, and CI checks for early forks and experimentation.
Highlights

    Policy Spec & Examples (spec/, examples/): Added spec/lineage-policy.v0.1.json (covering mode, hop depth, fan-out limits, rolling windows, destination allowlists, and on_trip breaker actions) along with validated examples/policy.shadow.json and examples/policy.enforce.json.

    Conformance Matrix (conformance/): Added conformance/test-matrix.v0.1.md defining scenarios CT-01 (recursive sub-agent spawn & header spoofing), CT-02 (exfiltration/allowlist containment), and CT-03 (bounded fan-out).

    Go Gateway (gateway/): Implemented the HTTP proxy baseline with untrusted header stripping, HMAC-SHA256 lineage signing, per-lineage window/fan-out/destination tracking, structured JSON telemetry (slog), and unit tests.

    Shadow & Enforce Modes:

        shadow: logs policy denials and returns 202 Accepted with X-Gateway-Shadow-Decision for safe rollout observation.

        enforce: blocks violations with 403 Forbidden and trips circuit breakers (revoke_and_freeze / quarantine_lineage).

    Tooling & CI (.github/workflows/ci.yml, Makefile, .gitignore): Added JSON validation, go vet, go test -race, and binary build checks.

Known Limitations (v0.1.0)

    Lineage state is in-memory only (not shared across replicas).

    No reverse-proxy upstream forwarding or out-of-band credential broker integration yet.

    Uses a dev-only signing key fallback unless GATEWAY_SIGNING_KEY is provided; gateway/go.mod may still need a module-path sync to your fork/org.