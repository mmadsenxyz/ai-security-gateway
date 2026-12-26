# ai-security-gateway
<p align="center">
  <img width="300px" src="ai-security-gateway-logo.png" alt="AI Security Gateway" width="100%">
</p>
An AI Security Gateway (Apache 2.0) to protect the internet against AI agent self-propagation ("Super Worms") via lineage tracking, hop-depth and fan-out enforcement, destination allowlists, and circuit breakers.
Original concept and code of limiting access to AI over the internet - by Mark V Madsen © 2026

## Repository Layout

- `spec/` — JSON policy schema (`lineage-policy.v0.1.json`) and threat-model contracts.
- `conformance/` — Conformance test matrix (`test-matrix.v0.1.md`, scenarios `CT-01`–`CT-03`).
- `gateway/` — Go HTTP policy proxy (`main.go`, `main_test.go`, `go.mod`).
- `examples/` — Concrete policy configs (`policy.shadow.json`, `policy.enforce.json`).

## Quickstart

Run verification checks from the repo root:

```bash
make check-json
make vet
make test
make build

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `GATEWAY_POLICY_PATH` | `examples/policy.enforce.json` | Path to the JSON lineage policy file |
| `GATEWAY_LISTEN_ADDR` | `127.0.0.1:8080` | Address and port the gateway listens on |
| `GATEWAY_SIGNING_KEY` | Dev-only fallback | HMAC-SHA256 key used to sign lineage headers |

## Contributing & Security

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for local checks and how to add new conformance test scenarios (`CT-XX`). Please report security vulnerabilities via GitHub Security Advisories or by opening an issue if it is a non-sensitive spec bug.

## License

Licensed under the [Apache License 2.0](LICENSE).