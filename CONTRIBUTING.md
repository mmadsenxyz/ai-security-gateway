# Contributing to AI Security Gateway

Contributions are welcome under the Apache 2.0 license. Keep PRs focused on `v0.1` contracts, deterministic tests, and clear telemetry semantics.

## Local Checks

Before opening a PR, run the same checks CI runs:

```bash
make check-json
make vet
make test
make build