# PAAP v2 Conformance (Reference Runner)

This folder contains a small Node-based conformance runner for the reference implementation in this repository.

It is intended to:
- keep the repo honest as the reference code evolves
- provide a template for third-party conformance runners

Run:
```bash
node protocol/paapv2/conformance/run.js
```

Note: The vectors in `packages/paapv2-server/test-vectors/` cover the repository’s reference suites. The public v1 suite described in `protocol/paapv2/V1.md` should be added with its own dedicated vectors and runner as implementations mature.

