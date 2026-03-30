# PAAP v2 Suite Registry

PAAP v2 is suite-driven: the protocol defines roles, messages, and storage rules, while cryptographic details are provided by a suite.

## v1 Mandatory Suite (MUST implement)

`PAAPv2-PP-0x0002-RSABSSA-SHA384-PSS-2048`

This suite is a publicly verifiable blind-signature suite (RSABSSA + RSA-PSS) designed to satisfy the PAAP v2 Separation Requirement: the Service verifies redemption using only the Issuer public key.

## Reference / Demo Suites (NOT for production)

These suites exist to keep the repository runnable and to demonstrate the PAAP flow. They are not intended as the final, standardized public suite.

- `PAAPv2-DEMO-RAW-RSA-2048-SHA256` (demo-only; “textbook RSA over integers”)
- `PAAPv2-OPRF-MODP14-SHA256` (reference-only; not separable as implemented)
