# PAAP v2 Deployment Profiles (Issuer / Service Separation)

PAAP v2 is designed so the Issuer (eligibility system) and the Service (anonymous survey SaaS) can be operated by different administrative domains.

This document defines common deployment profiles that all conform to the same protocol surface:
- Issuer endpoints: `GET /issuer`, `POST /issue`
- Service endpoint: `POST /redeem`

In all profiles, the Service MUST be able to verify redemption using only public issuer parameters (e.g., public key material). The Service MUST NOT require issuer secret keys to verify credentials.

## Profile A — Company-Hosted Issuer (Self-Hosted)

- The company operates the Issuer endpoints and stores issuance-code state.
- The survey SaaS operates the Service endpoints and stores spent nullifiers + capability tokens.
- Client obtains credentials from the company Issuer and redeems to the SaaS Service.

This profile has the cleanest trust boundary: issuer secrets remain with the company.

## Profile B — Managed Issuer + Customer-Managed Keys (Company KMS/HSM)

- The SaaS vendor operates an Issuer-as-a-service component (separate from the survey Service).
- The company retains key custody in its own KMS/HSM.
- The company exposes a small “signer” interface used by the managed Issuer to perform blind-signing operations without exporting private keys.

This profile minimizes key-custody concerns at the cost of a slightly heavier integration.

## Profile C — Managed Issuer + BYOK into Vendor HSM/KMS

- The SaaS vendor operates an Issuer-as-a-service component (separate from the survey Service).
- The company imports a key into the vendor’s HSM/KMS under tenant isolation controls (BYOK).
- The managed Issuer performs blind-signing internally using the imported key.

This profile minimizes integration work for the company, but requires the company to trust the vendor’s key custody controls and audits.

## Hard Isolation Requirements (Recommended)

If a vendor operates both a managed Issuer and the survey Service, “separation at the protocol level” is necessary but not sufficient for real-world anonymity.

Recommended operational hardening:
- separate domains and TLS certs for Issuer vs Service
- separate compute, data stores, IAM, and secrets management
- no shared request IDs / tracing across Issuer and Service boundaries
- minimize logs; never log issuance codes, blinded elements, credentials, or capability tokens

