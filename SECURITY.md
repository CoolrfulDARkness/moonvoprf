# Security Policy

## Supported Versions

| Version | Status | Notes |
| :--- | :--- | :--- |
| `0.6.1` | **Current** | Fuzz regression tests, RSA timing harness, audit-readiness and deployment-hardening docs |
| `0.6.0` | Previous | RFC 9474 §7.1 randomized RSA blinding, private secret fields, RC3 benchmark refresh |
| `0.5.0` | Previous | Red-team hardening and feature release |
| `<= 0.4.1` | Unsupported | Upgrade to the latest release |

Only the current `0.6.x` line receives security fixes. Please include the exact package version and target (`wasm`, `js`, or `native`) in any report.

## Reporting a Vulnerability

Please **do not open a public GitHub issue** for a suspected vulnerability.

Use GitHub's private vulnerability reporting on this repository:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability** (GitHub Security Advisories).
3. Include affected version/target, a minimal reproducer or test vector, impact, and any suggested fix.

If private reporting is unavailable, contact the maintainer privately through the GitHub profile linked from this repository before disclosing details publicly.

This is a small, best-effort open-source project without a paid bug bounty. Reports are acknowledged and triaged as quickly as practical; please allow time for a fix and coordinated disclosure.

## Security Model and Scope

In scope:

- `crypto/{ct,sha2,kdf,ristretto255,p256,p384,x25519,rsa}`: constant-time primitives, encodings, KDFs, RSA/RSABSSA, and parsers.
- `voprf`, `privacypass`, `opaque`, `opaque/js_api`, and `frost`: protocol state machines, wire formats, proof verification, and secret handling.
- Public API contracts that could leak secrets, accept malformed wire data, or violate the documented constant-time boundary.

Out of scope (host/environment responsibilities):

- The host OS, JavaScript JIT, WebAssembly VM, garbage collector, CPU microarchitecture, and physical side channels.
- CSPRNG quality, key storage, HSM/KMS integration, process isolation, and multi-node nonce persistence.
- Denial of service caused by a host supplying a broken or stuck entropy source.

## Security Documentation

- [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) — internal red-team findings, fixes, and threat model.
- [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md) — 25-item constant-time audit ledger, RSA timing measurement, and benchmarks.
- [`docs/AUDIT_READINESS.md`](docs/AUDIT_READINESS.md) — reproducible evidence pack for an independent reviewer.
- [`docs/DEPLOYMENT_HARDENING.md`](docs/DEPLOYMENT_HARDENING.md) — controls for JIT/GC/microarchitectural and key-management boundaries.
- [`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md) — three-target test, interop, fuzz, and timing records.

## Disclosure Policy

We aim to coordinate disclosure with the reporter: confirm the report, prepare and test a fix, publish a patched release with an advisory when appropriate, and credit the reporter unless anonymity is requested. Please do not publish exploit details before a fix or agreed disclosure date.
