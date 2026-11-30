# Third-Party Notices & Conformance Vector Attributions

`CoolrfulDARkness/moonvoprf` is licensed under the **Apache License 2.0** (see [`LICENSE`](LICENSE)).

## 1. Runtime & Build Dependencies

- **External third-party MoonBit packages**: **None (`0` dependencies in `moon.mod`)** — the root module uses only `moonbitlang/core` and its own sub-packages.
- **Example sub-modules** (`examples/consumer` and `examples/async_auth_server`, each with its own `moon.mod`): pin the published `CoolrfulDARkness/moonvoprf@0.3.0` (this project) and, for `async_auth_server`, `moonbitlang/async@0.22.10` — Apache-2.0, Copyright International Digital Economy Academy (IDEA). `moonbitlang/async` ships **no NOTICE file**, so Apache-2.0 Section 4(d) imposes no additional attribution duty for it. None of these dependencies enter the GitHub Pages JS bundle (`opaque/js_api`); their vendored copies live only in git-ignored `.mooncakes/` directories.
- **Self-authored prior projects merged into this repository** (`opaque/`, `frost/`): the `opaque/` (RFC 9807) and `frost/` (RFC 9591) subtrees were merged and rewritten from the author's own earlier standalone projects — `moonopaque` (<https://github.com/CoolrfulDARkness/moonopaque>) and `moonfrost` (<https://github.com/CoolrfulDARkness/moonfrost>). Both are **first-party code owned by this repository's author: they are not third-party code and carry no third-party license, copyright or attribution obligation**. The merge unified the SHA-2, P-256, Ristretto255 and constant-time (CT) cores and deleted every duplicated implementation (deduplication audit: 32 duplicate source files / 9,613 LOC removed — see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)). Neither project was submitted as a separate entry in the 2026 MoonBit Hackathon.
- **Native / C / FFI libraries**: **None** — the project sources contain no `extern` declarations, no C/C++ sources, and link no third-party native library (`0` FFI bindings). Native builds link only the standard runtime shipped with the MoonBit toolchain, which is not vendored, modified or redistributed by this repository.
- **Standard Library**: Uses only the official MoonBit core standard library (`moonbitlang/core`, Apache-2.0).

---

## 2. Cryptographic Specifications & Official Test Vector Sources

All cryptographic algorithms and wire formats in this repository are clean-room pure MoonBit implementations of the following public IETF RFCs and NIST FIPS standards. Official published test vectors from these standards are embedded exclusively in `*_test.mbt` files to verify byte-for-byte specification conformance:

| Standard | Title | Usage in `moonvoprf` | Embedded Test Vectors |
| :--- | :--- | :--- | :--- |
| **IETF RFC 9497** | *Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups* (CFRG, Dec 2023) | `voprf/` (OPRF, VOPRF, POPRF, single & batched DLEQ) | Official IETF `allVectors.json` — all 16 vectors (`voprf/rfc9497_vectors_test.mbt`) |
| **IETF RFC 9576 / 9577 / 9578** | *The Privacy Pass Architecture, HTTP Authentication Scheme, and Issuance Protocols* (Jun 2024) | `privacypass/` (Token Type `0x0001` VOPRF Privately Verifiable Tokens) | Wire-format & redemption conformance tests (`privacypass/privacypass_test.mbt`) |
| **IETF RFC 9807** | *The OPAQUE Asymmetric Password-Authenticated Key Exchange (aPAKE) Protocol* (CFRG, Jul 2025) | `opaque/` & `opaque/js_api/` (OPAQUE-3DH across all 3 suites) | RFC 9807 Appendix C — all 9 official vectors (Real 1–6 & Fake 1–3, `opaque/rfc9807_vectors_test.mbt`) |
| **IETF RFC 9591** | *The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures* (CFRG, Jun 2024) | `frost/` (`FROST(ristretto255, SHA-512)` & `FROST(P-256, SHA-256)`, Pedersen DKG, Feldman VSS) | RFC 9591 Appendix E.3 & E.4 official vectors (`frost/rfc9591_vectors_test.mbt`) |
| **IETF RFC 9380** | *Hashing to Elliptic Curves* (CFRG, Aug 2023) | `crypto/sha2/xmd.mbt`, `crypto/p256/curve.mbt`, `crypto/ristretto255/` | `expand_message_xmd` (Appendix K.1/K.2/K.3) & `P256_XMD:SHA-256_SSWU_RO_` (Appendix J.1.1) |
| **IETF RFC 9496** | *The ristretto255 and decaf448 Groups* (CFRG, Dec 2023) | `crypto/ristretto255/` | Appendix A canonical encode/decode, invalid-encoding rejection, and Elligator-2 vectors |
| **IETF RFC 7748** | *Elliptic Curves for Security* (CFRG, Jan 2016) | `crypto/x25519/` | §5.2 iterative scalar multiplication (including 1,000-iteration vector) & §6.1 ECDH vectors |
| **IETF RFC 9106** | *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications* (Sep 2021) | `crypto/kdf/argon2id.mbt` | §5.3 Argon2id (v0x13) reference test vector |
| **IETF RFC 7914** | *The scrypt Password-Based Key Derivation Function* (Aug 2016) | `crypto/kdf/scrypt.mbt` | §12 official test vectors (including `N = 16384`) |
| **IETF RFC 2104 / 4231 / 5869 / 7693 / 8018** | HMAC, HKDF, BLAKE2b, and PBKDF2 | `crypto/kdf/` | Published RFC reference test vectors (`crypto/kdf/kdf_test.mbt`) |
| **NIST FIPS 180-4** | *Secure Hash Standard (SHS)* — SHA-256 and SHA-512 | `crypto/sha2/` | NIST SHA-256 / SHA-512 reference vectors |

IETF RFC documents and test vectors are subject to the IETF Trust Legal Provisions (TLP / Revised BSD License for code components extracted from RFCs).

---

## 3. Cross-Language Interoperability Verification Baseline

- **OpenSSL 3.5.6** (Apache License 2.0, <https://www.openssl.org/>):
  - Invoked **strictly offline** via CLI subprocess in `harness/interop_openssl.py` (and GitHub Actions CI) to perform live bidirectional SHA-256, SHA-512, NIST P-256 compressed public key derivation, and P-256 ECDH cross-verification against `moonvoprf`.
  - No OpenSSL source code, headers, or binaries are bundled, linked, or required at runtime.

- **Node.js & WebCrypto** (MIT / W3C Web Cryptography API):
  - Used exclusively in `examples/web-demo/smoke.mjs` and `examples/web-demo/index.html` to exercise the compiled pure-MoonBit JavaScript ES Module (`opaque/js_api`).
