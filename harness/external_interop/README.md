# External Industrial-Reference Bidirectional Interoperability Harnesses

These isolated harnesses live strictly outside the root MoonBit module dependency graph (`moon.mod` remains **0 external dependencies**) and cross-verify `CoolrfulDARkness/moonvoprf` live over real serialized RFC wire bytes against two widely deployed upstream cryptographic implementations:

1. **`circl_interop/` — Go [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) (`v1.6.1`, Apache-2.0 / BSD-3-Clause)**:
   - **RFC 9497 (18/18 bidirectional checks)**: `ristretto255-SHA512`, `P256-SHA256`, and `P384-SHA384` × `OPRF` / `VOPRF` / `POPRF` in both directions (**MoonVOPRF Client ⇄ CIRCL Server** and **CIRCL Client ⇄ MoonVOPRF Server**), including `DeriveKeyPair` SK/PK byte-for-byte parity, DLEQ proof cross-verification, final PRF output equality, and 1-bit tampered DLEQ rejection.
   - **RFC 9578 Privacy Pass Type `0x0001` (`P384-SHA384`, 2/2 bidirectional checks)**: 52-byte `TokenRequest`, 145-byte `TokenResponse` (with 96-byte DLEQ proof), and 146-byte `Token` cross-verified in both directions (**MoonVOPRF Client ⇄ CIRCL P-384 Issuer** and **CIRCL P-384 Client ⇄ MoonVOPRF Issuer**).
2. **`frost_interop/` — Rust [`ZcashFoundation/frost`](https://github.com/ZcashFoundation/frost) (`frost-ristretto255` & `frost-p256` `v2.2.0`, MIT OR Apache-2.0)**:
   - **RFC 9591 (8/8 bidirectional checks)**: Both `FROST(ristretto255, SHA-512)` (32 B PK / 64 B sig) and `FROST(P-256, SHA-256)` (33 B PK / 65 B sig) in both directions (**MoonVOPRF 2-of-3 Pedersen DKG + Sign → Zcash Verifier** and **Zcash 2-of-3 Sign → MoonVOPRF `prime_order_verify`**), including negative message & signature tamper checks.

## Local / CI Execution (Linux / macOS / Windows with Go 1.22+ & Rust 1.81+)

```bash
# 1. Build the zero-FFI MoonVOPRF interop CLI bridge (native release)
moon build harness/interop_cli --target native --release
export MOONVOPRF_CLI="$(find _build/native/release/build/harness/interop_cli -maxdepth 1 -type f \( -name 'interop_cli' -o -name 'interop_cli.exe' \) | head -n1)"

# 2. Run Go Cloudflare CIRCL bidirectional interop (20/20 checks)
(cd harness/external_interop/circl_interop && go mod tidy && go run .)

# 3. Run Rust Zcash FROST bidirectional interop (8/8 checks)
(cd harness/external_interop/frost_interop && cargo run --release)
```

Both harnesses run automatically in GitHub Actions CI (`.github/workflows/ci.yml` → `external-interop` job on `ubuntu-latest`).
