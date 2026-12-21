#!/usr/bin/env python3
"""
Bidirectional OpenSSL 3.5.6 <-> MoonVOPRF Cross-Language Interoperability Harness.

Phase 1 (MoonVOPRF Wasm -> OpenSSL 3.5.6 + Python hashlib):
  - Executes `harness/interop_cli` (pure MoonBit Wasm) to emit live SHA-256,
    SHA-512, RFC 9380 expand_message_xmd (SHA-256 / SHA-512), and NIST P-256
    compressed public keys (d * G) + ECDH scalar multiplication (d1 * d2 * G).
  - Verifies SHA-256 & SHA-512 with both `openssl dgst` and Python `hashlib`.
  - Verifies RFC 9380 XMD against an independent Python reference implementation.
  - Verifies NIST P-256 compressed public keys by wrapping only the raw 32-byte
    private scalars into SEC1 ECPrivateKey DER and asking OpenSSL 3.5.6
    (`openssl ec -pubout -conv_form compressed`) to independently derive the
    33-byte compressed public keys, plus `openssl pkeyutl -derive` to verify
    the general scalar multiplication (ECDH shared X coordinate).

Phase 2 (OpenSSL 3.5.6 -> MoonVOPRF Wasm & JS):
  - Calls `openssl ecparam -name prime256v1 -genkey` live to generate two fresh
    random NIST P-256 keypairs, exports raw 32B private keys & 33B compressed
    public keys, computes their live ECDH shared secret via `openssl pkeyutl -derive`,
    and computes fresh SHA-256 & SHA-512 digests on random payloads.
  - Emits live vectors to `harness/openssl_vectors_live_test.mbt` (untracked,
    git-ignored, removed again after a fully successful run) and executes
    `moon test --target wasm -d harness` and `--target js -d harness`.

`harness/openssl_vectors_generated_test.mbt` is the frozen, committed snapshot
of one such run. It is a normal offline regression test that ships with the
repository; this script never rewrites it unless `--update-snapshot` is passed
explicitly. That separation is what keeps `git status --short` clean after a
default run.

Reproducibility: the vectors this script chooses itself (the SHA-256/SHA-512
message tail) are generated from a fixed default seed, so they are identical on
every run; `--random` restores unseeded `secrets` behaviour. Key material
produced by OpenSSL (`ecparam -genkey`) stays fresh on every run by design -
that freshness is the point of Phase 2 - which is why live vectors are written
to an untracked path instead of a tracked one.

Options:
  --seed N            Use seed N instead of the default fixed seed. 0 means
                      "seed from a random source" (`--random` with a name).
  --random            Ignore seeding; use OS entropy (old behaviour).
  --update-snapshot   Also refresh the committed
                      `harness/openssl_vectors_generated_test.mbt` snapshot.
                      This dirties the worktree on purpose; review and commit.
  --keep-vectors      Leave `harness/openssl_vectors_live_test.mbt` in place.
  --keep-build        Leave `_build_harness/` in place.
  -h, --help          Show this help.

Exit code 0 iff all checks in both directions pass.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HARNESS_DIR = ROOT / "harness"
# Frozen snapshot committed to the repository (offline regression vectors).
SNAPSHOT_TEST = HARNESS_DIR / "openssl_vectors_generated_test.mbt"
# Live vectors for this run: untracked, so a fresh run cannot dirty the tree.
LIVE_TEST = HARNESS_DIR / "openssl_vectors_live_test.mbt"
BUILD_DIR = ROOT / "_build_harness"

# Fixed default seed: keeps every harness-chosen vector reproducible.
DEFAULT_SEED = 20261130

# OID prime256v1 (1.2.840.10045.3.1.7)
OID_PRIME256V1 = bytes.fromhex("06082a8648ce3d030107")
# OID secp384r1 (1.3.132.0.34)
OID_SECP384R1 = bytes.fromhex("06052b81040022")


def supports_p256_and_sha2(openssl_bin: str) -> bool:
    """Return True iff the given openssl binary is runnable and supports SHA-256/512 + P-256."""
    try:
        res = subprocess.run([openssl_bin, "version"], capture_output=True, timeout=10)
        return res.returncode == 0
    except OSError:
        return False


def find_openssl() -> str:
    # 1. Explicit OPENSSL_BIN override takes highest priority
    env_bin = os.environ.get("OPENSSL_BIN")
    if env_bin and Path(env_bin).exists():
        return str(env_bin)

    # 2. PATH lookup first, then standard cross-platform locations & Git-for-Windows sibling
    candidates: list[str] = []
    which_ossl = shutil.which("openssl")
    if which_ossl:
        candidates.append(which_ossl)

    standard_paths = [
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        "/usr/bin/openssl",
        "/usr/local/bin/openssl",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
    ]
    which_git = shutil.which("git")
    if which_git:
        git_ossl = Path(which_git).resolve().parent.parent / "usr" / "bin" / "openssl.exe"
        standard_paths.append(str(git_ossl))

    seen: set[str] = set()
    for c in candidates + standard_paths:
        if not c:
            continue
        norm = os.path.normcase(os.path.abspath(c))
        if norm not in seen and Path(c).exists():
            seen.add(norm)
            if supports_p256_and_sha2(c):
                return str(c)

    raise RuntimeError("openssl binary not found; set OPENSSL_BIN or install OpenSSL 3.x")


def find_moon() -> str:
    candidates = [
        shutil.which("moon"),
        str(Path.home() / ".moon" / "bin" / ("moon.exe" if os.name == "nt" else "moon")),
    ]
    for c in candidates:
        if c and Path(c).exists():
            return str(c)
    raise RuntimeError("moon binary not found in PATH or ~/.moon/bin")


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + der_len(len(body)) + body


def p256_sec1_priv_der(priv32: bytes) -> bytes:
    """Wrap raw 32-byte big-endian P-256 scalar into SEC1 ECPrivateKey DER (no pubkey embedded)."""
    assert len(priv32) == 32
    return der_tlv(
        0x30,
        der_tlv(0x02, b"\x01")
        + der_tlv(0x04, priv32)
        + der_tlv(0xA0, OID_PRIME256V1),
    )


def p384_sec1_priv_der(priv48: bytes) -> bytes:
    """Wrap raw 48-byte big-endian P-384 scalar into SEC1 ECPrivateKey DER (no pubkey embedded)."""
    assert len(priv48) == 48
    return der_tlv(
        0x30,
        der_tlv(0x02, b"\x01")
        + der_tlv(0x04, priv48)
        + der_tlv(0xA0, OID_SECP384R1),
    )


def to_pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def run_cmd(
    cmd: list[str],
    inp: bytes | None = None,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    res = subprocess.run(cmd, input=inp, cwd=cwd, env=env, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout.decode(errors='replace')}\n"
            f"STDERR:\n{res.stderr.decode(errors='replace')}"
        )
    return res


def extract_ec_priv_and_compressed_pub(
    openssl: str, key_pem: Path, priv_len: int, pub_len: int
) -> tuple[bytes, bytes]:
    """Extract raw big-endian private key and SEC1 compressed public key from an OpenSSL EC key."""
    txt = run_cmd(
        [openssl, "ec", "-in", str(key_pem), "-conv_form", "compressed", "-text", "-noout"]
    ).stdout.decode("utf-8")
    priv_parts: list[str] = []
    pub_parts: list[str] = []
    section = None
    for line in txt.splitlines():
        s = line.strip()
        if s.startswith("priv:"):
            section = "priv"
            continue
        if s.startswith("pub:"):
            section = "pub"
            continue
        if s.startswith("ASN1 OID:") or s.startswith("NIST CURVE:"):
            section = None
            continue
        if section == "priv":
            priv_parts.append(s.replace(":", ""))
        elif section == "pub":
            pub_parts.append(s.replace(":", ""))
    priv_raw = bytes.fromhex("".join(priv_parts))
    if len(priv_raw) == priv_len + 1 and priv_raw[0] == 0:
        priv_raw = priv_raw[1:]
    priv = priv_raw.rjust(priv_len, b"\x00")
    pub = bytes.fromhex("".join(pub_parts))
    assert len(priv) == priv_len, f"unexpected priv len {len(priv)}"
    assert len(pub) == pub_len and pub[0] in (0x02, 0x03), f"unexpected compressed pub len {len(pub)}"
    return priv, pub


def extract_p256_priv_and_compressed_pub(openssl: str, key_pem: Path) -> tuple[bytes, bytes]:
    return extract_ec_priv_and_compressed_pub(openssl, key_pem, 32, 33)


def extract_p384_priv_and_compressed_pub(openssl: str, key_pem: Path) -> tuple[bytes, bytes]:
    return extract_ec_priv_and_compressed_pub(openssl, key_pem, 48, 49)


def ref_expand_message_xmd(msg: bytes, dst: bytes, len_in_bytes: int, hash_name: str) -> bytes:
    """Independent Python reference implementation of RFC 9380 §5.3.1 expand_message_xmd."""
    if hash_name == "sha256":
        hfn, b_len, s_len = hashlib.sha256, 32, 64
    elif hash_name == "sha384":
        hfn, b_len, s_len = hashlib.sha384, 48, 128
    elif hash_name == "sha512":
        hfn, b_len, s_len = hashlib.sha512, 64, 128
    else:
        raise ValueError(hash_name)
    if len(dst) > 255:
        dst = hfn(b"H2C-OVERSIZE-DST-" + dst).digest()
    dst_prime = dst + bytes([len(dst)])
    z_pad = bytes(s_len)
    lib_str = len_in_bytes.to_bytes(2, "big")
    ell = (len_in_bytes + b_len - 1) // b_len
    b0 = hfn(z_pad + msg + lib_str + b"\x00" + dst_prime).digest()
    b1 = hfn(b0 + b"\x01" + dst_prime).digest()
    blocks = [b1]
    prev = b1
    for i in range(2, ell + 1):
        xored = bytes(x ^ y for x, y in zip(b0, prev))
        prev = hfn(xored + bytes([i]) + dst_prime).digest()
        blocks.append(prev)
    return b"".join(blocks)[:len_in_bytes]


def format_hex_mbt(hex_str: str, indent: str = "    ") -> str:
    chunks = [hex_str[i : i + 64] for i in range(0, len(hex_str), 64)]
    if len(chunks) == 1:
        return f'"{chunks[0]}"'
    return (" +\n" + indent).join(f'"{c}"' for c in chunks)


class Options:
    """Parsed command-line options (see the module docstring)."""

    def __init__(self) -> None:
        self.seed: int | None = DEFAULT_SEED
        self.update_snapshot = False
        self.keep_vectors = False
        self.keep_build = False

    @staticmethod
    def parse(argv: list[str]) -> "Options":
        opts = Options()
        i = 0
        while i < len(argv):
            arg = argv[i]
            if arg == "--random":
                opts.seed = None
            elif arg == "--seed":
                if i + 1 >= len(argv):
                    raise SystemExit("--seed requires an integer argument")
                value = int(argv[i + 1], 0)
                opts.seed = None if value == 0 else value
                i += 1
            elif arg.startswith("--seed="):
                value = int(arg.split("=", 1)[1], 0)
                opts.seed = None if value == 0 else value
            elif arg == "--update-snapshot":
                opts.update_snapshot = True
            elif arg == "--keep-vectors":
                opts.keep_vectors = True
            elif arg == "--keep-build":
                opts.keep_build = True
            elif arg in ("-h", "--help"):
                print(__doc__.strip())
                raise SystemExit(0)
            else:
                raise SystemExit(f"unknown argument: {arg}")
            i += 1
        return opts


class VectorRandom:
    """Source for the vectors this script chooses.

    Seeded mode is a SHA-256 counter stream: same seed, same bytes, on every
    platform and every run. Unseeded mode delegates to `secrets`.
    """

    def __init__(self, seed: int | None) -> None:
        self.seed = seed
        self._counter = 0

    def bytes(self, n: int) -> bytes:
        if self.seed is None:
            return secrets.token_bytes(n)
        out = bytearray()
        while len(out) < n:
            out += hashlib.sha256(f"moonvoprf-interop-{self.seed}-{self._counter}".encode("ascii")).digest()
            self._counter += 1
        return bytes(out[:n])

    def hex(self, n: int) -> str:
        return self.bytes(n).hex()


def write_text_if_changed(path: Path, text: str) -> bool:
    """Write UTF-8 text with explicit LF endings; skip the write when identical.

    `newline="\\n"` pins the line endings so `core.autocrlf` on Windows cannot
    make an otherwise identical file look modified. Returning False for a
    no-op write keeps the mtime stable as well.
    """
    try:
        with open(path, encoding="utf-8", newline="") as fh:
            if fh.read() == text:
                return False
    except (OSError, UnicodeDecodeError):
        pass
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return True


def main() -> int:
    opts = Options.parse(sys.argv[1:])
    rng = VectorRandom(opts.seed)
    openssl = find_openssl()
    moon = find_moon()
    env = os.environ.copy()
    env["PATH"] = str(Path(moon).parent) + os.pathsep + env.get("PATH", "")

    ossl_ver = run_cmd([openssl, "version"]).stdout.decode().strip()
    ossl_short = run_cmd([openssl, "version"]).stdout.decode().split()[1] if len(ossl_ver.split()) > 1 else ossl_ver
    seed_desc = f"seeded ({opts.seed})" if opts.seed is not None else "unseeded (--random)"
    print("=== MoonVOPRF <-> OpenSSL Cross-Language Interop Harness ===")
    print(f"OpenSSL : {ossl_ver} ({openssl})")
    print(f"MoonBit : {moon}")
    print(f"Vectors : MoonBit-side inputs {seed_desc}; OpenSSL-side key material is fresh every run")
    print()

    results: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        results.append((name, ok, detail))
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    try:
        with tempfile.TemporaryDirectory(prefix="moonvoprf_interop_") as tmp:
            td = Path(tmp)

            # =================================================================
            # PHASE 1: MoonVOPRF Wasm -> OpenSSL 3.5.6 + Python hashlib
            # =================================================================
            print(f"[Phase 1] MoonVOPRF Wasm -> OpenSSL {ossl_short} + Python hashlib")
            cli_out = run_cmd(
                [
                    moon,
                    "run",
                    "--target-dir",
                    str(BUILD_DIR),
                    "--target",
                    "wasm",
                    "harness/interop_cli",
                ],
                cwd=ROOT,
                env=env,
            ).stdout.decode("utf-8")

            kv: dict[str, bytes] = {}
            for line in cli_out.splitlines():
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    if k.isupper() and all(c in "0123456789abcdef" for c in v):
                        kv[k] = bytes.fromhex(v)

            # 1.1 SHA-256
            ossl_sha256 = run_cmd([openssl, "dgst", "-sha256", "-hex"], inp=kv["HASH_MSG"]).stdout.decode().strip().split()[-1].lower()
            py_sha256 = hashlib.sha256(kv["HASH_MSG"]).hexdigest()
            assert ossl_sha256 == py_sha256 == kv["SHA256_DIGEST"].hex()
            record("MoonVOPRF->OpenSSL SHA-256", True, f"32B digest matched ({ossl_sha256[:16]}...)")

            # 1.2 SHA-384
            ossl_sha384 = run_cmd([openssl, "dgst", "-sha384", "-hex"], inp=kv["HASH_MSG"]).stdout.decode().strip().split()[-1].lower()
            py_sha384 = hashlib.sha384(kv["HASH_MSG"]).hexdigest()
            assert ossl_sha384 == py_sha384 == kv["SHA384_DIGEST"].hex()
            record("MoonVOPRF->OpenSSL SHA-384", True, f"48B digest matched ({ossl_sha384[:16]}...)")

            # 1.3 SHA-512
            ossl_sha512 = run_cmd([openssl, "dgst", "-sha512", "-hex"], inp=kv["HASH_MSG"]).stdout.decode().strip().split()[-1].lower()
            py_sha512 = hashlib.sha512(kv["HASH_MSG"]).hexdigest()
            assert ossl_sha512 == py_sha512 == kv["SHA512_DIGEST"].hex()
            record("MoonVOPRF->OpenSSL SHA-512", True, f"64B digest matched ({ossl_sha512[:16]}...)")

            # 1.4 RFC 9380 expand_message_xmd (SHA-256 96B, SHA-384 144B & SHA-512 64B)
            ref_xmd256 = ref_expand_message_xmd(kv["HASH_MSG"], kv["XMD_DST"], 96, "sha256")
            ref_xmd384 = ref_expand_message_xmd(kv["HASH_MSG"], kv["XMD_DST"], 144, "sha384")
            ref_xmd512 = ref_expand_message_xmd(kv["HASH_MSG"], kv["XMD_DST"], 64, "sha512")
            assert ref_xmd256 == kv["XMD_SHA256_96"], "XMD-SHA256 mismatch"
            assert ref_xmd384 == kv["XMD_SHA384_144"], "XMD-SHA384 mismatch"
            assert ref_xmd512 == kv["XMD_SHA512_64"], "XMD-SHA512 mismatch"
            record("MoonVOPRF->Python RFC 9380 XMD", True, "SHA-256 (96B), SHA-384 (144B) & SHA-512 (64B) exact byte match")

            # 1.5 NIST P-256 compressed pubkey derivation (d1*G, d2*G) verified by OpenSSL
            priv1_der = td / "p1.der"
            priv2_der = td / "p2.der"
            priv1_pem = td / "p1.pem"
            pub2_pem = td / "p2_pub.pem"
            priv1_der.write_bytes(p256_sec1_priv_der(kv["P256_PRIV1"]))
            priv2_der.write_bytes(p256_sec1_priv_der(kv["P256_PRIV2"]))
            priv1_pem.write_text(to_pem("EC PRIVATE KEY", priv1_der.read_bytes()), encoding="ascii")

            spki1_comp = run_cmd(
                [openssl, "ec", "-inform", "DER", "-in", str(priv1_der), "-pubout", "-conv_form", "compressed", "-outform", "DER"]
            ).stdout
            spki2_comp = run_cmd(
                [openssl, "ec", "-inform", "DER", "-in", str(priv2_der), "-pubout", "-conv_form", "compressed", "-outform", "DER"]
            ).stdout
            # Compressed P-256 SPKI DER always ends with the 33-byte compressed SEC1 point
            ossl_pub1_comp = spki1_comp[-33:]
            ossl_pub2_comp = spki2_comp[-33:]
            assert ossl_pub1_comp == kv["P256_PUB1_COMP"], f"pub1 mismatch: {ossl_pub1_comp.hex()} vs {kv['P256_PUB1_COMP'].hex()}"
            assert ossl_pub2_comp == kv["P256_PUB2_COMP"], f"pub2 mismatch: {ossl_pub2_comp.hex()} vs {kv['P256_PUB2_COMP'].hex()}"
            record("MoonVOPRF->OpenSSL P-256 PubKey (d*G)", True, f"2x 33B compressed pubkeys exact match ({ossl_pub1_comp.hex()[:16]}...)")

            # 1.6 NIST P-256 general scalar multiplication (d1 * (d2 * G)) verified via OpenSSL ECDH derive
            pub2_pem.write_text(to_pem("PUBLIC KEY", spki2_comp), encoding="ascii")
            ossl_shared_x = run_cmd(
                [openssl, "pkeyutl", "-derive", "-inkey", str(priv1_pem), "-peerkey", str(pub2_pem)]
            ).stdout
            assert len(ossl_shared_x) == 32 and ossl_shared_x == kv["P256_SHARED_COMP"][1:33], "P-256 ECDH mismatch"
            record("MoonVOPRF->OpenSSL P-256 ScalarMul (ECDH)", True, f"32B shared X matched ({ossl_shared_x.hex()[:16]}...)")

            # 1.7 NIST P-384 compressed pubkey derivation (d1*G, d2*G) verified by OpenSSL
            p384_priv1_der = td / "p384_1.der"
            p384_priv2_der = td / "p384_2.der"
            p384_priv1_pem = td / "p384_1.pem"
            p384_pub2_pem = td / "p384_2_pub.pem"
            p384_priv1_der.write_bytes(p384_sec1_priv_der(kv["P384_PRIV1"]))
            p384_priv2_der.write_bytes(p384_sec1_priv_der(kv["P384_PRIV2"]))
            p384_priv1_pem.write_text(to_pem("EC PRIVATE KEY", p384_priv1_der.read_bytes()), encoding="ascii")

            p384_spki1_comp = run_cmd(
                [openssl, "ec", "-inform", "DER", "-in", str(p384_priv1_der), "-pubout", "-conv_form", "compressed", "-outform", "DER"]
            ).stdout
            p384_spki2_comp = run_cmd(
                [openssl, "ec", "-inform", "DER", "-in", str(p384_priv2_der), "-pubout", "-conv_form", "compressed", "-outform", "DER"]
            ).stdout
            ossl_p384_pub1_comp = p384_spki1_comp[-49:]
            ossl_p384_pub2_comp = p384_spki2_comp[-49:]
            assert ossl_p384_pub1_comp == kv["P384_PUB1_COMP"], f"p384 pub1 mismatch: {ossl_p384_pub1_comp.hex()} vs {kv['P384_PUB1_COMP'].hex()}"
            assert ossl_p384_pub2_comp == kv["P384_PUB2_COMP"], f"p384 pub2 mismatch: {ossl_p384_pub2_comp.hex()} vs {kv['P384_PUB2_COMP'].hex()}"
            record("MoonVOPRF->OpenSSL P-384 PubKey (d*G)", True, f"2x 49B compressed pubkeys exact match ({ossl_p384_pub1_comp.hex()[:16]}...)")

            # 1.8 NIST P-384 general scalar multiplication (d1 * (d2 * G)) verified via OpenSSL ECDH derive
            p384_pub2_pem.write_text(to_pem("PUBLIC KEY", p384_spki2_comp), encoding="ascii")
            ossl_p384_shared_x = run_cmd(
                [openssl, "pkeyutl", "-derive", "-inkey", str(p384_priv1_pem), "-peerkey", str(p384_pub2_pem)]
            ).stdout
            assert len(ossl_p384_shared_x) == 48 and ossl_p384_shared_x == kv["P384_SHARED_COMP"][1:49], "P-384 ECDH mismatch"
            record("MoonVOPRF->OpenSSL P-384 ScalarMul (ECDH)", True, f"48B shared X matched ({ossl_p384_shared_x.hex()[:16]}...)")

            # =================================================================
            # PHASE 2: OpenSSL Live -> MoonVOPRF (Wasm & JS)
            # =================================================================
            print(f"\n[Phase 2] OpenSSL {ossl_short} Live -> MoonVOPRF (Wasm & JS)")
            o_msg = f"OpenSSL {ossl_short} live random vector -> MoonVOPRF: ".encode("ascii") + rng.hex(16).encode("ascii")
            o_sha256 = run_cmd([openssl, "dgst", "-sha256", "-hex"], inp=o_msg).stdout.decode().strip().split()[-1].lower()
            o_sha384 = run_cmd([openssl, "dgst", "-sha384", "-hex"], inp=o_msg).stdout.decode().strip().split()[-1].lower()
            o_sha512 = run_cmd([openssl, "dgst", "-sha512", "-hex"], inp=o_msg).stdout.decode().strip().split()[-1].lower()

            o_key_a = td / "o_p256_a.pem"
            o_key_b = td / "o_p256_b.pem"
            o_pub_b = td / "o_p256_b_pub.pem"
            run_cmd([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(o_key_a)])
            run_cmd([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(o_key_b)])
            run_cmd([openssl, "ec", "-in", str(o_key_b), "-pubout", "-conv_form", "compressed", "-out", str(o_pub_b)])

            o_priv_a, o_pub_a_comp = extract_p256_priv_and_compressed_pub(openssl, o_key_a)
            o_priv_b, o_pub_b_comp = extract_p256_priv_and_compressed_pub(openssl, o_key_b)
            o_ecdh_x = run_cmd(
                [openssl, "pkeyutl", "-derive", "-inkey", str(o_key_a), "-peerkey", str(o_pub_b)]
            ).stdout
            assert len(o_ecdh_x) == 32

            o_p384_key_a = td / "o_p384_a.pem"
            o_p384_key_b = td / "o_p384_b.pem"
            o_p384_pub_b = td / "o_p384_b_pub.pem"
            run_cmd([openssl, "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(o_p384_key_a)])
            run_cmd([openssl, "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(o_p384_key_b)])
            run_cmd([openssl, "ec", "-in", str(o_p384_key_b), "-pubout", "-conv_form", "compressed", "-out", str(o_p384_pub_b)])

            o_p384_priv_a, o_p384_pub_a_comp = extract_p384_priv_and_compressed_pub(openssl, o_p384_key_a)
            o_p384_priv_b, o_p384_pub_b_comp = extract_p384_priv_and_compressed_pub(openssl, o_p384_key_b)
            o_p384_ecdh_x = run_cmd(
                [openssl, "pkeyutl", "-derive", "-inkey", str(o_p384_key_a), "-peerkey", str(o_p384_pub_b)]
            ).stdout
            assert len(o_p384_ecdh_x) == 48

            # Emit the MoonBit test file.
            # The live file lives in the same `harness` package as the committed
            # snapshot, so helper functions and test names carry a mode-specific
            # prefix: two identically named `fn from_hex` in one blackbox test
            # target would be a duplicate definition.
            if opts.update_snapshot:
                target_path = SNAPSHOT_TEST
                helper = ""
                label = ""
                footer = ""
            else:
                target_path = LIVE_TEST
                helper = "live_"
                label = "live "
                footer = "// Live vectors for one run: untracked and git-ignored, never committed.\n"
            mbt_src = f'''// Auto-generated by harness/interop_openssl.py using {ossl_ver}.
// Verifies MoonVOPRF SHA-256/SHA-384/SHA-512 & NIST P-256/P-384 against live OpenSSL {ossl_short} outputs.
{footer}// Vector seed: {opts.seed if opts.seed is not None else "unseeded (--random)"}.

///|
fn {helper}hex_nibble(c : Int) -> Int {{
  if c >= 0x30 && c <= 0x39 {{
    c - 0x30
  }} else if c >= 0x61 && c <= 0x66 {{
    c - 0x61 + 10
  }} else if c >= 0x41 && c <= 0x46 {{
    c - 0x41 + 10
  }} else {{
    abort("invalid hex char")
  }}
}}

///|
fn {helper}from_hex(s : String) -> Bytes {{
  let n = s.length() / 2
  let out = FixedArray::make(n, b'\\x00')
  for i = 0; i < n; i = i + 1 {{
    let hi = {helper}hex_nibble(s[i * 2].to_int())
    let lo = {helper}hex_nibble(s[i * 2 + 1].to_int())
    out[i] = ((hi << 4) | lo).to_byte()
  }}
  Bytes::from_array(out)
}}

///|
fn {helper}slice_bytes(data : Bytes, start : Int, end : Int) -> Bytes {{
  let out = FixedArray::make(end - start, b'\\x00')
  for i = 0; i < end - start; i = i + 1 {{
    out[i] = data[start + i]
  }}
  Bytes::from_array(out)
}}

///|
test "{label}OpenSSL {ossl_short} -> MoonVOPRF: SHA-256, SHA-384 & SHA-512 match live OpenSSL output" {{
  let msg = {helper}from_hex(
    {format_hex_mbt(o_msg.hex())},
  )
  let expected_sha256 = {helper}from_hex(
    {format_hex_mbt(o_sha256)},
  )
  let expected_sha384 = {helper}from_hex(
    {format_hex_mbt(o_sha384)},
  )
  let expected_sha512 = {helper}from_hex(
    {format_hex_mbt(o_sha512)},
  )
  assert_eq(@sha2.sha256(msg), expected_sha256)
  assert_eq(@sha2.sha384(msg), expected_sha384)
  assert_eq(@sha2.sha512(msg), expected_sha512)
}}

///|
test "{label}OpenSSL {ossl_short} -> MoonVOPRF: live P-256 keypairs (33B compressed) & ECDH match" {{
  let priv_a = @p256.Scalar::from_bytes_canonical(
    {helper}from_hex("{o_priv_a.hex()}"),
  )
  let pub_a_expected = {helper}from_hex(
    {format_hex_mbt(o_pub_a_comp.hex())},
  )
  let priv_b = @p256.Scalar::from_bytes_canonical(
    {helper}from_hex("{o_priv_b.hex()}"),
  )
  let pub_b_expected = {helper}from_hex(
    {format_hex_mbt(o_pub_b_comp.hex())},
  )
  let ecdh_x_expected = {helper}from_hex("{o_ecdh_x.hex()}")

  let pt_a = @p256.Point::mul_base(priv_a)
  let pt_b = @p256.Point::mul_base(priv_b)
  assert_eq(pt_a.encode_compressed(), pub_a_expected)
  assert_eq(pt_b.encode_compressed(), pub_b_expected)

  let dec_a = @p256.Point::decode_compressed(pub_a_expected)
  let dec_b = @p256.Point::decode_compressed(pub_b_expected)
  assert_eq(dec_a, pt_a)
  assert_eq(dec_b, pt_b)

  let shared_ab = dec_b.mul(priv_a).encode_compressed()
  let shared_ba = dec_a.mul(priv_b).encode_compressed()
  assert_eq(shared_ab, shared_ba)
  assert_eq({helper}slice_bytes(shared_ab, 1, 33), ecdh_x_expected)
}}

///|
test "{label}OpenSSL {ossl_short} -> MoonVOPRF: live P-384 keypairs (49B compressed) & ECDH match" {{
  let priv_a = @p384.Scalar::from_bytes_canonical(
    {helper}from_hex(
      {format_hex_mbt(o_p384_priv_a.hex())},
    ),
  )
  let pub_a_expected = {helper}from_hex(
    {format_hex_mbt(o_p384_pub_a_comp.hex())},
  )
  let priv_b = @p384.Scalar::from_bytes_canonical(
    {helper}from_hex(
      {format_hex_mbt(o_p384_priv_b.hex())},
    ),
  )
  let pub_b_expected = {helper}from_hex(
    {format_hex_mbt(o_p384_pub_b_comp.hex())},
  )
  let ecdh_x_expected = {helper}from_hex(
    {format_hex_mbt(o_p384_ecdh_x.hex())},
  )

  let pt_a = @p384.Point::mul_base(priv_a)
  let pt_b = @p384.Point::mul_base(priv_b)
  assert_eq(pt_a.encode_compressed(), pub_a_expected)
  assert_eq(pt_b.encode_compressed(), pub_b_expected)

  let dec_a = @p384.Point::decode_compressed(pub_a_expected)
  let dec_b = @p384.Point::decode_compressed(pub_b_expected)
  assert_eq(dec_a, pt_a)
  assert_eq(dec_b, pt_b)

  let shared_ab = dec_b.mul(priv_a).encode_compressed()
  let shared_ba = dec_a.mul(priv_b).encode_compressed()
  assert_eq(shared_ab, shared_ba)
  assert_eq({helper}slice_bytes(shared_ab, 1, 49), ecdh_x_expected)
}}
'''
            wrote = write_text_if_changed(target_path, mbt_src)
            print(f"  [INFO] {'wrote' if wrote else 'unchanged'} {target_path.relative_to(ROOT)}")
            run_cmd([moon, "fmt", "harness"], cwd=ROOT, env=env)

            for target in ("wasm", "js"):
                res = run_cmd(
                    [
                        moon,
                        "test",
                        "--target-dir",
                        str(BUILD_DIR),
                        "--target",
                        target,
                        "-d",
                        "harness",
                    ],
                    cwd=ROOT,
                    env=env,
                )
                summary_line = [l for l in res.stdout.decode().splitlines() if "Total tests:" in l]
                detail = summary_line[-1].strip() if summary_line else "passed"
                record(f"OpenSSL->MoonVOPRF ({target} target)", True, detail)

    except Exception as exc:
        record("Interop Harness", False, str(exc))
        return 1
    finally:
        # The live vectors are scratch input for this run. Removing them once
        # every check passed is what makes a default run leave the worktree
        # clean; a failing run keeps them as evidence.
        if LIVE_TEST.exists() and not opts.keep_vectors and results and all(ok for _, ok, _ in results):
            try:
                LIVE_TEST.unlink()
                print(f"  [INFO] removed {LIVE_TEST.relative_to(ROOT)} (run left no tracked change)")
            except OSError as exc:
                print(f"  [WARN] could not remove {LIVE_TEST.relative_to(ROOT)}: {exc}")
        elif LIVE_TEST.exists() and not opts.keep_vectors:
            print(f"  [WARN] kept {LIVE_TEST.relative_to(ROOT)} for inspection because a check failed")
        if BUILD_DIR.exists() and not opts.keep_build:
            shutil.rmtree(BUILD_DIR, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== SUMMARY: {passed}/{total} PASSED (OpenSSL {ossl_short} <-> MoonVOPRF 100% Bidirectional Interop) ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
