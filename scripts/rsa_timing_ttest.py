#!/usr/bin/env python3
"""Reproducible Native timing check for the RFC 9474 blinded RSA private op.

The script generates a temporary MoonBit consumer module that calls the
published rsabssa_blind_sign API on two classes of 2048-bit blinded messages
(low vs. high Hamming weight), interleaved in a deterministic pseudo-random
order. Each round measures per-call wall time with the core
monotonic_clock_start / monotonic_clock_end pair and computes Welch's t-test
for the two class means.

This is a smoke-level side-channel regression control, not a formal proof:
it only covers the current host CPU, OS, toolchain and key. See
docs/CONSTANT_TIME.md section 5-D and docs/DEPLOYMENT_HARDENING.md.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN_TEMPLATE = r'''fn make_low(i : Int) -> Bytes {
  let out = FixedArray::make(256, b'\x00')
  out[255] = ((i * 2 + 1) & 0xFF).to_byte()
  out[254] = ((i * 7 + 3) & 0xFF).to_byte()
  Bytes::from_array(out)
}

fn make_high(i : Int) -> Bytes {
  let out = FixedArray::make(256, b'\xff')
  out[0] = (0x7f ^ ((i * 13 + 5) & 0x3f)).to_byte()
  out[255] = ((i * 2) & 0xFF).to_byte()
  Bytes::from_array(out)
}

fn main {
  let pem = match @kdf.hex_decode("__KEY__") {
    Some(b) => b
    None => abort("bad key hex")
  }
  let sk = try! @rsa.RsaPrivateKey::from_pkcs8_pem(pem)
  let drbg = @kdf.Drbg::from_seed(b"rsa-timing-seed-0000000000000000")
  let samples : Array[(Int, Double)] = []
  let mut checksum = 0
  let mut state = 0x12345678
  let n_samples = __SAMPLES__
  for i = 0; i < n_samples; i = i + 1 {
    state = (state * 1103515245 + 12345) & 0x7fffffff
    let cls = (state >> 16) & 1
    let m = if cls == 0 { make_low(i) } else { make_high(i) }
    let t0 = @bench.monotonic_clock_start()
    let sig = try! @rsa.rsabssa_blind_sign(sk, m, drbg)
    let dt = @bench.monotonic_clock_end(t0)
    checksum = checksum ^ sig[0].to_int()
    samples.push((cls, dt))
  }
  for i = 0; i < samples.length(); i = i + 1 {
    let (cls, dt) = samples[i]
    println(cls.to_string() + "," + dt.to_string())
  }
  println("CHECKSUM " + checksum.to_string())
}
'''


def read_version() -> str:
    text = (ROOT / "moon.mod").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not m:
        raise SystemExit("cannot read version from moon.mod")
    return m.group(1)


def read_key_hex() -> str:
    text = (ROOT / "privacypass" / "rfc9578_a2_vectors_test.mbt").read_text(
        encoding="utf-8"
    )
    m = re.search(r'let sk_pem = a2_hex\(\s*"([0-9a-f]+)"', text)
    if not m:
        raise SystemExit("cannot extract RFC 9578 A.2 sk_pem hex from tests")
    return m.group(1)


def write_temp_module(tmp: Path, version: str, key_hex: str, samples: int) -> None:
    (tmp / "moon.mod").write_text(
        'name = "rsa-timing"\n\nversion = "0.1.0"\n\nimport {\n'
        f'  "CoolrfulDARkness/moonvoprf@{version}",\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp / "moon.pkg").write_text(
        'import {\n'
        '  "CoolrfulDARkness/moonvoprf/crypto/kdf",\n'
        '  "CoolrfulDARkness/moonvoprf/crypto/rsa",\n'
        '  "moonbitlang/core/bench",\n'
        "}\n\n"
        'pkgtype(kind: "executable")\n',
        encoding="utf-8",
    )
    main = MAIN_TEMPLATE.replace("__KEY__", key_hex).replace(
        "__SAMPLES__", str(samples)
    )
    (tmp / "main.mbt").write_text(main, encoding="utf-8")


def run_round(tmp: Path) -> list[tuple[int, float]]:
    env = os.environ.copy()
    proc = subprocess.run(
        ["moon", "run", ".", "--target", "native", "--release"],
        cwd=tmp,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"moon run failed with exit code {proc.returncode}")
    rows: list[tuple[int, float]] = []
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        m = re.fullmatch(r"([01]),([0-9.]+)", line.strip())
        if m:
            rows.append((int(m.group(1)), float(m.group(2))))
    if len(rows) < 20:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"expected timing rows, got {len(rows)}")
    return rows


def welch(rows: list[tuple[int, float]]) -> dict:
    a = [us for cls, us in rows if cls == 0]
    b = [us for cls, us in rows if cls == 1]
    if len(a) < 2 or len(b) < 2:
        raise SystemExit("not enough samples in one class")
    ma, mb = statistics.mean(a), statistics.mean(b)
    va, vb = statistics.variance(a), statistics.variance(b)
    denom = math.sqrt(va / len(a) + vb / len(b))
    t = (ma - mb) / denom if denom > 0 else 0.0
    return {
        "n0": len(a),
        "n1": len(b),
        "mean0_us": ma,
        "mean1_us": mb,
        "median0_us": statistics.median(a),
        "median1_us": statistics.median(b),
        "std0_us": math.sqrt(va),
        "std1_us": math.sqrt(vb),
        "t": t,
        "rel_diff_pct": (ma - mb) / ma * 100.0 if ma else 0.0,
        "min_us": min(min(a), min(b)),
        "max_us": max(max(a), max(b)),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--samples", type=int, default=600)
    ap.add_argument("--version", default=None, help="moonvoprf version to depend on")
    ap.add_argument("--max-t", type=float, default=4.0)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if shutil.which("moon") is None:
        raise SystemExit("moon is not on PATH")
    version = args.version or read_version()
    key_hex = read_key_hex()
    toolchain = subprocess.run(
        ["moon", "version", "--all"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    ).stdout.strip()

    results = []
    tmp_dir = Path(tempfile.mkdtemp(prefix="moonvoprf-rsa-timing-"))
    try:
        write_temp_module(tmp_dir, version, key_hex, args.samples)
        for r in range(args.rounds):
            rows = run_round(tmp_dir)
            stats = welch(rows)
            stats["round"] = r + 1
            results.append(stats)
            if not args.json:
                print(
                    f"round {r + 1}: n={stats['n0']}/{stats['n1']} "
                    f"mean={stats['mean0_us']:.1f}/{stats['mean1_us']:.1f} us "
                    f"median={stats['median0_us']:.1f}/{stats['median1_us']:.1f} us "
                    f"t={stats['t']:+.3f} rel={stats['rel_diff_pct']:+.2f}%"
                )
    finally:
        if args.keep:
            print(f"kept temp module at {tmp_dir}", file=sys.stderr)
        else:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    max_abs_t = max(abs(x["t"]) for x in results)
    if args.json:
        print(
            json.dumps(
                {
                    "version": version,
                    "toolchain": toolchain,
                    "samples_per_round": args.samples,
                    "rounds": results,
                    "max_abs_t": max_abs_t,
                    "max_t_threshold": args.max_t,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(f"toolchain: {toolchain}")
        print(f"version: {version}; max |t| = {max_abs_t:.3f} (threshold {args.max_t})")
    if max_abs_t > args.max_t:
        print(
            f"WARNING: |t| exceeded threshold {args.max_t}; rerun on a quieter host "
            "or inspect the class-dependent timing distribution.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
