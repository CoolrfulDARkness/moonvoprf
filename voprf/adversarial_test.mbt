// Two boundary encodings from RFC 9496 Appendix A.2 (invalid Ristretto255
// encodings) are embedded in this file as adversarial inputs, used solely
// for byte-for-byte specification conformance verification of this
// repository's pure MoonBit implementation.
//
// These vectors are Code Components extracted from IETF RFC 9496 (2023):
// Copyright (c) 2023 IETF Trust and the persons identified as authors
// of the code. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license
// terms contained in, the Revised BSD License set forth in Section 4.c
// of the IETF Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).
//
// This code was derived from IETF RFC 9496. Please reproduce this note
// if possible.

///|
/// 24 Independent Security Adversarial Tests for RFC 9497 OPRF / VOPRF / POPRF.

///|
fn adv_flip(data : Bytes, idx : Int32, mask : UInt32) -> Bytes {
  let buf = FixedArray::make(data.length(), b'\x00')
  for i = 0; i < data.length(); i = i + 1 {
    buf[i] = data[i]
  }
  buf[idx] = (buf[idx].to_uint() ^ mask).to_byte()
  Bytes::from_array(buf)
}

///|
fn adv_hex(s : String) -> Bytes {
  let n = s.length() / 2
  let buf = FixedArray::make(n, b'\x00')
  fn nibble(c : Int32) -> Int32 {
    if c >= 48 && c <= 57 {
      c - 48
    } else if c >= 97 && c <= 102 {
      c - 87
    } else {
      c - 55
    }
  }
  for i = 0; i < n; i = i + 1 {
    let hi = nibble(s[i * 2].to_int())
    let lo = nibble(s[i * 2 + 1].to_int())
    buf[i] = ((hi << 4) | lo).to_byte()
  }
  Bytes::from_array(buf)
}

///|
test "adversarial 01: ciphersuite metadata and mode bytes match RFC 9497" {
  assert_eq(@voprf.Ristretto255Sha512.identifier(), b"ristretto255-SHA512")
  assert_eq(@voprf.Ristretto255Sha512.element_size(), 32)
  assert_eq(@voprf.Ristretto255Sha512.scalar_size(), 32)
  assert_eq(@voprf.Ristretto255Sha512.hash_size(), 64)
  assert_eq(@voprf.Ristretto255Sha512.proof_size(), 64)
  assert_eq(@voprf.P256Sha256.identifier(), b"P256-SHA256")
  assert_eq(@voprf.P256Sha256.element_size(), 33)
  assert_eq(@voprf.P256Sha256.scalar_size(), 32)
  assert_eq(@voprf.P256Sha256.hash_size(), 32)
  assert_eq(@voprf.P256Sha256.proof_size(), 64)
  assert_eq(@voprf.Oprf.to_byte(), b'\x00')
  assert_eq(@voprf.Voprf.to_byte(), b'\x01')
  assert_eq(@voprf.Poprf.to_byte(), b'\x02')
}

///|
test "adversarial 02: non-canonical Ristretto255 elements rejected across OPRF/VOPRF/POPRF" {
  let kp = @voprf.derive_key_pair(
    @voprf.Ristretto255Sha512,
    Bytes::make(32, b'\x11'),
    b"info",
  )
  // High bit set (non-canonical), >= p, odd/negative encodings from RFC 9496 Appendix A.2
  let bad_elems : Array[Bytes] = [
    adv_hex("0000000000000000000000000000000000000000000000000000000000000080"),
    adv_hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    adv_hex("0100000000000000000000000000000000000000000000000000000000000000"),
    Bytes::make(31, b'\x00'),
    Bytes::make(33, b'\x02'),
  ]
  for bad in bad_elems {
    let r1 = try {
      ignore(
        @voprf.oprf_blind_evaluate(
          @voprf.Ristretto255Sha512,
          kp.secret_key(),
          bad,
        ),
      )
      false
    } catch {
      @voprf.InvalidElement => true
      _ => false
    }
    assert_true(r1)
    let r2 = try {
      ignore(
        @voprf.voprf_blind_evaluate(
          @voprf.Ristretto255Sha512,
          kp.secret_key(),
          kp.pk,
          [bad],
          b"seed",
        ),
      )
      false
    } catch {
      @voprf.InvalidElement => true
      _ => false
    }
    assert_true(r2)
    let r3 = try {
      ignore(
        @voprf.poprf_blind_evaluate(
          @voprf.Ristretto255Sha512,
          kp.secret_key(),
          kp.pk,
          [bad],
          b"ctx",
          b"seed",
        ),
      )
      false
    } catch {
      @voprf.InvalidElement => true
      _ => false
    }
    assert_true(r3)
  }
}

///|
test "adversarial 03: invalid P-256 points (0x00, 0x04 uncompressed, X>=p, off-curve) rejected" {
  let kp = @voprf.derive_key_pair(
    @voprf.P256Sha256,
    Bytes::make(32, b'\x22'),
    b"info",
  )
  let bad_pts : Array[Bytes] = [
    Bytes::make(33, b'\x00'),
    Bytes::make(65, b'\x04'),
    adv_hex(
      "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    ),
    adv_hex(
      "02ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    ),
    adv_hex(
      "020000000000000000000000000000000000000000000000000000000000000001",
    ),
  ]
  for bad in bad_pts {
    let r1 = try {
      ignore(
        @voprf.oprf_blind_evaluate(@voprf.P256Sha256, kp.secret_key(), bad),
      )
      false
    } catch {
      @voprf.InvalidElement => true
      _ => false
    }
    assert_true(r1)
    let r2 = try {
      ignore(
        @voprf.voprf_blind_evaluate(
          @voprf.P256Sha256,
          kp.secret_key(),
          kp.pk,
          [bad],
          b"seed",
        ),
      )
      false
    } catch {
      @voprf.InvalidElement => true
      _ => false
    }
    assert_true(r2)
  }
}

///|
test "adversarial 04: Ristretto255 identity element (32 zero bytes) strictly rejected" {
  let kp = @voprf.derive_key_pair(
    @voprf.Ristretto255Sha512,
    Bytes::make(32, b'\x33'),
    b"info",
  )
  let id32 = Bytes::make(32, b'\x00')
  let r1 = try {
    ignore(
      @voprf.oprf_blind_evaluate(
        @voprf.Ristretto255Sha512,
        kp.secret_key(),
        id32,
      ),
    )
    false
  } catch {
    @voprf.InvalidElement => true
    _ => false
  }
  assert_true(r1)
  let st = @voprf.oprf_blind(@voprf.Ristretto255Sha512, b"msg", b"seed")
  let r2 = try {
    ignore(@voprf.oprf_finalize(st, id32))
    false
  } catch {
    @voprf.InvalidElement => true
    _ => false
  }
  assert_true(r2)
  let r3 = try {
    ignore(
      @voprf.voprf_blind_evaluate(
        @voprf.Ristretto255Sha512,
        kp.secret_key(),
        id32,
        [st.blinded_element],
        b"seed",
      ),
    )
    false
  } catch {
    @voprf.InvalidElement => true
    _ => false
  }
  assert_true(r3)
}

///|
test "adversarial 05: zero blind scalar rejected across all 3 modes and both suites" {
  let zero32 = Bytes::make(32, b'\x00')
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let r1 = try {
      ignore(@voprf.oprf_blind_with_scalar(suite, b"x", zero32))
      false
    } catch {
      @voprf.InvalidScalar => true
      _ => false
    }
    assert_true(r1)
    let r2 = try {
      ignore(@voprf.voprf_blind_with_scalar(suite, b"x", zero32))
      false
    } catch {
      @voprf.InvalidScalar => true
      _ => false
    }
    assert_true(r2)
    let r3 = try {
      ignore(@voprf.poprf_blind_with_scalar(suite, b"x", zero32))
      false
    } catch {
      @voprf.InvalidScalar => true
      _ => false
    }
    assert_true(r3)
  }
}

///|
test "adversarial 06: non-canonical scalar (>= order) and zero secret key sk == 0 rejected" {
  let zero32 = Bytes::make(32, b'\x00')
  let max32 = Bytes::make(32, b'\xFF')
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    for bad_sk in [zero32, max32] {
      let r1 = try {
        ignore(@voprf.public_key_from_sk(suite, bad_sk))
        false
      } catch {
        @voprf.InvalidScalar => true
        _ => false
      }
      assert_true(r1)
      let r2 = try {
        ignore(@voprf.oprf_full_evaluate(suite, bad_sk, b"msg"))
        false
      } catch {
        @voprf.InvalidScalar => true
        _ => false
      }
      assert_true(r2)
      let r3 = try {
        ignore(@voprf.voprf_full_evaluate(suite, bad_sk, b"msg"))
        false
      } catch {
        @voprf.InvalidScalar => true
        _ => false
      }
      assert_true(r3)
      let r4 = try {
        ignore(@voprf.poprf_full_evaluate(suite, bad_sk, b"msg", b"info"))
        false
      } catch {
        @voprf.InvalidScalar => true
        _ => false
      }
      assert_true(r4)
    }
  }
}

///|
test "adversarial 07: VOPRF DLEQ proof c single-bit flip rejected on both suites" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let kp = @voprf.derive_key_pair(suite, Bytes::make(32, b'\x44'), b"v")
    let st = @voprf.voprf_blind(suite, b"secret-token", b"blind-seed")
    let (evals, proof) = @voprf.voprf_blind_evaluate(
      suite,
      kp.secret_key(),
      kp.pk,
      [st.blinded_element],
      b"proof-seed",
    )
    let bad_proof = @voprf.Proof::{
      c: adv_flip(proof.c, 0, 0x01U),
      s: proof.s,
    }
    let rej = try {
      ignore(@voprf.voprf_finalize(st, kp.pk, evals[0], bad_proof))
      false
    } catch {
      @voprf.InvalidProof => true
      _ => false
    }
    assert_true(rej)
  }
}

///|
test "adversarial 08: VOPRF DLEQ proof s single-bit flip rejected on both suites" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let kp = @voprf.derive_key_pair(suite, Bytes::make(32, b'\x45'), b"v")
    let st = @voprf.voprf_blind(suite, b"secret-token", b"blind-seed")
    let (evals, proof) = @voprf.voprf_blind_evaluate(
      suite,
      kp.secret_key(),
      kp.pk,
      [st.blinded_element],
      b"proof-seed",
    )
    let bad_proof = @voprf.Proof::{
      c: proof.c,
      s: adv_flip(proof.s, 15, 0x80U),
    }
    let rej = try {
      ignore(@voprf.voprf_finalize(st, kp.pk, evals[0], bad_proof))
      false
    } catch {
      @voprf.InvalidProof => true
      _ => false
    }
    assert_true(rej)
  }
}

///|
test "adversarial 09: POPRF DLEQ proof c and s single-bit flips rejected on both suites" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let kp = @voprf.derive_key_pair_for_mode(
      suite,
      @voprf.Poprf,
      Bytes::make(32, b'\x46'),
      b"p",
    )
    let info = b"public-metadata-v1"
    let st = @voprf.poprf_blind(suite, b"private-input", b"blind-seed")
    let (evals, proof) = @voprf.poprf_blind_evaluate(
      suite,
      kp.secret_key(),
      kp.pk,
      [st.blinded_element],
      info,
      b"proof-seed",
    )
    let bad_c = @voprf.Proof::{ c: adv_flip(proof.c, 3, 0x04U), s: proof.s, }
    let bad_s = @voprf.Proof::{ c: proof.c, s: adv_flip(proof.s, 3, 0x04U), }
    for bp in [bad_c, bad_s] {
      let rej = try {
        ignore(@voprf.poprf_finalize(st, kp.pk, evals[0], info, bp))
        false
      } catch {
        @voprf.InvalidProof => true
        _ => false
      }
      assert_true(rej)
    }
  }
}

///|
test "adversarial 10: batched VOPRF rejects tampering with a single evaluated element" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let kp = @voprf.derive_key_pair(suite, Bytes::make(32, b'\x50'), b"batch")
    let s0 = @voprf.voprf_blind(suite, b"item-0", b"seed-0")
    let s1 = @voprf.voprf_blind(suite, b"item-1", b"seed-1")
    let s2 = @voprf.voprf_blind(suite, b"item-2", b"seed-2")
    let (evals, proof) = @voprf.voprf_blind_evaluate(
      suite,
      kp.secret_key(),
      kp.pk,
      [s0.blinded_element, s1.blinded_element, s2.blinded_element],
      b"pseed",
    )
    // Swap evals[1] with evals[2] (both valid points, wrong pairing!)
    let tampered = [evals[0], evals[2], evals[1]]
    let rej = try {
      ignore(@voprf.voprf_finalize_batch([s0, s1, s2], kp.pk, tampered, proof))
      false
    } catch {
      @voprf.InvalidProof => true
      _ => false
    }
    assert_true(rej)
  }
}

///|
test "adversarial 11: batched POPRF rejects tampering with a single evaluated element" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let kp = @voprf.derive_key_pair_for_mode(
      suite,
      @voprf.Poprf,
      Bytes::make(32, b'\x51'),
      b"pbatch",
    )
    let info = b"epoch-2026-11"
    let s0 = @voprf.poprf_blind(suite, b"tok-0", b"seed-0")
    let s1 = @voprf.poprf_blind(suite, b"tok-1", b"seed-1")
    let s2 = @voprf.poprf_blind(suite, b"tok-2", b"seed-2")
    let (evals, proof) = @voprf.poprf_blind_evaluate(
      suite,
      kp.secret_key(),
      kp.pk,
      [s0.blinded_element, s1.blinded_element, s2.blinded_element],
      info,
      b"pseed",
    )
    let tampered = [evals[0], evals[0], evals[2]]
    let rej = try {
      ignore(
        @voprf.poprf_finalize_batch([s0, s1, s2], kp.pk, tampered, info, proof),
      )
      false
    } catch {
      @voprf.InvalidProof => true
      _ => false
    }
    assert_true(rej)
  }
}

///|
test "adversarial 12: POPRF public info substitution attack rejected" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let kp = @voprf.derive_key_pair_for_mode(
      suite,
      @voprf.Poprf,
      Bytes::make(32, b'\x52'),
      b"info-bind",
    )
    let st = @voprf.poprf_blind(suite, b"msg", b"seed")
    let (evals, proof) = @voprf.poprf_blind_evaluate(
      suite,
      kp.secret_key(),
      kp.pk,
      [st.blinded_element],
      b"tier=free",
      b"pseed",
    )
    let rej = try {
      ignore(@voprf.poprf_finalize(st, kp.pk, evals[0], b"tier=admin", proof))
      false
    } catch {
      @voprf.InvalidProof => true
      _ => false
    }
    assert_true(rej)
  }
}

///|
test "adversarial 13: VOPRF and POPRF verification with wrong server public key pk rejected" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let kp1 = @voprf.derive_key_pair(suite, Bytes::make(32, b'\x61'), b"s1")
    let kp2 = @voprf.derive_key_pair(suite, Bytes::make(32, b'\x62'), b"s2")
    let st_v = @voprf.voprf_blind(suite, b"msg", b"seed")
    let (ev_v, pf_v) = @voprf.voprf_blind_evaluate(
      suite,
      kp1.secret_key(),
      kp1.pk,
      [st_v.blinded_element],
      b"r",
    )
    let rej_v = try {
      ignore(@voprf.voprf_finalize(st_v, kp2.pk, ev_v[0], pf_v))
      false
    } catch {
      @voprf.InvalidProof => true
      _ => false
    }
    assert_true(rej_v)
    let st_p = @voprf.poprf_blind(suite, b"msg", b"seed")
    let (ev_p, pf_p) = @voprf.poprf_blind_evaluate(
      suite,
      kp1.secret_key(),
      kp1.pk,
      [st_p.blinded_element],
      b"info",
      b"r",
    )
    let rej_p = try {
      ignore(@voprf.poprf_finalize(st_p, kp2.pk, ev_p[0], b"info", pf_p))
      false
    } catch {
      @voprf.InvalidProof => true
      _ => false
    }
    assert_true(rej_p)
  }
}

///|
test "adversarial 14: server blind_evaluate rejects mismatched (sk, pk) key pair" {
  let kp1 = @voprf.derive_key_pair(
    @voprf.P256Sha256,
    Bytes::make(32, b'\x71'),
    b"k1",
  )
  let kp2 = @voprf.derive_key_pair(
    @voprf.P256Sha256,
    Bytes::make(32, b'\x72'),
    b"k2",
  )
  let st = @voprf.voprf_blind(@voprf.P256Sha256, b"msg", b"seed")
  let r1 = try {
    ignore(
      @voprf.voprf_blind_evaluate(
        @voprf.P256Sha256,
        kp1.secret_key(),
        kp2.pk,
        [st.blinded_element],
        b"r",
      ),
    )
    false
  } catch {
    @voprf.InvalidElement => true
    _ => false
  }
  assert_true(r1)
  let r2 = try {
    ignore(
      @voprf.poprf_blind_evaluate(
        @voprf.P256Sha256,
        kp1.secret_key(),
        kp2.pk,
        [st.blinded_element],
        b"info",
        b"r",
      ),
    )
    false
  } catch {
    @voprf.InvalidElement => true
    _ => false
  }
  assert_true(r2)
}

///|
test "adversarial 15: cross-Mode confusion between OPRF, VOPRF, and POPRF rejected" {
  let suite = @voprf.Ristretto255Sha512
  let kp = @voprf.derive_key_pair(suite, Bytes::make(32, b'\x73'), b"m")
  let st_oprf = @voprf.oprf_blind(suite, b"msg", b"s")
  let st_voprf = @voprf.voprf_blind(suite, b"msg", b"s")
  let st_poprf = @voprf.poprf_blind(suite, b"msg", b"s")
  let ev_o = @voprf.oprf_blind_evaluate(
    suite,
    kp.secret_key(),
    st_oprf.blinded_element,
  )
  let (ev_v, pf_v) = @voprf.voprf_blind_evaluate(
    suite,
    kp.secret_key(),
    kp.pk,
    [st_voprf.blinded_element],
    b"r",
  )
  let (ev_p, pf_p) = @voprf.poprf_blind_evaluate(
    suite,
    kp.secret_key(),
    kp.pk,
    [st_poprf.blinded_element],
    b"info",
    b"r",
  )
  // Feed VOPRF/POPRF state to oprf_finalize
  let r1 = try {
    ignore(@voprf.oprf_finalize(st_voprf, ev_o))
    false
  } catch {
    @voprf.ModeMismatch => true
    _ => false
  }
  assert_true(r1)
  // Feed OPRF state to voprf_finalize
  let r2 = try {
    ignore(@voprf.voprf_finalize(st_oprf, kp.pk, ev_v[0], pf_v))
    false
  } catch {
    @voprf.ModeMismatch => true
    _ => false
  }
  assert_true(r2)
  // Feed VOPRF state to poprf_finalize
  let r3 = try {
    ignore(@voprf.poprf_finalize(st_voprf, kp.pk, ev_p[0], b"info", pf_p))
    false
  } catch {
    @voprf.ModeMismatch => true
    _ => false
  }
  assert_true(r3)
}

///|
test "adversarial 16: cross-Suite mixing inside a batch rejected with ModeMismatch" {
  let kp_r = @voprf.derive_key_pair(
    @voprf.Ristretto255Sha512,
    Bytes::make(32, b'\x74'),
    b"x",
  )
  let st_r = @voprf.voprf_blind(@voprf.Ristretto255Sha512, b"m1", b"s1")
  let st_p = @voprf.voprf_blind(@voprf.P256Sha256, b"m2", b"s2")
  let (ev_r, pf_r) = @voprf.voprf_blind_evaluate(
    @voprf.Ristretto255Sha512,
    kp_r.secret_key(),
    kp_r.pk,
    [st_r.blinded_element],
    b"r",
  )
  let r1 = try {
    ignore(
      @voprf.voprf_finalize_batch(
        [st_r, st_p],
        kp_r.pk,
        [ev_r[0], ev_r[0]],
        pf_r,
      ),
    )
    false
  } catch {
    @voprf.ModeMismatch => true
    _ => false
  }
  assert_true(r1)
  let st_pr = @voprf.poprf_blind(@voprf.Ristretto255Sha512, b"m1", b"s1")
  let st_pp = @voprf.poprf_blind(@voprf.P256Sha256, b"m2", b"s2")
  let r2 = try {
    ignore(
      @voprf.poprf_finalize_batch(
        [st_pr, st_pp],
        kp_r.pk,
        [ev_r[0], ev_r[0]],
        b"info",
        pf_r,
      ),
    )
    false
  } catch {
    @voprf.ModeMismatch => true
    _ => false
  }
  assert_true(r2)
}

///|
test "adversarial 17: empty batch rejected across VOPRF and POPRF" {
  let kp = @voprf.derive_key_pair(
    @voprf.Ristretto255Sha512,
    Bytes::make(32, b'\x75'),
    b"e",
  )
  let dummy_pf = @voprf.Proof::{
    c: Bytes::make(32, b'\x01'),
    s: Bytes::make(32, b'\x01'),
  }
  let r1 = try {
    ignore(
      @voprf.voprf_blind_evaluate(
        @voprf.Ristretto255Sha512,
        kp.secret_key(),
        kp.pk,
        [],
        b"s",
      ),
    )
    false
  } catch {
    @voprf.EmptyBatch => true
    _ => false
  }
  assert_true(r1)
  let r2 = try {
    ignore(@voprf.voprf_finalize_batch([], kp.pk, [], dummy_pf))
    false
  } catch {
    @voprf.EmptyBatch => true
    _ => false
  }
  assert_true(r2)
  let r3 = try {
    ignore(
      @voprf.poprf_blind_evaluate(
        @voprf.Ristretto255Sha512,
        kp.secret_key(),
        kp.pk,
        [],
        b"info",
        b"s",
      ),
    )
    false
  } catch {
    @voprf.EmptyBatch => true
    _ => false
  }
  assert_true(r3)
  let r4 = try {
    ignore(@voprf.poprf_finalize_batch([], kp.pk, [], b"info", dummy_pf))
    false
  } catch {
    @voprf.EmptyBatch => true
    _ => false
  }
  assert_true(r4)
}

///|
test "adversarial 18: batch length mismatch rejected in voprf_finalize_batch and poprf_finalize_batch" {
  let kp = @voprf.derive_key_pair(
    @voprf.P256Sha256,
    Bytes::make(32, b'\x76'),
    b"len",
  )
  let s0 = @voprf.voprf_blind(@voprf.P256Sha256, b"a", b"s0")
  let s1 = @voprf.voprf_blind(@voprf.P256Sha256, b"b", b"s1")
  let (evals, pf) = @voprf.voprf_blind_evaluate(
    @voprf.P256Sha256,
    kp.secret_key(),
    kp.pk,
    [s0.blinded_element],
    b"r",
  )
  let r1 = try {
    ignore(@voprf.voprf_finalize_batch([s0, s1], kp.pk, evals, pf))
    false
  } catch {
    @voprf.LengthMismatch => true
    _ => false
  }
  assert_true(r1)
  let p0 = @voprf.poprf_blind(@voprf.P256Sha256, b"a", b"s0")
  let p1 = @voprf.poprf_blind(@voprf.P256Sha256, b"b", b"s1")
  let (pevals, ppf) = @voprf.poprf_blind_evaluate(
    @voprf.P256Sha256,
    kp.secret_key(),
    kp.pk,
    [p0.blinded_element],
    b"info",
    b"r",
  )
  let r2 = try {
    ignore(@voprf.poprf_finalize_batch([p0, p1], kp.pk, pevals, b"info", ppf))
    false
  } catch {
    @voprf.LengthMismatch => true
    _ => false
  }
  assert_true(r2)
}

///|
test "adversarial 19: Proof::from_bytes rejects bad lengths and non-canonical scalars" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    for bad_len in [0, 32, 63, 65] {
      let rej = try {
        ignore(@voprf.Proof::from_bytes(suite, Bytes::make(bad_len, b'\x01')))
        false
      } catch {
        @voprf.InvalidProof => true
        _ => false
      }
      assert_true(rej)
    }
    let bad_scalars = Bytes::make(64, b'\xFF')
    let rej_sc = try {
      ignore(@voprf.Proof::from_bytes(suite, bad_scalars))
      false
    } catch {
      @voprf.InvalidProof => true
      _ => false
    }
    assert_true(rej_sc)
  }
}

///|
test "adversarial 20: DeriveKeyPair rejects non-32-byte seed" {
  for bad_len in [0, 16, 31, 33, 64] {
    let rej = try {
      ignore(
        @voprf.derive_key_pair(
          @voprf.Ristretto255Sha512,
          Bytes::make(bad_len, b'\xaa'),
          b"info",
        ),
      )
      false
    } catch {
      @voprf.DeriveKeyPairError => true
      _ => false
    }
    assert_true(rej)
  }
}

///|
test "adversarial 21: POPRF InverseError when sk + m == 0 (info maps to -sk)" {
  // Craft sk = -m where m = HashToScalar("Info" || I2OSP(len(info), 2) || info) for P256-SHA256
  let info = b"adversarial-tweak"
  let framed = b"Info\x00\x11adversarial-tweak"
  let dst = b"HashToScalar-OPRFV1-\x02-P256-SHA256"
  let m = @p256.Scalar::hash_to_scalar(framed, dst)
  let bad_sk = m.neg().to_bytes()
  let bad_pk = @voprf.public_key_from_sk(@voprf.P256Sha256, bad_sk)
  let st = @voprf.poprf_blind(@voprf.P256Sha256, b"hello", b"seed")
  // Server BlindEvaluate MUST raise InverseError
  let r1 = try {
    ignore(
      @voprf.poprf_blind_evaluate(
        @voprf.P256Sha256,
        bad_sk,
        bad_pk,
        [st.blinded_element],
        info,
        b"r",
      ),
    )
    false
  } catch {
    @voprf.InverseError => true
    _ => false
  }
  assert_true(r1)
  // Server FullEvaluate MUST raise InverseError
  let r2 = try {
    ignore(
      @voprf.poprf_full_evaluate(@voprf.P256Sha256, bad_sk, b"hello", info),
    )
    false
  } catch {
    @voprf.InverseError => true
    _ => false
  }
  assert_true(r2)
  // Client Finalize MUST reject tweakedKey == Identity with InvalidInput
  let dummy_pf = @voprf.Proof::{
    c: Bytes::make(32, b'\x01'),
    s: Bytes::make(32, b'\x01'),
  }
  let r3 = try {
    ignore(
      @voprf.poprf_finalize(st, bad_pk, st.blinded_element, info, dummy_pf),
    )
    false
  } catch {
    @voprf.InvalidInput => true
    _ => false
  }
  assert_true(r3)
}

///|
test "adversarial 22: blinding unlinkability and Finalize == FullEvaluate equivalence across all modes" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let input = b"unlinkable-client-secret"
    let info = b"public-context"
    // OPRF
    let kp0 = @voprf.derive_key_pair_for_mode(
      suite,
      @voprf.Oprf,
      Bytes::make(32, b'\x80'),
      b"o",
    )
    let st0_a = @voprf.oprf_blind(suite, input, b"seed-A")
    let st0_b = @voprf.oprf_blind(suite, input, b"seed-B")
    assert_true(st0_a.blinded_element != st0_b.blinded_element)
    let out0_a = @voprf.oprf_finalize(
      st0_a,
      @voprf.oprf_blind_evaluate(suite, kp0.secret_key(), st0_a.blinded_element),
    )
    let out0_b = @voprf.oprf_finalize(
      st0_b,
      @voprf.oprf_blind_evaluate(suite, kp0.secret_key(), st0_b.blinded_element),
    )
    let full0 = @voprf.oprf_full_evaluate(suite, kp0.secret_key(), input)
    assert_eq(out0_a, full0)
    assert_eq(out0_b, full0)
    // VOPRF
    let kp1 = @voprf.derive_key_pair(suite, Bytes::make(32, b'\x81'), b"v")
    let st1_a = @voprf.voprf_blind(suite, input, b"seed-A")
    let st1_b = @voprf.voprf_blind(suite, input, b"seed-B")
    assert_true(st1_a.blinded_element != st1_b.blinded_element)
    let (ev1, pf1) = @voprf.voprf_blind_evaluate(
      suite,
      kp1.secret_key(),
      kp1.pk,
      [st1_a.blinded_element, st1_b.blinded_element],
      b"r1",
    )
    let outs1 = @voprf.voprf_finalize_batch([st1_a, st1_b], kp1.pk, ev1, pf1)
    let full1 = @voprf.voprf_full_evaluate(suite, kp1.secret_key(), input)
    assert_eq(outs1[0], full1)
    assert_eq(outs1[1], full1)
    // POPRF
    let kp2 = @voprf.derive_key_pair_for_mode(
      suite,
      @voprf.Poprf,
      Bytes::make(32, b'\x82'),
      b"p",
    )
    let st2_a = @voprf.poprf_blind(suite, input, b"seed-A")
    let st2_b = @voprf.poprf_blind(suite, input, b"seed-B")
    assert_true(st2_a.blinded_element != st2_b.blinded_element)
    let (ev2, pf2) = @voprf.poprf_blind_evaluate(
      suite,
      kp2.secret_key(),
      kp2.pk,
      [st2_a.blinded_element, st2_b.blinded_element],
      info,
      b"r2",
    )
    let outs2 = @voprf.poprf_finalize_batch(
      [st2_a, st2_b],
      kp2.pk,
      ev2,
      info,
      pf2,
    )
    let full2 = @voprf.poprf_full_evaluate(suite, kp2.secret_key(), input, info)
    assert_eq(outs2[0], full2)
    assert_eq(outs2[1], full2)
    // Domain separation: outputs differ across OPRF / VOPRF / POPRF
    assert_true(full0 != full1)
    assert_true(full1 != full2)
  }
}

///|
test "adversarial 23: hedged DLEQ nonce prevents Chaum-Pedersen sk recovery under accidental seed reuse" {
  let reused_seed = b"accidentally-reused-server-seed"
  // 1. VOPRF on Ristretto255: evaluate two distinct blinded elements with the SAME seed
  let kp_r = @voprf.derive_key_pair(
    @voprf.Ristretto255Sha512,
    Bytes::make(32, b'\x91'),
    b"hedge-r",
  )
  let st_r1 = @voprf.voprf_blind(@voprf.Ristretto255Sha512, b"msg-1", b"b1")
  let st_r2 = @voprf.voprf_blind(@voprf.Ristretto255Sha512, b"msg-2", b"b2")
  let (ev_r1, pf_r1) = @voprf.voprf_blind_evaluate(
    @voprf.Ristretto255Sha512,
    kp_r.secret_key(),
    kp_r.pk,
    [st_r1.blinded_element],
    reused_seed,
  )
  let (ev_r2, pf_r2) = @voprf.voprf_blind_evaluate(
    @voprf.Ristretto255Sha512,
    kp_r.secret_key(),
    kp_r.pk,
    [st_r2.blinded_element],
    reused_seed,
  )
  assert_true(pf_r1 != pf_r2)
  ignore(@voprf.voprf_finalize(st_r1, kp_r.pk, ev_r1[0], pf_r1))
  ignore(@voprf.voprf_finalize(st_r2, kp_r.pk, ev_r2[0], pf_r2))
  // Attempt Chaum-Pedersen nonce-reuse attack: k_guess = (s1 - s2) * (c2 - c1)^(-1)
  let c1_r = @r255.Scalar::from_bytes_canonical(pf_r1.c)
  let s1_r = @r255.Scalar::from_bytes_canonical(pf_r1.s)
  let c2_r = @r255.Scalar::from_bytes_canonical(pf_r2.c)
  let s2_r = @r255.Scalar::from_bytes_canonical(pf_r2.s)
  let sk_r = @r255.Scalar::from_bytes_canonical(kp_r.secret_key())
  let recovered_r = s1_r.sub(s2_r).mul(c2_r.sub(c1_r).invert())
  assert_true(recovered_r != sk_r)
  // 2. VOPRF & POPRF on P-256: same seed across distinct elements and distinct info
  let kp_p = @voprf.derive_key_pair(
    @voprf.P256Sha256,
    Bytes::make(32, b'\x92'),
    b"hedge-p",
  )
  let st_p1 = @voprf.voprf_blind(@voprf.P256Sha256, b"msg-1", b"b1")
  let st_p2 = @voprf.voprf_blind(@voprf.P256Sha256, b"msg-2", b"b2")
  let (ev_p1, pf_p1) = @voprf.voprf_blind_evaluate(
    @voprf.P256Sha256,
    kp_p.secret_key(),
    kp_p.pk,
    [st_p1.blinded_element],
    reused_seed,
  )
  let (ev_p2, pf_p2) = @voprf.voprf_blind_evaluate(
    @voprf.P256Sha256,
    kp_p.secret_key(),
    kp_p.pk,
    [st_p2.blinded_element],
    reused_seed,
  )
  assert_true(pf_p1 != pf_p2)
  ignore(@voprf.voprf_finalize(st_p1, kp_p.pk, ev_p1[0], pf_p1))
  ignore(@voprf.voprf_finalize(st_p2, kp_p.pk, ev_p2[0], pf_p2))
  let c1_p = @p256.Scalar::from_bytes_canonical(pf_p1.c)
  let s1_p = @p256.Scalar::from_bytes_canonical(pf_p1.s)
  let c2_p = @p256.Scalar::from_bytes_canonical(pf_p2.c)
  let s2_p = @p256.Scalar::from_bytes_canonical(pf_p2.s)
  let sk_p = @p256.Scalar::from_bytes_canonical(kp_p.secret_key())
  let recovered_p = s1_p.sub(s2_p).mul(c2_p.sub(c1_p).invert())
  assert_true(recovered_p != sk_p)
  // 3. POPRF with same blinded element, same seed, different public info -> distinct nonces
  let st_pop = @voprf.poprf_blind(@voprf.P256Sha256, b"same-msg", b"b3")
  let (ev_i1, pf_i1) = @voprf.poprf_blind_evaluate(
    @voprf.P256Sha256,
    kp_p.secret_key(),
    kp_p.pk,
    [st_pop.blinded_element],
    b"info-A",
    reused_seed,
  )
  let (ev_i2, pf_i2) = @voprf.poprf_blind_evaluate(
    @voprf.P256Sha256,
    kp_p.secret_key(),
    kp_p.pk,
    [st_pop.blinded_element],
    b"info-B",
    reused_seed,
  )
  assert_true(pf_i1 != pf_i2)
  ignore(@voprf.poprf_finalize(st_pop, kp_p.pk, ev_i1[0], b"info-A", pf_i1))
  ignore(@voprf.poprf_finalize(st_pop, kp_p.pk, ev_i2[0], b"info-B", pf_i2))
}

///|
test "adversarial 24: empty seed rejected with InvalidInput and validate_public_key enforces group membership" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let kp = @voprf.derive_key_pair(suite, Bytes::make(32, b'\x93'), b"es")
    @voprf.validate_public_key(suite, kp.pk)
    let bad_pk_rej = try {
      @voprf.validate_public_key(
        suite,
        Bytes::make(suite.element_size(), b'\x00'),
      )
      false
    } catch {
      @voprf.InvalidElement => true
      _ => false
    }
    assert_true(bad_pk_rej)
    let r1 = try {
      ignore(@voprf.oprf_blind(suite, b"m", b""))
      false
    } catch {
      @voprf.InvalidInput => true
      _ => false
    }
    assert_true(r1)
    let r2 = try {
      ignore(@voprf.voprf_blind(suite, b"m", b""))
      false
    } catch {
      @voprf.InvalidInput => true
      _ => false
    }
    assert_true(r2)
    let r3 = try {
      ignore(@voprf.poprf_blind(suite, b"m", b""))
      false
    } catch {
      @voprf.InvalidInput => true
      _ => false
    }
    assert_true(r3)
    let st_v = @voprf.voprf_blind(suite, b"m", b"non-empty")
    let r4 = try {
      ignore(
        @voprf.voprf_blind_evaluate(
          suite,
          kp.secret_key(),
          kp.pk,
          [st_v.blinded_element],
          b"",
        ),
      )
      false
    } catch {
      @voprf.InvalidInput => true
      _ => false
    }
    assert_true(r4)
    let st_p = @voprf.poprf_blind(suite, b"m", b"non-empty")
    let r5 = try {
      ignore(
        @voprf.poprf_blind_evaluate(
          suite,
          kp.secret_key(),
          kp.pk,
          [st_p.blinded_element],
          b"info",
          b"",
        ),
      )
      false
    } catch {
      @voprf.InvalidInput => true
      _ => false
    }
    assert_true(r5)
  }
}
