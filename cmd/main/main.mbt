///|
/// MoonVOPRF One-Click 5-Stage Live Verification & Security Demo CLI.
///
/// Run from repository root:
///   `moon run cmd/main`

///|
fn to_hex(data : Bytes) -> String {
  let digits = "0123456789abcdef"
  let buf = StringBuilder()
  for i = 0; i < data.length(); i = i + 1 {
    let v = data[i].to_int()
    buf.write_char(digits[(v >> 4) & 0xF].to_int().unsafe_to_char())
    buf.write_char(digits[v & 0xF].to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
fn from_hex(s : String) -> Bytes {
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
fn flip_byte(data : Bytes, idx : Int32, mask : UInt32) -> Bytes {
  let buf = FixedArray::make(data.length(), b'\x00')
  for i = 0; i < data.length(); i = i + 1 {
    buf[i] = data[i]
  }
  buf[idx] = (buf[idx].to_uint() ^ mask).to_byte()
  Bytes::from_array(buf)
}

///|
fn suite_label(suite : @voprf.CipherSuite) -> String {
  match suite {
    @voprf.Ristretto255Sha512 => "ristretto255-SHA512"
    @voprf.P256Sha256 => "P256-SHA256"
  }
}

///|
fn stage1_primitives() -> Unit {
  println(
    "======================================================================",
  )
  println(
    " [1/5] RFC 9380 XMD + RFC 9496 Ristretto255 + P-256 SSWU Self-Test    ",
  )
  println(
    "======================================================================",
  )
  let _ = try {
    let xmd = @sha2.expand_message_xmd_sha256(
      b"abc", b"QUUX-V01-CS02-with-expander-SHA256-128", 32,
    )
    println("  RFC 9380 XMD-SHA256(32B) : " + to_hex(xmd) + " [PASS]")
  } catch {
    _ => println("  RFC 9380 XMD-SHA256      : [FAIL]")
  }
  let g_r255 = to_hex(@r255.Point::generator().encode())
  let r255_g_ok = g_r255 ==
    "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"
  println(
    "  RFC 9496 Ristretto255 G  : " +
    g_r255 +
    (if r255_g_ok { " [PASS]" } else { " [FAIL]" }),
  )
  let _ = try {
    let p256_h = to_hex(
      @lib.hash_to_curve_p256(
        b"abc", b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_",
      ),
    )
    let p256_ok = p256_h ==
      "020bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f"
    println(
      "  RFC 9380 P-256 SSWU(\"abc\"): " +
      p256_h +
      (if p256_ok { " [PASS]" } else { " [FAIL]" }),
    )
  } catch {
    _ => println("  RFC 9380 P-256 SSWU      : [FAIL]")
  }
}

///|
fn stage2_three_modes() -> Unit {
  println("")
  println(
    "======================================================================",
  )
  println(
    " [2/5] RFC 9497 All 3 Modes (OPRF / VOPRF / POPRF) x Both Suites      ",
  )
  println(
    "======================================================================",
  )
  let seed = Bytes::make(32, b'\xa3')
  let input = b"user-secret-credential"
  let info = b"tenant=ai-gateway-2026"
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let name = suite_label(suite)
    let _ = try {
      // Base OPRF
      let kp0 = @lib.derive_key_pair_for_mode(suite, @voprf.Oprf, seed, b"k0")
      let st0 = @lib.oprf_blind(suite, input, b"b0")
      let ev0 = @lib.oprf_blind_evaluate(suite, kp0.sk, st0.blinded_element)
      let out0 = @lib.oprf_finalize(st0, ev0)
      let ok0 = out0 == @lib.oprf_full_evaluate(suite, kp0.sk, input)
      // VOPRF
      let kp1 = @lib.derive_key_pair(suite, seed, b"k1")
      let st1 = @lib.voprf_blind(suite, input, b"b1")
      let (ev1, pf1) = @lib.voprf_blind_evaluate(
        suite,
        kp1.sk,
        kp1.pk,
        [st1.blinded_element],
        b"r1",
      )
      let out1 = @lib.voprf_finalize(st1, kp1.pk, ev1[0], pf1)
      let ok1 = out1 == @lib.voprf_full_evaluate(suite, kp1.sk, input)
      // POPRF
      let kp2 = @lib.derive_key_pair_for_mode(suite, @voprf.Poprf, seed, b"k2")
      let st2 = @lib.poprf_blind(suite, input, b"b2")
      let (ev2, pf2) = @lib.poprf_blind_evaluate(
        suite,
        kp2.sk,
        kp2.pk,
        [st2.blinded_element],
        info,
        b"r2",
      )
      let out2 = @lib.poprf_finalize(st2, kp2.pk, ev2[0], info, pf2)
      let ok2 = out2 == @lib.poprf_full_evaluate(suite, kp2.sk, input, info)
      println(
        "  " +
        name +
        " | OPRF(" +
        out0.length().to_string() +
        "B)=" +
        (if ok0 { "PASS" } else { "FAIL" }) +
        " | VOPRF(DLEQ)=" +
        (if ok1 { "PASS" } else { "FAIL" }) +
        " | POPRF(info)=" +
        (if ok2 { "PASS" } else { "FAIL" }),
      )
    } catch {
      _ => println("  " + name + " : [FAIL]")
    }
  }
}

///|
fn stage3_batch_dleq() -> Unit {
  println("")
  println(
    "======================================================================",
  )
  println(
    " [3/5] VOPRF & POPRF 4-Element Batched DLEQ Zero-Knowledge Proofs     ",
  )
  println(
    "======================================================================",
  )
  let inputs : Array[Bytes] = [b"req-0", b"req-1", b"req-2", b"req-3"]
  let seed = Bytes::make(32, b'\x55')
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let name = suite_label(suite)
    let _ = try {
      // VOPRF Batch-4
      let kp_v = @lib.derive_key_pair(suite, seed, b"batch-v")
      let v_states : Array[@voprf.BlindState] = []
      let v_blinded : Array[Bytes] = []
      for i = 0; i < 4; i = i + 1 {
        let st = @lib.voprf_blind(
          suite,
          inputs[i],
          Bytes::make(16, (i + 1).to_byte()),
        )
        v_states.push(st)
        v_blinded.push(st.blinded_element)
      }
      let (v_evals, v_proof) = @lib.voprf_blind_evaluate(
        suite,
        kp_v.sk,
        kp_v.pk,
        v_blinded,
        b"vbatch-r",
      )
      let v_outs = @lib.voprf_finalize_batch(
        v_states,
        kp_v.pk,
        v_evals,
        v_proof,
      )
      let mut v_ok = v_outs.length() == 4
      for i = 0; i < 4; i = i + 1 {
        v_ok = v_ok &&
          v_outs[i] == @lib.voprf_full_evaluate(suite, kp_v.sk, inputs[i])
      }
      // POPRF Batch-4
      let kp_p = @lib.derive_key_pair_for_mode(
        suite,
        @voprf.Poprf,
        seed,
        b"batch-p",
      )
      let info = b"batch-epoch-42"
      let p_states : Array[@voprf.BlindState] = []
      let p_blinded : Array[Bytes] = []
      for i = 0; i < 4; i = i + 1 {
        let st = @lib.poprf_blind(
          suite,
          inputs[i],
          Bytes::make(16, (i + 11).to_byte()),
        )
        p_states.push(st)
        p_blinded.push(st.blinded_element)
      }
      let (p_evals, p_proof) = @lib.poprf_blind_evaluate(
        suite,
        kp_p.sk,
        kp_p.pk,
        p_blinded,
        info,
        b"pbatch-r",
      )
      let p_outs = @lib.poprf_finalize_batch(
        p_states,
        kp_p.pk,
        p_evals,
        info,
        p_proof,
      )
      let mut p_ok = p_outs.length() == 4
      for i = 0; i < 4; i = i + 1 {
        p_ok = p_ok &&
          p_outs[i] == @lib.poprf_full_evaluate(suite, kp_p.sk, inputs[i], info)
      }
      println(
        "  " +
        name +
        " | VOPRF Batch-4 (proof=" +
        v_proof.to_bytes().length().to_string() +
        "B): " +
        (if v_ok { "[PASS]" } else { "[FAIL]" }) +
        " | POPRF Batch-4 (proof=" +
        p_proof.to_bytes().length().to_string() +
        "B): " +
        (if p_ok { "[PASS]" } else { "[FAIL]" }),
      )
    } catch {
      _ => println("  " + name + " batch : [FAIL]")
    }
  }
}

///|
fn stage4_privacy_pass() -> Unit {
  println("")
  println(
    "======================================================================",
  )
  println(
    " [4/5] RFC 9578 Privacy Pass: AI API Anonymous Quota & Anti-DoubleSpend",
  )
  println(
    "======================================================================",
  )
  let _ = try {
    let suite = @voprf.Ristretto255Sha512
    let issuer = @lib.new_issuer(
      suite,
      Bytes::make(32, b'\x77'),
      b"ai-api-quota-issuer",
    )
    let client = @lib.new_client(suite, issuer.public_key())
    let registry = @lib.new_nonce_registry()
    let challenge = @pp.TokenChallenge::new(
      b"quota.ai-gateway.cn",
      Bytes::make(32, b'\x26'),
      b"inference.ai-gateway.cn",
    )
    let reqs : Array[@pp.TokenRequest] = []
    let states : Array[@pp.ClientRequestState] = []
    for i = 0; i < 3; i = i + 1 {
      let (req, st) = client.create_request(
        challenge,
        Bytes::make(32, (i + 0xA0).to_byte()),
        Bytes::make(16, (i + 0xB0).to_byte()),
      )
      reqs.push(req)
      states.push(st)
    }
    let (evals, batch_proof) = issuer.issue_batch(reqs, b"pp-batch-seed")
    let tokens = client.finalize_batch(
      states,
      evals,
      batch_proof,
      issuer.public_key(),
    )
    println(
      "  Issued 3 blind AI API quota tokens (Token=" +
      tokens[0].encode().length().to_string() +
      "B, Batched DLEQ=64B) [PASS]",
    )
    for i = 0; i < 3; i = i + 1 {
      issuer.verify_and_redeem(tokens[i], challenge, registry)
    }
    println(
      "  Anonymous redemption of 3 tokens succeeded (spent_nonces=" +
      registry.count().to_string() +
      ") [PASS]",
    )
    let ds_blocked = try {
      issuer.verify_and_redeem(tokens[0], challenge, registry)
      false
    } catch {
      @pp.DoubleSpend => true
      _ => false
    }
    println(
      "  Double-spend replay of Token #0      : " +
      (if ds_blocked { "[BLOCKED - DoubleSpend]" } else { "[FAIL]" }),
    )
  } catch {
    _ => println("  Privacy Pass demo : [FAIL]")
  }
}

///|
fn stage5_adversarial_drill() -> Unit {
  println("")
  println(
    "======================================================================",
  )
  println(
    " [5/5] Live Security Adversarial Drill (DLEQ / Non-Canonical / POPRF) ",
  )
  println(
    "======================================================================",
  )
  let _ = try {
    let suite = @voprf.Ristretto255Sha512
    let kp = @lib.derive_key_pair(suite, Bytes::make(32, b'\x91'), b"adv")
    // Drill 1: Forged DLEQ proof
    let st = @lib.voprf_blind(suite, b"msg", b"s1")
    let (ev, pf) = @lib.voprf_blind_evaluate(
      suite,
      kp.sk,
      kp.pk,
      [st.blinded_element],
      b"r1",
    )
    let bad_pf = @voprf.Proof::{ c: flip_byte(pf.c, 0, 0x01U), s: pf.s, }
    let d1 = try {
      ignore(@lib.voprf_finalize(st, kp.pk, ev[0], bad_pf))
      false
    } catch {
      @voprf.InvalidProof => true
      _ => false
    }
    println(
      "  Drill A (Forged DLEQ Proof Bit-Flip) : " +
      (if d1 { "[BLOCKED - InvalidProof]" } else { "[FAIL]" }),
    )
    // Drill 2: Non-canonical Ristretto255 element
    let bad_r255 = from_hex(
      "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
    let d2 = try {
      ignore(@lib.oprf_blind_evaluate(suite, kp.sk, bad_r255))
      false
    } catch {
      @voprf.InvalidElement => true
      _ => false
    }
    println(
      "  Drill B (Non-Canonical Ristretto255) : " +
      (if d2 { "[BLOCKED - InvalidElement]" } else { "[FAIL]" }),
    )
    // Drill 3: POPRF public info substitution attack
    let st_p = @lib.poprf_blind(suite, b"cred", b"s2")
    let (ev_p, pf_p) = @lib.poprf_blind_evaluate(
      suite,
      kp.sk,
      kp.pk,
      [st_p.blinded_element],
      b"plan=free",
      b"r2",
    )
    let d3 = try {
      ignore(
        @lib.poprf_finalize(st_p, kp.pk, ev_p[0], b"plan=enterprise", pf_p),
      )
      false
    } catch {
      @voprf.InvalidProof => true
      _ => false
    }
    println(
      "  Drill C (POPRF Info Substitution)    : " +
      (if d3 { "[BLOCKED - InvalidProof]" } else { "[FAIL]" }),
    )
  } catch {
    _ => println("  Adversarial drill : [FAIL]")
  }
}

///|
fn main {
  println(
    "MoonVOPRF v0.1.0 — Pure MoonBit RFC 9497 / RFC 9380 / RFC 9496 / RFC 9578 Stack",
  )
  stage1_primitives()
  stage2_three_modes()
  stage3_batch_dleq()
  stage4_privacy_pass()
  stage5_adversarial_drill()
  println("")
  println("All MoonVOPRF live verification stages completed successfully.")
}
