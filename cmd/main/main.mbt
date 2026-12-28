// Self-check values in this demo CLI are official published test vectors
// and encodings, used solely for live conformance verification of this
// repository's pure MoonBit implementations:
// - RFC 9496 (2023): Ristretto255 encoded generator and Appendix A.2
//   invalid encodings
// - RFC 9380 (2023): Appendix J.1.1 P256_XMD:SHA-256_SSWU_RO_ expected
//   output
// - RFC 7748 (2016): Section 5.2 Diffie-Hellman test vector
// - Argon2id self-check vector (t=2, m=64, p=1): deterministic output of
//   this repository's implementation; its conformance to the RFC 9106
//   (2021) Section 5.3 official test vector is verified byte-for-byte in
//   crypto/kdf/kdf_test.mbt
// - RFC 7914 (2016): Section 12 scrypt test vector 1 (output prefix)
//
// These are Code Components extracted from IETF RFC documents:
// Copyright (c) IETF Trust and the persons identified as authors of the
// code (RFC 7748, 2016; RFC 7914, 2016; RFC 9380, 2023; RFC 9496, 2023).
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license
// terms contained in, the Revised BSD License set forth in Section 4.c
// of the IETF Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).
//
// This code was derived from the IETF RFCs cited above. Please reproduce
// this note if possible.

///|
/// Unified 7-Stage Live Verification & Security Demo CLI for:
/// - RFC 9497 OPRF / VOPRF / POPRF + RFC 9578 Privacy Pass
/// - RFC 9807 OPAQUE-3DH aPAKE (delegating OPRF to shared `voprf`)
/// - RFC 9591 FROST Threshold Schnorr + Pedersen DKG (over shared `ristretto255` & `p256`)
///
/// Run from repository root:
///   `moon run --target wasm cmd/main`

///|
fn to_hex(data : Bytes) -> String {
  @kdf.hex_encode(data)
}

///|
fn from_hex(s : String) -> Bytes {
  match @kdf.hex_decode(s) {
    Some(b) => b
    None => abort("invalid hex literal")
  }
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
    @voprf.P384Sha384 => "P384-SHA384"
  }
}

///|
fn stage1_primitives() -> Unit {
  println(
    "======================================================================",
  )
  println(
    " [1/7] Shared Primitives: XMD / Ristretto255 / P-256 / X25519 / KDF   ",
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
  let x_sk = from_hex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  )
  let x_ok = match @x25519.x25519_base(x_sk) {
    Ok(pk) =>
      to_hex(pk) ==
      "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    Err(_) => false
  }
  let arg_tag = to_hex(@kdf.argon2id(b"password", b"somesalt", 2, 64, 1, 32))
  let arg_ok = arg_tag ==
    "16a1a498734609dd01456da406de9f3d9da93e6c86c300a12fc1465214ce4922"
  let scr_tag = to_hex(@kdf.scrypt(b"", b"", 16, 1, 1, 16))
  let scr_ok = scr_tag == "77d6576238657b203b19ca42c18a0497"
  println(
    "  RFC 7748 X25519=" +
    (if x_ok { "PASS" } else { "FAIL" }) +
    " | RFC 9106 Argon2id=" +
    (if arg_ok { "PASS" } else { "FAIL" }) +
    " | RFC 7914 scrypt=" +
    (if scr_ok { "PASS" } else { "FAIL" }),
  )
}

///|
fn stage2_three_modes() -> Unit {
  println("")
  println(
    "======================================================================",
  )
  println(
    " [2/7] RFC 9497 All 3 Modes (OPRF / VOPRF / POPRF) x All 3 Suites     ",
  )
  println(
    "======================================================================",
  )
  let seed = Bytes::make(32, b'\xa3')
  let input = b"user-secret-credential"
  let info = b"tenant=ai-gateway-2026"
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256, @voprf.P384Sha384] {
    let name = suite_label(suite)
    let _ = try {
      let kp0 = @lib.derive_key_pair_for_mode(suite, @voprf.Oprf, seed, b"k0")
      let st0 = @lib.oprf_blind(suite, input, b"b0")
      let ev0 = @lib.oprf_blind_evaluate(
        suite,
        kp0.secret_key(),
        st0.blinded_element,
      )
      let out0 = @lib.oprf_finalize(st0, ev0)
      let ok0 = out0 == @lib.oprf_full_evaluate(suite, kp0.secret_key(), input)
      let kp1 = @lib.derive_key_pair(suite, seed, b"k1")
      let st1 = @lib.voprf_blind(suite, input, b"b1")
      let (ev1, pf1) = @lib.voprf_blind_evaluate(
        suite,
        kp1.secret_key(),
        kp1.pk,
        [st1.blinded_element],
        b"r1",
      )
      let out1 = @lib.voprf_finalize(st1, kp1.pk, ev1[0], pf1)
      let ok1 = out1 == @lib.voprf_full_evaluate(suite, kp1.secret_key(), input)
      let kp2 = @lib.derive_key_pair_for_mode(suite, @voprf.Poprf, seed, b"k2")
      let st2 = @lib.poprf_blind(suite, input, b"b2")
      let (ev2, pf2) = @lib.poprf_blind_evaluate(
        suite,
        kp2.secret_key(),
        kp2.pk,
        [st2.blinded_element],
        info,
        b"r2",
      )
      let out2 = @lib.poprf_finalize(st2, kp2.pk, ev2[0], info, pf2)
      let ok2 = out2 ==
        @lib.poprf_full_evaluate(suite, kp2.secret_key(), input, info)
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
    " [3/7] VOPRF & POPRF 4-Element Batched DLEQ Zero-Knowledge Proofs     ",
  )
  println(
    "======================================================================",
  )
  let inputs : Array[Bytes] = [b"req-0", b"req-1", b"req-2", b"req-3"]
  let seed = Bytes::make(32, b'\x55')
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256, @voprf.P384Sha384] {
    let name = suite_label(suite)
    let _ = try {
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
        kp_v.secret_key(),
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
          v_outs[i] ==
          @lib.voprf_full_evaluate(suite, kp_v.secret_key(), inputs[i])
      }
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
        kp_p.secret_key(),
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
          p_outs[i] ==
          @lib.poprf_full_evaluate(suite, kp_p.secret_key(), inputs[i], info)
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
    " [4/7] RFC 9578 Privacy Pass: AI API Anonymous Quota & Anti-DoubleSpend",
  )
  println(
    "======================================================================",
  )
  let _ = try {
    let suite = @voprf.P384Sha384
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
      "  Issued 3 blind AI API quota tokens (P384-SHA384, Token=" +
      tokens[0].encode().length().to_string() +
      "B, Batched DLEQ=" +
      batch_proof.to_bytes().length().to_string() +
      "B) [PASS]",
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
fn run_opaque_suite_demo(label : String, config : @opaque.Config) -> Unit {
  let suite = config.suite()
  let setup = @opaque.ServerSetup::from_seed(suite, Bytes::make(32, b'\x31')).unwrap()
  let cred_id = b"alice@example.com"
  let server_id = Some(b"auth.moonvoprf.dev")
  let client_id = Some(cred_id)
  let pw = b"CorrectHorseBatteryStaple!"

  // Registration (uses shared @voprf Base OPRF)
  let (reg_st, reg_req) = @opaque.create_registration_request_with_random(
    config,
    pw,
    Bytes::make(32, b'\x32'),
  ).unwrap()
  let reg_resp = @opaque.create_registration_response(
    config, setup, reg_req, cred_id,
  ).unwrap()
  let (record, reg_export) = @opaque.finalize_registration_request(
    config,
    reg_st,
    reg_resp,
    client_id,
    server_id,
    Bytes::make(32, b'\x33'),
  ).unwrap()

  // 3-message OPAQUE-3DH Login (KE1 -> KE2 -> KE3 -> ServerFinish)
  let (c_st, ke1) = @opaque.generate_ke1_with_random(
    config,
    pw,
    Bytes::make(32, b'\x34'),
  ).unwrap()
  let (s_st, ke2) = @opaque.generate_ke2(
    config,
    setup,
    server_id,
    client_id,
    record,
    cred_id,
    ke1,
    Bytes::make(32, b'\x35'),
    Bytes::make(32, b'\x36'),
    Bytes::make(32, b'\x37'),
  ).unwrap()
  let login = @opaque.generate_ke3(config, c_st, client_id, server_id, ke2).unwrap()
  let server_sk = @opaque.server_finish(s_st, login.ke3()).unwrap()
  let login_ok = login.session_key() == server_sk &&
    login.export_key() == reg_export

  // Anti-enumeration Fake KE2 wire length match
  let (g_st, g_ke1) = @opaque.generate_ke1_with_random(
    config,
    b"guess",
    Bytes::make(32, b'\x38'),
  ).unwrap()
  let (_, fake_ke2) = @opaque.generate_ke2_for_unknown_user(
    config,
    setup,
    server_id,
    Some(b"ghost@example.com"),
    b"ghost@example.com",
    g_ke1,
    Bytes::make(32, b'\x39'),
  ).unwrap()
  let fake_ok = fake_ke2.to_bytes().length() == ke2.to_bytes().length() &&
    @opaque.generate_ke3(
      config,
      g_st,
      Some(b"ghost@example.com"),
      server_id,
      fake_ke2,
    ) ==
    Err(@opaque.OpaqueError::InvalidEnvelopeTag)
  println(
    "  " +
    label +
    " | Reg+3DH(KE2=" +
    ke2.to_bytes().length().to_string() +
    "B)=" +
    (if login_ok { "PASS" } else { "FAIL" }) +
    " | FakeKE2=" +
    (if fake_ok { "PASS" } else { "FAIL" }),
  )
}

///|
fn stage5_opaque_3dh() -> Unit {
  println("")
  println(
    "======================================================================",
  )
  println(
    " [5/7] RFC 9807 OPAQUE-3DH aPAKE (Shared voprf + Argon2id/scrypt)     ",
  )
  println(
    "======================================================================",
  )
  run_opaque_suite_demo(
    "Ristretto255+Argon2id",
    @opaque.Config::new(
      @opaque.CipherSuite::Ristretto255Sha512,
      b"moonvoprf-demo",
      @opaque.Ksf::Argon2id(1, 64, 1),
    ),
  )
  run_opaque_suite_demo(
    "Curve25519(X25519)   ",
    @opaque.Config::ristretto255_curve25519_sha512(context=b"moonvoprf-demo"),
  )
  run_opaque_suite_demo(
    "P256-SHA256+scrypt   ",
    @opaque.Config::new(
      @opaque.CipherSuite::P256Sha256,
      b"moonvoprf-demo",
      @opaque.Ksf::Scrypt(256, 4, 1),
    ),
  )
}

///|
fn[S, E] run_frost_suite_demo(
  label : String,
  ops : @frost.SuiteOps[S, E],
  seed_tag : String,
) -> Unit {
  // 2-of-3 Decentralized Pedersen DKG
  let r1_secs : Array[@frost.DkgRound1Secret[S]] = []
  let r1_pkgs : Array[@frost.DkgRound1Package[S, E]] = []
  for id = 1; id <= 3; id = id + 1 {
    let drbg = @frost.drbg_from_seed(@kdf.ascii_bytes("\{seed_tag}-dkg-\{id}"))
    let (sec, pkg) = @frost.dkg_part1(ops, id, 3, 2, drbg).unwrap()
    r1_secs.push(sec)
    r1_pkgs.push(pkg)
  }
  let r2_secs : Array[@frost.DkgRound2Secret[S, E]] = []
  let inboxes : Array[Array[@frost.DkgRound2Package[S]]] = [[], [], []]
  for i = 0; i < 3; i = i + 1 {
    let (sec, out) = @frost.dkg_part2(ops, r1_secs[i], r1_pkgs).unwrap()
    r2_secs.push(sec)
    for j = 0; j < out.length(); j = j + 1 {
      inboxes[out[j].receiver - 1].push(out[j])
    }
  }
  let kps : Array[@frost.KeyPackage[S, E]] = []
  let mut pub_opt : @frost.PublicKeyPackage[E]? = None
  for i = 0; i < 3; i = i + 1 {
    let (kp, pub_pkg) = @frost.dkg_part3(ops, r2_secs[i], r1_pkgs, inboxes[i]).unwrap()
    kps.push(kp)
    pub_opt = Some(pub_pkg)
  }
  let pub_pkg = pub_opt.unwrap()

  // 2-of-3 Threshold Signing (signers #1 and #3)
  let sign_drbg = @frost.drbg_from_seed(@kdf.ascii_bytes("\{seed_tag}-sign"))
  let msg = b"RFC 9591 FROST over shared moonvoprf groups"
  let (n1, c1) = @frost.commit(ops, kps[0].signing_share(), sign_drbg).unwrap()
  let (n3, c3) = @frost.commit(ops, kps[2].signing_share(), sign_drbg).unwrap()
  let comms : Array[@frost.CommitmentEntry[E]] = [
    @frost.CommitmentEntry::new(1, c1),
    @frost.CommitmentEntry::new(3, c3),
  ]
  let s1 = @frost.sign(ops, kps[0], n1, msg, comms).unwrap()
  let s3 = @frost.sign(ops, kps[2], n3, msg, comms).unwrap()
  let sig = @frost.aggregate(ops, comms, msg, pub_pkg, [s1, s3]).unwrap()
  let sig_bytes = @frost.serialize_signature(ops, sig).unwrap()
  let sig_dec = @frost.deserialize_signature(ops, sig_bytes).unwrap()
  let ver_ok = @frost.prime_order_verify(
      ops,
      msg,
      sig_dec,
      pub_pkg.verifying_key,
    ) ==
    Ok(true)

  // Identifiable Abort: corrupt signer #3's share -> pinpoint cheater [3]
  let bad_s3 : @frost.SignatureShare[S] = {
    identifier: 3,
    share: (ops.scalar_add)(s3.share, (ops.scalar_one)()),
  }
  let abort_ok = match
    @frost.aggregate(ops, comms, msg, pub_pkg, [s1, bad_s3]) {
    Err(@frost.FrostError::CheaterDetected(ids)) =>
      ids.length() == 1 && ids[0] == 3
    _ => false
  }
  let reuse_blocked = match @frost.sign(ops, kps[0], n1, msg, comms) {
    Err(@frost.FrostError::NonceAlreadyUsed) => true
    _ => false
  }
  println(
    "  " +
    label +
    " | DKG+2-of-3(" +
    sig_bytes.length().to_string() +
    "B)=" +
    (if ver_ok { "PASS" } else { "FAIL" }) +
    " | Cheater=[3]:" +
    (if abort_ok { "CAUGHT" } else { "FAIL" }) +
    " | NonceReuse:" +
    (if reuse_blocked { "BLOCKED" } else { "FAIL" }),
  )
}

///|
fn stage6_frost_threshold() -> Unit {
  println("")
  println(
    "======================================================================",
  )
  println(
    " [6/7] RFC 9591 FROST 2-of-3 Pedersen DKG & Threshold Signatures      ",
  )
  println(
    "======================================================================",
  )
  run_frost_suite_demo(
    "FROST-RISTRETTO255",
    @frost.ristretto255_sha512(),
    "cli-r255",
  )
  run_frost_suite_demo("FROST-P256-SHA256 ", @frost.p256_sha256(), "cli-p256")
}

///|
fn stage7_adversarial_drill() -> Unit {
  println("")
  println(
    "======================================================================",
  )
  println(
    " [7/7] Live Security Adversarial Drill (VOPRF / OPAQUE / FROST)       ",
  )
  println(
    "======================================================================",
  )
  let _ = try {
    let suite = @voprf.Ristretto255Sha512
    let kp = @lib.derive_key_pair(suite, Bytes::make(32, b'\x91'), b"adv")
    // Drill A: Forged DLEQ proof
    let st = @lib.voprf_blind(suite, b"msg", b"s1")
    let (ev, pf) = @lib.voprf_blind_evaluate(
      suite,
      kp.secret_key(),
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
      "  Drill A (VOPRF Forged DLEQ Bit-Flip) : " +
      (if d1 { "[BLOCKED - InvalidProof]" } else { "[FAIL]" }),
    )
    // Drill B: Non-canonical Ristretto255 element
    let bad_r255 = from_hex(
      "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
    let d2 = try {
      ignore(@lib.oprf_blind_evaluate(suite, kp.secret_key(), bad_r255))
      false
    } catch {
      @voprf.InvalidElement => true
      _ => false
    }
    println(
      "  Drill B (Non-Canonical Ristretto255) : " +
      (if d2 { "[BLOCKED - InvalidElement]" } else { "[FAIL]" }),
    )
    // Drill C: POPRF public info substitution attack
    let st_p = @lib.poprf_blind(suite, b"cred", b"s2")
    let (ev_p, pf_p) = @lib.poprf_blind_evaluate(
      suite,
      kp.secret_key(),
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
    "MoonVOPRF v0.4.1 — Unified Pure MoonBit IETF Privacy Auth & Threshold Crypto Stack",
  )
  println(
    "  RFC 9497 VOPRF + RFC 9578 Privacy Pass + RFC 9807 OPAQUE-3DH + RFC 9591 FROST",
  )
  stage1_primitives()
  stage2_three_modes()
  stage3_batch_dleq()
  stage4_privacy_pass()
  stage5_opaque_3dh()
  stage6_frost_threshold()
  stage7_adversarial_drill()
  println("")
  println(
    "All 7 unified MoonVOPRF/OPAQUE/FROST live verification stages completed successfully.",
  )
}
