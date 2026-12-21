// The P-256 sample private key used for the interop self-test below is
// taken verbatim from IETF RFC 6979, Appendix A.2.5 ("sample" P-256 key,
// August 2013):
// Copyright (c) 2013 IETF Trust and the persons identified as the document
// authors. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license
// terms contained in, the Revised BSD License set forth in Section 4.c
// of the IETF Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).
//
// This file incorporates data extracted from IETF RFC 6979. Please
// reproduce this note if possible.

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
fn hex_nibble(c : Int32) -> Int32 {
  if c >= 0x30 && c <= 0x39 {
    c - 0x30
  } else if c >= 0x61 && c <= 0x66 {
    c - 0x61 + 10
  } else if c >= 0x41 && c <= 0x46 {
    c - 0x41 + 10
  } else {
    abort("invalid hex char")
  }
}

///|
fn from_hex(s : String) -> Bytes {
  if s.length() % 2 != 0 {
    abort("odd hex string length")
  }
  let n = s.length() / 2
  let out = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    let hi = hex_nibble(s[i * 2].to_int())
    let lo = hex_nibble(s[i * 2 + 1].to_int())
    out[i] = ((hi << 4) | lo).to_byte()
  }
  Bytes::from_array(out)
}

///|
fn require_args(args : Array[String], expected : Int32, usage : String) -> Unit {
  if args.length() < expected {
    abort("insufficient CLI arguments: expected \{expected}, usage: \{usage}")
  }
}

///|
fn emit(key : String, val : Bytes) -> Unit {
  println("\{key}=\{to_hex(val)}")
}

///|
fn parse_voprf_suite(name : String) -> @voprf.CipherSuite {
  match name {
    "ristretto255" | "ristretto255-SHA512" =>
      @voprf.CipherSuite::Ristretto255Sha512
    "p256" | "P256-SHA256" => @voprf.CipherSuite::P256Sha256
    "p384" | "P384-SHA384" => @voprf.CipherSuite::P384Sha384
    _ => abort("unknown voprf suite: \{name}")
  }
}

///|
fn parse_voprf_mode(name : String) -> @voprf.Mode {
  match name {
    "oprf" | "base" => @voprf.Mode::Oprf
    "voprf" | "verifiable" => @voprf.Mode::Voprf
    "poprf" | "partial" => @voprf.Mode::Poprf
    _ => abort("unknown voprf mode: \{name}")
  }
}

///|
fn from_hex_opt(s : String) -> Bytes {
  if s == "-" || s.length() == 0 {
    b""
  } else {
    from_hex(s)
  }
}

///|
fn[S, E] run_frost_sign_cmd(
  ops : @frost.SuiteOps[S, E],
  msg : Bytes,
  seed : Bytes,
) -> Unit {
  let drbg = @frost.drbg_from_seed(seed)
  let r1_secs : Array[@frost.DkgRound1Secret[S]] = []
  let r1_pkgs : Array[@frost.DkgRound1Package[S, E]] = []
  for id = 1; id <= 3; id = id + 1 {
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
  let (n1, c1) = @frost.commit(ops, kps[0].signing_share, drbg).unwrap()
  let (n2, c2) = @frost.commit(ops, kps[1].signing_share, drbg).unwrap()
  let comms : Array[@frost.CommitmentEntry[E]] = [
    @frost.CommitmentEntry::new(1, c1),
    @frost.CommitmentEntry::new(2, c2),
  ]
  let s1 = @frost.sign(ops, kps[0], n1, msg, comms).unwrap()
  let s2 = @frost.sign(ops, kps[1], n2, msg, comms).unwrap()
  let sig = @frost.aggregate(ops, comms, msg, pub_pkg, [s1, s2]).unwrap()
  let ok = @frost.prime_order_verify(ops, msg, sig, pub_pkg.verifying_key).unwrap()
  if !ok {
    abort("moonvoprf frost self-verify failed")
  }
  let pk_bytes = (ops.serialize_element)(pub_pkg.verifying_key).unwrap()
  let sig_bytes = @frost.serialize_signature(ops, sig).unwrap()
  emit("GROUP_PK", pk_bytes)
  emit("SIGNATURE", sig_bytes)
}

///|
fn[S, E] run_frost_verify_cmd(
  ops : @frost.SuiteOps[S, E],
  pk_bytes : Bytes,
  sig_bytes : Bytes,
  msg : Bytes,
) -> Unit {
  let ok = match (ops.deserialize_element)(pk_bytes) {
    Err(_) => false
    Ok(pk) =>
      match @frost.deserialize_signature(ops, sig_bytes) {
        Err(_) => false
        Ok(sig) =>
          match @frost.prime_order_verify(ops, msg, sig, pk) {
            Ok(v) => v
            Err(_) => false
          }
      }
  }
  if ok {
    println("VERIFIED=true")
  } else {
    println("VERIFIED=false")
  }
}

///|
fn run_openssl_default() -> Unit {
  // 1. SHA-256, SHA-384 & SHA-512
  let hash_msg = b"MoonVOPRF <-> OpenSSL 3.5.6 bidirectional SHA-256/SHA-384/SHA-512 & P-256/P-384 interop!"
  emit("HASH_MSG", hash_msg)
  emit("SHA256_DIGEST", @sha2.sha256(hash_msg))
  emit("SHA384_DIGEST", @sha2.sha384(hash_msg))
  emit("SHA512_DIGEST", @sha2.sha512(hash_msg))

  // 2. RFC 9380 expand_message_xmd (SHA-256 -> 96B, SHA-384 -> 144B, SHA-512 -> 64B)
  let xmd_dst = b"OPRFV1-\x01-P256-SHA256-INTEROP-DST"
  emit("XMD_DST", xmd_dst)
  emit(
    "XMD_SHA256_96",
    try! @sha2.expand_message_xmd_sha256(hash_msg, xmd_dst, 96),
  )
  emit(
    "XMD_SHA384_144",
    try! @sha2.expand_message_xmd_sha384(hash_msg, xmd_dst, 144),
  )
  emit(
    "XMD_SHA512_64",
    try! @sha2.expand_message_xmd_sha512(hash_msg, xmd_dst, 64),
  )

  // 3. NIST P-256 key derivation (d * G) & scalar multiplication (d1 * (d2 * G))
  let priv1_bytes = from_hex(
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
  )
  let priv2_bytes = from_hex(
    "519b423d715f8b581f4fa8ee59f4771a5b44c8130b4e3eacca54a56dda72b464",
  )
  let d1 = try! @p256.Scalar::from_bytes_canonical(priv1_bytes)
  let d2 = try! @p256.Scalar::from_bytes_canonical(priv2_bytes)
  let pub1 = @p256.Point::mul_base(d1)
  let pub2 = @p256.Point::mul_base(d2)
  let shared = pub2.mul(d1)

  emit("P256_PRIV1", priv1_bytes)
  emit("P256_PUB1_COMP", try! pub1.encode_compressed())
  emit("P256_PRIV2", priv2_bytes)
  emit("P256_PUB2_COMP", try! pub2.encode_compressed())
  emit("P256_SHARED_COMP", try! shared.encode_compressed())

  // 4. NIST P-384 key derivation (d * G) & scalar multiplication (d1 * (d2 * G))
  let p384_priv1_bytes = from_hex(
    "112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff01",
  )
  let p384_priv2_bytes = from_hex(
    "2233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0022",
  )
  let p384_d1 = try! @p384.Scalar::from_bytes_canonical(p384_priv1_bytes)
  let p384_d2 = try! @p384.Scalar::from_bytes_canonical(p384_priv2_bytes)
  let p384_pub1 = @p384.Point::mul_base(p384_d1)
  let p384_pub2 = @p384.Point::mul_base(p384_d2)
  let p384_shared = p384_pub2.mul(p384_d1)

  emit("P384_PRIV1", p384_priv1_bytes)
  emit("P384_PUB1_COMP", try! p384_pub1.encode_compressed())
  emit("P384_PRIV2", p384_priv2_bytes)
  emit("P384_PUB2_COMP", try! p384_pub2.encode_compressed())
  emit("P384_SHARED_COMP", try! p384_shared.encode_compressed())
}

///|
/// Unified bidirectional cross-language interop CLI for OpenSSL, Go Cloudflare
/// CIRCL (RFC 9497 OPRF/VOPRF/POPRF + RFC 9578 Privacy Pass P-384), and Rust
/// ZcashFoundation FROST (RFC 9591 Ristretto255 & P-256).
///
/// With no CLI arguments, emits the deterministic OpenSSL 3.5.6 vector set.
fn main {
  let args = @env.args()
  if args.length() <= 1 {
    run_openssl_default()
    return
  }
  let cmd = args[1]
  match cmd {
    "voprf-keypair" => {
      require_args(
        args, 6, "voprf-keypair <suite> <mode> <seed_hex> <info_hex>",
      )
      let suite = parse_voprf_suite(args[2])
      let mode = parse_voprf_mode(args[3])
      let seed = from_hex(args[4])
      let info = from_hex_opt(args[5])
      let kp = try! @voprf.derive_key_pair_for_mode(suite, mode, seed, info)
      emit("SK", kp.sk)
      emit("PK", kp.pk)
    }
    "voprf-blind" => {
      require_args(args, 6, "voprf-blind <suite> <mode> <input_hex> <seed_hex>")
      let suite = parse_voprf_suite(args[2])
      let mode = parse_voprf_mode(args[3])
      let input = from_hex_opt(args[4])
      let seed = from_hex(args[5])
      let st = match mode {
        @voprf.Mode::Oprf => try! @voprf.oprf_blind(suite, input, seed)
        @voprf.Mode::Voprf => try! @voprf.voprf_blind(suite, input, seed)
        @voprf.Mode::Poprf => try! @voprf.poprf_blind(suite, input, seed)
      }
      emit("BLIND", st.blind)
      emit("BLINDED", st.blinded_element)
    }
    "voprf-eval" => {
      require_args(
        args, 9, "voprf-eval <suite> <mode> <sk_hex> <pk_hex> <blinded_hex> <info_hex> <proof_seed_hex>",
      )
      let suite = parse_voprf_suite(args[2])
      let mode = parse_voprf_mode(args[3])
      let sk = from_hex(args[4])
      let pk = from_hex(args[5])
      let blinded = from_hex(args[6])
      let info = from_hex_opt(args[7])
      let proof_seed = from_hex_opt(args[8])
      match mode {
        @voprf.Mode::Oprf => {
          let ev = try! @voprf.oprf_blind_evaluate(suite, sk, blinded)
          emit("EVALUATED", ev)
          println("PROOF=")
        }
        @voprf.Mode::Voprf => {
          let (evs, proof) = try! @voprf.voprf_blind_evaluate(
            suite,
            sk,
            pk,
            [blinded],
            proof_seed,
          )
          emit("EVALUATED", evs[0])
          emit("PROOF", proof.to_bytes())
        }
        @voprf.Mode::Poprf => {
          let (evs, proof) = try! @voprf.poprf_blind_evaluate(
            suite,
            sk,
            pk,
            [blinded],
            info,
            proof_seed,
          )
          emit("EVALUATED", evs[0])
          emit("PROOF", proof.to_bytes())
        }
      }
    }
    "voprf-finalize" => {
      require_args(
        args, 11, "voprf-finalize <suite> <mode> <input_hex> <blind_hex> <blinded_hex> <pk_hex> <evaluated_hex> <info_hex> <proof_hex>",
      )
      let suite = parse_voprf_suite(args[2])
      let mode = parse_voprf_mode(args[3])
      let input = from_hex_opt(args[4])
      let blind = from_hex(args[5])
      let blinded = from_hex(args[6])
      let pk = from_hex(args[7])
      let evaluated = from_hex(args[8])
      let info = from_hex_opt(args[9])
      let proof_bytes = from_hex_opt(args[10])
      let st : @voprf.BlindState = {
        suite,
        mode,
        blind,
        input,
        blinded_element: blinded,
      }
      let res : Result[Bytes, @voprf.VoprfError] = try {
        let out = match mode {
          @voprf.Mode::Oprf => @voprf.oprf_finalize(st, evaluated)
          @voprf.Mode::Voprf => {
            let proof = @voprf.Proof::from_bytes(suite, proof_bytes)
            @voprf.voprf_finalize(st, pk, evaluated, proof)
          }
          @voprf.Mode::Poprf => {
            let proof = @voprf.Proof::from_bytes(suite, proof_bytes)
            @voprf.poprf_finalize(st, pk, evaluated, info, proof)
          }
        }
        Ok(out)
      } catch {
        e => Err(e)
      }
      match res {
        Ok(out) => {
          println("OK=true")
          emit("OUTPUT", out)
        }
        Err(_) => println("OK=false")
      }
    }
    "voprf-full-eval" => {
      require_args(
        args, 7, "voprf-full-eval <suite> <mode> <sk_hex> <input_hex> <info_hex>",
      )
      let suite = parse_voprf_suite(args[2])
      let mode = parse_voprf_mode(args[3])
      let sk = from_hex(args[4])
      let input = from_hex_opt(args[5])
      let info = from_hex_opt(args[6])
      let out = match mode {
        @voprf.Mode::Oprf => try! @voprf.oprf_full_evaluate(suite, sk, input)
        @voprf.Mode::Voprf => try! @voprf.voprf_full_evaluate(suite, sk, input)
        @voprf.Mode::Poprf =>
          try! @voprf.poprf_full_evaluate(suite, sk, input, info)
      }
      emit("OUTPUT", out)
    }
    "pp-client-req" => {
      require_args(
        args, 8, "pp-client-req <issuer_pk_hex> <issuer_name_hex> <redemption_ctx_hex> <origin_info_hex> <nonce_hex> <blind_seed_hex>",
      )
      let suite = @voprf.CipherSuite::P384Sha384
      let issuer_pk = from_hex(args[2])
      let issuer_name = from_hex(args[3])
      let redemption_ctx = from_hex_opt(args[4])
      let origin_info = from_hex_opt(args[5])
      let nonce = from_hex(args[6])
      let blind_seed = from_hex(args[7])
      let client = try! @pp.Client::new(suite, issuer_pk)
      let chal = try! @pp.TokenChallenge::new(
        issuer_name, redemption_ctx, origin_info,
      )
      let (req, _state) = try! client.create_request(chal, nonce, blind_seed)
      emit("TOKEN_REQUEST", req.encode())
      emit("CHALLENGE_DIGEST", try! chal.context_digest())
    }
    "pp-client-fin" => {
      require_args(
        args, 9, "pp-client-fin <issuer_pk_hex> <issuer_name_hex> <redemption_ctx_hex> <origin_info_hex> <nonce_hex> <blind_seed_hex> <token_resp_hex>",
      )
      let suite = @voprf.CipherSuite::P384Sha384
      let issuer_pk = from_hex(args[2])
      let issuer_name = from_hex(args[3])
      let redemption_ctx = from_hex_opt(args[4])
      let origin_info = from_hex_opt(args[5])
      let nonce = from_hex(args[6])
      let blind_seed = from_hex(args[7])
      let resp_bytes = from_hex(args[8])
      let client = try! @pp.Client::new(suite, issuer_pk)
      let chal = try! @pp.TokenChallenge::new(
        issuer_name, redemption_ctx, origin_info,
      )
      let (_req, state) = try! client.create_request(chal, nonce, blind_seed)
      let res : Result[@pp.Token, @pp.PrivacyPassError] = try {
        let resp = @pp.TokenResponse::decode(suite, resp_bytes)
        Ok(client.finalize_token(state, resp, issuer_pk))
      } catch {
        e => Err(e)
      }
      match res {
        Ok(tok) => {
          println("OK=true")
          emit("TOKEN", tok.encode())
          emit("AUTHENTICATOR", tok.authenticator)
        }
        Err(_) => println("OK=false")
      }
    }
    "pp-issuer-issue" => {
      require_args(
        args, 6, "pp-issuer-issue <seed_hex> <key_info_hex> <token_req_hex> <proof_seed_hex>",
      )
      let suite = @voprf.CipherSuite::P384Sha384
      let seed = from_hex(args[2])
      let key_info = from_hex_opt(args[3])
      let req_bytes = from_hex(args[4])
      let proof_seed = from_hex(args[5])
      let issuer = try! @pp.Issuer::from_seed(suite, seed, key_info)
      let req = try! @pp.TokenRequest::decode(suite, req_bytes)
      let resp = try! issuer.issue(req, proof_seed)
      emit("PK", issuer.public_key())
      emit("TOKEN_KEY_ID", issuer.token_key_id())
      emit("TOKEN_RESPONSE", resp.encode())
    }
    "pp-issuer-verify" => {
      require_args(
        args, 8, "pp-issuer-verify <seed_hex> <key_info_hex> <token_hex> <issuer_name_hex> <redemption_ctx_hex> <origin_info_hex>",
      )
      let suite = @voprf.CipherSuite::P384Sha384
      let seed = from_hex(args[2])
      let key_info = from_hex_opt(args[3])
      let token_bytes = from_hex(args[4])
      let issuer_name = from_hex(args[5])
      let redemption_ctx = from_hex_opt(args[6])
      let origin_info = from_hex_opt(args[7])
      let issuer = try! @pp.Issuer::from_seed(suite, seed, key_info)
      let chal = try! @pp.TokenChallenge::new(
        issuer_name, redemption_ctx, origin_info,
      )
      let reg = @pp.NonceRegistry::new()
      let ok = try {
        let tok = @pp.Token::decode(suite, token_bytes)
        issuer.verify_and_redeem(tok, chal, reg)
        true
      } catch {
        _ => false
      }
      if ok {
        println("VERIFIED=true")
      } else {
        println("VERIFIED=false")
      }
    }
    "frost-sign" => {
      require_args(args, 5, "frost-sign <suite> <msg_hex> <seed_hex>")
      let suite = args[2]
      let msg = from_hex_opt(args[3])
      let seed = from_hex(args[4])
      match suite {
        "ristretto255" =>
          run_frost_sign_cmd(@frost.ristretto255_sha512(), msg, seed)
        "p256" => run_frost_sign_cmd(@frost.p256_sha256(), msg, seed)
        _ => abort("unknown frost suite: \{suite}")
      }
    }
    "frost-verify" => {
      require_args(args, 6, "frost-verify <suite> <pk_hex> <sig_hex> <msg_hex>")
      let suite = args[2]
      let pk_bytes = from_hex(args[3])
      let sig_bytes = from_hex(args[4])
      let msg = from_hex_opt(args[5])
      match suite {
        "ristretto255" =>
          run_frost_verify_cmd(
            @frost.ristretto255_sha512(),
            pk_bytes,
            sig_bytes,
            msg,
          )
        "p256" =>
          run_frost_verify_cmd(@frost.p256_sha256(), pk_bytes, sig_bytes, msg)
        _ => abort("unknown frost suite: \{suite}")
      }
    }
    _ => abort("unknown interop_cli subcommand: \{cmd}")
  }
}
