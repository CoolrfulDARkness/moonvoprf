///|
fn bytes32(tag : Byte) -> Bytes {
  Bytes::makei(32, fn(i) { ((tag.to_int() + i * 17) & 0xFF).to_byte() })
}

///|
test "published consumer: RFC 9497 VOPRF & POPRF (ristretto255 + P-256 + P-384)" {
  for
    suite in [
      @voprf.CipherSuite::Ristretto255Sha512,
      @voprf.CipherSuite::P256Sha256,
      @voprf.CipherSuite::P384Sha384,
    ] {
    let kp = @moonvoprf.derive_key_pair_for_mode(
      suite,
      @voprf.Mode::Voprf,
      bytes32(b'\x11'),
      b"consumer-voprf-key",
    )
    let st = @moonvoprf.voprf_blind(suite, b"consumer-secret", bytes32(b'\x12'))
    let (evals, proof) = @moonvoprf.voprf_blind_evaluate(
      suite,
      kp.secret_key(),
      kp.pk,
      [st.blinded_element],
      bytes32(b'\x13'),
    )
    let blind_out = @moonvoprf.voprf_finalize(st, kp.pk, evals[0], proof)
    let full_out = @moonvoprf.voprf_full_evaluate(
      suite,
      kp.secret_key(),
      b"consumer-secret",
    )
    assert_eq(blind_out, full_out)

    let kp_p = @moonvoprf.derive_key_pair_for_mode(
      suite,
      @voprf.Mode::Poprf,
      bytes32(b'\x21'),
      b"consumer-poprf-key",
    )
    let st_p = @moonvoprf.poprf_blind(
      suite,
      b"consumer-poprf-input",
      bytes32(b'\x22'),
    )
    let (evals_p, proof_p) = @moonvoprf.poprf_blind_evaluate(
      suite,
      kp_p.secret_key(),
      kp_p.pk,
      [st_p.blinded_element],
      b"plan=pro",
      bytes32(b'\x23'),
    )
    let out_p = @moonvoprf.poprf_finalize(
      st_p,
      kp_p.pk,
      evals_p[0],
      b"plan=pro",
      proof_p,
    )
    let full_p = @moonvoprf.poprf_full_evaluate(
      suite,
      kp_p.secret_key(),
      b"consumer-poprf-input",
      b"plan=pro",
    )
    assert_eq(out_p, full_p)
  }
}

///|
test "published consumer: RFC 9578 Privacy Pass issuance, redeem & replay block" {
  for
    suite in [
      @voprf.CipherSuite::Ristretto255Sha512,
      @voprf.CipherSuite::P256Sha256,
      @voprf.CipherSuite::P384Sha384,
    ] {
    let issuer = @moonvoprf.new_issuer(
      suite,
      bytes32(b'\x31'),
      b"consumer-pp-issuer",
    )
    let client = @moonvoprf.new_client(suite, issuer.public_key())
    let registry = @moonvoprf.new_nonce_registry()
    let challenge = @pp.TokenChallenge::new(
      b"quota.consumer.dev",
      bytes32(b'\x32'),
      b"/api/ai-quota",
    )
    let (req, req_state) = client.create_request(
      challenge,
      bytes32(b'\x33'),
      bytes32(b'\x34'),
    )
    let resp = issuer.issue(req, bytes32(b'\x35'))
    let token = client.finalize_token(req_state, resp, issuer.public_key())
    issuer.verify_and_redeem(token, challenge, registry)
    assert_eq(registry.count(), 1)

    let replay_blocked = try {
      issuer.verify_and_redeem(token, challenge, registry)
      false
    } catch {
      @pp.DoubleSpend => true
      _ => false
    }
    assert_true(replay_blocked)
  }
}

///|
test "published consumer: RFC 9807 OPAQUE-3DH register, login & Fake KE2" {
  let cfg = @opaque.Config::ristretto255_sha512(context=b"consumer-opaque-v1")
  let setup = @opaque.ServerSetup::from_seed(cfg.suite(), bytes32(b'\x41')).unwrap()

  let (reg_st, reg_req) = @opaque.create_registration_request_with_random(
    cfg,
    b"correct-horse-battery-staple",
    bytes32(b'\x42'),
  ).unwrap()
  let reg_resp = @opaque.create_registration_response(
    cfg, setup, reg_req, b"alice@consumer.dev",
  ).unwrap()
  let (record, reg_export_key) = @opaque.finalize_registration_request(
    cfg,
    reg_st,
    reg_resp,
    Some(b"alice@consumer.dev"),
    Some(b"auth.consumer.dev"),
    bytes32(b'\x43'),
  ).unwrap()

  let (c_st, ke1) = @opaque.generate_ke1_with_random(
    cfg,
    b"correct-horse-battery-staple",
    bytes32(b'\x44'),
  ).unwrap()
  let (s_st, ke2) = @opaque.generate_ke2(
    cfg,
    setup,
    Some(b"auth.consumer.dev"),
    Some(b"alice@consumer.dev"),
    record,
    b"alice@consumer.dev",
    ke1,
    bytes32(b'\x45'),
    bytes32(b'\x46'),
    bytes32(b'\x47'),
  ).unwrap()
  let login = @opaque.generate_ke3(
    cfg,
    c_st,
    Some(b"alice@consumer.dev"),
    Some(b"auth.consumer.dev"),
    ke2,
  ).unwrap()
  let server_session_key = @opaque.server_finish(s_st, login.ke3()).unwrap()
  assert_eq(login.session_key(), server_session_key)
  assert_eq(login.export_key(), reg_export_key)

  // Unknown user anti-enumeration Fake KE2
  let (g_st, g_ke1) = @opaque.generate_ke1_with_random(
    cfg,
    b"guess-password",
    bytes32(b'\x48'),
  ).unwrap()
  let (_gs_st, fake_ke2) = @opaque.generate_ke2_for_unknown_user(
    cfg,
    setup,
    Some(b"auth.consumer.dev"),
    Some(b"ghost@consumer.dev"),
    b"ghost@consumer.dev",
    g_ke1,
    bytes32(b'\x49'),
  ).unwrap()
  assert_eq(fake_ke2.to_bytes().length(), ke2.to_bytes().length())
  assert_eq(
    @opaque.generate_ke3(
      cfg,
      g_st,
      Some(b"ghost@consumer.dev"),
      Some(b"auth.consumer.dev"),
      fake_ke2,
    ),
    Err(@opaque.OpaqueError::InvalidEnvelopeTag),
  )
}

///|
fn[S, E] run_frost_consumer_suite(
  ops : @frost.SuiteOps[S, E],
  seed_tag : Byte,
) -> Unit raise {
  let r1_secs : Array[@frost.DkgRound1Secret[S]] = []
  let r1_pkgs : Array[@frost.DkgRound1Package[S, E]] = []
  for id = 1; id <= 3; id = id + 1 {
    let drbg = @frost.drbg_from_seed(
      bytes32((seed_tag.to_int() + id).to_byte()),
    )
    let (sec, pkg) = @frost.dkg_part1(ops, id, 3, 2, drbg).unwrap()
    r1_secs.push(sec)
    r1_pkgs.push(pkg)
  }

  let r2_secs : Array[@frost.DkgRound2Secret[S, E]] = []
  let inboxes : Array[Array[@frost.DkgRound2Package[S]]] = [[], [], []]
  for i = 0; i < 3; i = i + 1 {
    let (sec, out_pkgs) = @frost.dkg_part2(ops, r1_secs[i], r1_pkgs).unwrap()
    r2_secs.push(sec)
    for j = 0; j < out_pkgs.length(); j = j + 1 {
      inboxes[out_pkgs[j].receiver - 1].push(out_pkgs[j])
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

  let msg = b"published-consumer-frost-message"
  let sign_drbg = @frost.drbg_from_seed(
    bytes32((seed_tag.to_int() + 10).to_byte()),
  )
  let (n1, c1) = @frost.commit(ops, kps[0].signing_share(), sign_drbg).unwrap()
  let (n2, c2) = @frost.commit(ops, kps[1].signing_share(), sign_drbg).unwrap()
  let comms : Array[@frost.CommitmentEntry[E]] = [
    @frost.CommitmentEntry::new(1, c1),
    @frost.CommitmentEntry::new(2, c2),
  ]
  let s1 = @frost.sign(ops, kps[0], n1, msg, comms).unwrap()
  let s2 = @frost.sign(ops, kps[1], n2, msg, comms).unwrap()
  let sig = @frost.aggregate(ops, comms, msg, pub_pkg, [s1, s2]).unwrap()
  let verified = @frost.prime_order_verify(ops, msg, sig, pub_pkg.verifying_key).unwrap()
  assert_true(verified)

  // Identifiable abort on corrupted signer #2 share
  let bad_s2 : @frost.SignatureShare[S] = {
    identifier: 2,
    share: (ops.scalar_add)(s2.share, (ops.scalar_one)()),
  }
  match @frost.aggregate(ops, comms, msg, pub_pkg, [s1, bad_s2]) {
    Err(@frost.FrostError::CheaterDetected(ids)) => assert_eq(ids, [2])
    _ => abort("expected CheaterDetected([2])")
  }
}

///|
test "published consumer: RFC 9591 FROST 2-of-3 DKG, sign & cheater abort" {
  run_frost_consumer_suite(@frost.ristretto255_sha512(), b'\x60')
  run_frost_consumer_suite(@frost.p256_sha256(), b'\x80')
}
