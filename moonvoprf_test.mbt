///|
/// Blackbox integration tests for the `CoolrfulDARkness/moonvoprf` root facade API.

///|
test "root facade Hash-to-Group (Ristretto255 & P-256 SSWU)" {
  let r_pt = @moonvoprf.hash_to_group_ristretto255(
    b"abc", b"QUUX-V01-CS02-with-ristretto255_XMD:SHA-512_ELL2_RO_",
  )
  assert_eq(r_pt.length(), 32)
  let p_pt = @moonvoprf.hash_to_curve_p256(
    b"abc", b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_",
  )
  assert_eq(p_pt.length(), 33)
  assert_eq(p_pt[0], b'\x02')
}

///|
test "root facade OPRF / VOPRF / POPRF end-to-end across both ciphersuites" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let kp = @moonvoprf.derive_key_pair(
      suite,
      Bytes::make(32, b'\x42'),
      b"root-facade",
    )
    assert_eq(kp.pk, @moonvoprf.public_key_from_sk(suite, kp.secret_key()))
    // OPRF
    let st0 = @moonvoprf.oprf_blind(suite, b"pwd", b"b0")
    let ev0 = @moonvoprf.oprf_blind_evaluate(
      suite,
      kp.secret_key(),
      st0.blinded_element,
    )
    assert_eq(
      @moonvoprf.oprf_finalize(st0, ev0),
      @moonvoprf.oprf_full_evaluate(suite, kp.secret_key(), b"pwd"),
    )
    // VOPRF
    let st1 = @moonvoprf.voprf_blind(suite, b"tok", b"b1")
    let (ev1, pf1) = @moonvoprf.voprf_blind_evaluate(
      suite,
      kp.secret_key(),
      kp.pk,
      [st1.blinded_element],
      b"r1",
    )
    assert_eq(
      @moonvoprf.voprf_finalize(st1, kp.pk, ev1[0], pf1),
      @moonvoprf.voprf_full_evaluate(suite, kp.secret_key(), b"tok"),
    )
    // POPRF
    let st2 = @moonvoprf.poprf_blind(suite, b"cred", b"b2")
    let (ev2, pf2) = @moonvoprf.poprf_blind_evaluate(
      suite,
      kp.secret_key(),
      kp.pk,
      [st2.blinded_element],
      b"tier=pro",
      b"r2",
    )
    assert_eq(
      @moonvoprf.poprf_finalize(st2, kp.pk, ev2[0], b"tier=pro", pf2),
      @moonvoprf.poprf_full_evaluate(
        suite,
        kp.secret_key(),
        b"cred",
        b"tier=pro",
      ),
    )
  }
}

///|
test "root facade Privacy Pass issuance, redemption, and double-spend protection" {
  let issuer = @moonvoprf.new_issuer(
    @voprf.Ristretto255Sha512,
    Bytes::make(32, b'\x99'),
    b"pp-facade",
  )
  let client = @moonvoprf.new_client(
    @voprf.Ristretto255Sha512,
    issuer.public_key(),
  )
  let registry = @moonvoprf.new_nonce_registry()
  let ch = @pp.TokenChallenge::new(b"issuer.ai", b"", b"api.ai")
  let (req, st) = client.create_request(
    ch,
    Bytes::make(32, b'\x77'),
    b"blind-seed",
  )
  let resp = issuer.issue(req, b"proof-seed")
  let tok = client.finalize_token(st, resp, issuer.public_key())
  issuer.verify_and_redeem(tok, ch, registry)
  assert_eq(registry.count(), 1)
  let blocked = try {
    issuer.verify_and_redeem(tok, ch, registry)
    false
  } catch {
    @pp.DoubleSpend => true
    _ => false
  }
  assert_true(blocked)
}
