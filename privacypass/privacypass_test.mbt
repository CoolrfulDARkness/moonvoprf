///|
fn pp_flip(data : Bytes, idx : Int32, mask : UInt32) -> Bytes {
  let out = FixedArray::make(data.length(), b'\x00')
  for i = 0; i < data.length(); i = i + 1 {
    out[i] = data[i]
  }
  out[idx] = (out[idx].to_uint() ^ mask).to_byte()
  Bytes::from_array(out)
}

///|
test "Privacy Pass single token issuance, wire round-trip, and redemption on both suites" {
  for suite in [@voprf.Ristretto255Sha512, @voprf.P256Sha256] {
    let issuer = @privacypass.Issuer::from_seed(
      suite,
      Bytes::make(32, b'\x10'),
      b"ai-api-issuer-v1",
    )
    let client = @privacypass.Client::new(suite, issuer.public_key())
    let challenge = @privacypass.TokenChallenge::new(
      b"issuer.ai-quota.example",
      Bytes::make(32, b'\xab'),
      b"api.llm.example",
    )
    let nonce = Bytes::make(32, b'\x42')
    let (req, st) = client.create_request(challenge, nonce, b"client-blind-1")
    // Wire round-trip of TokenRequest
    let req_decoded = @privacypass.TokenRequest::decode(suite, req.encode())
    assert_eq(req_decoded, req)
    // Issuer signs blindly
    let resp = issuer.issue(req_decoded, b"issuer-proof-seed-1")
    let resp_decoded = @privacypass.TokenResponse::decode(suite, resp.encode())
    assert_eq(resp_decoded, resp)
    // Client verifies DLEQ & unblinds
    let token = client.finalize_token(st, resp_decoded, issuer.public_key())
    let tok_decoded = @privacypass.Token::decode(suite, token.encode())
    assert_eq(tok_decoded, token)
    // Redemption succeeds
    let registry = @privacypass.NonceRegistry::new()
    issuer.verify_and_redeem(tok_decoded, challenge, registry)
    assert_eq(registry.count(), 1)
    assert_true(registry.is_spent(nonce))
  }
}

///|
test "Privacy Pass batched AI API quota issuance (3 tokens) and independent anonymous redemptions" {
  let suite = @voprf.Ristretto255Sha512
  let issuer = @privacypass.Issuer::from_seed(
    suite,
    Bytes::make(32, b'\x20'),
    b"batch-issuer",
  )
  let client = @privacypass.Client::new(suite, issuer.public_key())
  let challenge = @privacypass.TokenChallenge::new(
    b"quota.issuer.local", b"", b"inference.api.local",
  )
  let reqs : Array[@privacypass.TokenRequest] = []
  let states : Array[@privacypass.ClientRequestState] = []
  for i = 0; i < 3; i = i + 1 {
    let nonce = Bytes::make(32, (i + 1).to_byte())
    let (req, st) = client.create_request(
      challenge,
      nonce,
      Bytes::make(16, (i + 10).to_byte()),
    )
    reqs.push(req)
    states.push(st)
  }
  let (evals, batch_proof) = issuer.issue_batch(reqs, b"batch-proof-seed")
  let tokens = client.finalize_batch(
    states,
    evals,
    batch_proof,
    issuer.public_key(),
  )
  assert_eq(tokens.length(), 3)
  let registry = @privacypass.NonceRegistry::new()
  // Redeem in reverse order to confirm order independence
  issuer.verify_and_redeem(tokens[2], challenge, registry)
  issuer.verify_and_redeem(tokens[0], challenge, registry)
  issuer.verify_and_redeem(tokens[1], challenge, registry)
  assert_eq(registry.count(), 3)
}

///|
test "Privacy Pass blocks double-spend replay attack via NonceRegistry" {
  let suite = @voprf.P256Sha256
  let issuer = @privacypass.Issuer::from_seed(
    suite,
    Bytes::make(32, b'\x30'),
    b"ds-issuer",
  )
  let client = @privacypass.Client::new(suite, issuer.public_key())
  let challenge = @privacypass.TokenChallenge::new(
    b"issuer.example",
    Bytes::make(32, b'\x01'),
    b"origin.example",
  )
  let (req, st) = client.create_request(
    challenge,
    Bytes::make(32, b'\x99'),
    b"blind",
  )
  let resp = issuer.issue(req, b"pseed")
  let token = client.finalize_token(st, resp, issuer.public_key())
  let registry = @privacypass.NonceRegistry::new()
  issuer.verify_and_redeem(token, challenge, registry)
  let replay_blocked = try {
    issuer.verify_and_redeem(token, challenge, registry)
    false
  } catch {
    @privacypass.DoubleSpend => true
    _ => false
  }
  assert_true(replay_blocked)
  assert_eq(registry.count(), 1)
}

///|
test "Privacy Pass blocks tampered authenticator and does not burn unused nonce" {
  let suite = @voprf.Ristretto255Sha512
  let issuer = @privacypass.Issuer::from_seed(
    suite,
    Bytes::make(32, b'\x40'),
    b"auth-issuer",
  )
  let client = @privacypass.Client::new(suite, issuer.public_key())
  let challenge = @privacypass.TokenChallenge::new(
    b"issuer.example", b"", b"origin.example",
  )
  let (req, st) = client.create_request(
    challenge,
    Bytes::make(32, b'\x77'),
    b"blind",
  )
  let resp = issuer.issue(req, b"pseed")
  let token = client.finalize_token(st, resp, issuer.public_key())
  let forged_auth = @privacypass.Token::{
    token_type: token.token_type,
    nonce: token.nonce,
    challenge_digest: token.challenge_digest,
    token_key_id: token.token_key_id,
    authenticator: pp_flip(token.authenticator, 0, 0x01U),
  }
  let registry = @privacypass.NonceRegistry::new()
  let rej = try {
    issuer.verify_and_redeem(forged_auth, challenge, registry)
    false
  } catch {
    @privacypass.InvalidAuthenticator => true
    _ => false
  }
  assert_true(rej)
  // Forged token must NOT have burned the genuine nonce!
  assert_eq(registry.count(), 0)
  issuer.verify_and_redeem(token, challenge, registry)
  assert_eq(registry.count(), 1)
}

///|
test "Privacy Pass blocks tampered nonce and tampered challenge_digest" {
  let suite = @voprf.P256Sha256
  let issuer = @privacypass.Issuer::from_seed(
    suite,
    Bytes::make(32, b'\x50'),
    b"tamper-issuer",
  )
  let client = @privacypass.Client::new(suite, issuer.public_key())
  let challenge = @privacypass.TokenChallenge::new(
    b"issuer.example", b"", b"origin.example",
  )
  let (req, st) = client.create_request(
    challenge,
    Bytes::make(32, b'\x55'),
    b"blind",
  )
  let resp = issuer.issue(req, b"pseed")
  let token = client.finalize_token(st, resp, issuer.public_key())
  let registry = @privacypass.NonceRegistry::new()
  let bad_nonce = @privacypass.Token::{
    token_type: token.token_type,
    nonce: pp_flip(token.nonce, 10, 0x04U),
    challenge_digest: token.challenge_digest,
    token_key_id: token.token_key_id,
    authenticator: token.authenticator,
  }
  let r1 = try {
    issuer.verify_and_redeem(bad_nonce, challenge, registry)
    false
  } catch {
    @privacypass.InvalidAuthenticator => true
    _ => false
  }
  assert_true(r1)
  let bad_digest = @privacypass.Token::{
    token_type: token.token_type,
    nonce: token.nonce,
    challenge_digest: pp_flip(token.challenge_digest, 5, 0x02U),
    token_key_id: token.token_key_id,
    authenticator: token.authenticator,
  }
  let r2 = try {
    issuer.verify_and_redeem(bad_digest, challenge, registry)
    false
  } catch {
    @privacypass.ChallengeMismatch => true
    _ => false
  }
  assert_true(r2)
}

///|
test "Privacy Pass blocks forged Issuer DLEQ proof on client finalize" {
  let suite = @voprf.Ristretto255Sha512
  let issuer = @privacypass.Issuer::from_seed(
    suite,
    Bytes::make(32, b'\x60'),
    b"dleq-issuer",
  )
  let client = @privacypass.Client::new(suite, issuer.public_key())
  let challenge = @privacypass.TokenChallenge::new(
    b"issuer.example", b"", b"origin.example",
  )
  let (req, st) = client.create_request(
    challenge,
    Bytes::make(32, b'\x61'),
    b"blind",
  )
  let resp = issuer.issue(req, b"pseed")
  let forged_resp = @privacypass.TokenResponse::{
    evaluated_msg: resp.evaluated_msg,
    proof: { c: pp_flip(resp.proof.c, 0, 0x80U), s: resp.proof.s, },
  }
  let rej = try {
    ignore(client.finalize_token(st, forged_resp, issuer.public_key()))
    false
  } catch {
    @privacypass.InvalidProof => true
    _ => false
  }
  assert_true(rej)
}

///|
test "Privacy Pass blocks cross-Origin / cross-Challenge token misuse" {
  let suite = @voprf.Ristretto255Sha512
  let issuer = @privacypass.Issuer::from_seed(
    suite,
    Bytes::make(32, b'\x70'),
    b"origin-issuer",
  )
  let client = @privacypass.Client::new(suite, issuer.public_key())
  let ch_free = @privacypass.TokenChallenge::new(
    b"issuer.ai.example", b"", b"free-tier.ai.example",
  )
  let ch_pro = @privacypass.TokenChallenge::new(
    b"issuer.ai.example", b"", b"pro-tier.ai.example",
  )
  let (req, st) = client.create_request(
    ch_free,
    Bytes::make(32, b'\x71'),
    b"blind",
  )
  let resp = issuer.issue(req, b"pseed")
  let token = client.finalize_token(st, resp, issuer.public_key())
  let registry = @privacypass.NonceRegistry::new()
  let rej = try {
    issuer.verify_and_redeem(token, ch_pro, registry)
    false
  } catch {
    @privacypass.ChallengeMismatch => true
    _ => false
  }
  assert_true(rej)
}

///|
test "Privacy Pass unlinkability: distinct blinds yield distinct blinded_msg but identical valid authenticator" {
  let suite = @voprf.P256Sha256
  let issuer = @privacypass.Issuer::from_seed(
    suite,
    Bytes::make(32, b'\x80'),
    b"unlink-issuer",
  )
  let client = @privacypass.Client::new(suite, issuer.public_key())
  let challenge = @privacypass.TokenChallenge::new(
    b"issuer.example", b"", b"origin.example",
  )
  let nonce = Bytes::make(32, b'\x88')
  let (req_a, st_a) = client.create_request(challenge, nonce, b"blind-seed-A")
  let (req_b, st_b) = client.create_request(challenge, nonce, b"blind-seed-B")
  // Issuer sees completely unrelated blinded messages
  assert_true(req_a.blinded_msg != req_b.blinded_msg)
  let resp_a = issuer.issue(req_a, b"pA")
  let resp_b = issuer.issue(req_b, b"pB")
  assert_true(resp_a.evaluated_msg != resp_b.evaluated_msg)
  // Yet unblinded tokens have identical authenticators independent of blinding
  let tok_a = client.finalize_token(st_a, resp_a, issuer.public_key())
  let tok_b = client.finalize_token(st_b, resp_b, issuer.public_key())
  assert_eq(tok_a.authenticator, tok_b.authenticator)
}
