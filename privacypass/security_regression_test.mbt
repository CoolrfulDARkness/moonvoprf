///|
fn pp_hex(s : String) -> Bytes {
  match @kdf.hex_decode(s) {
    Some(b) => b
    None => abort("invalid test hex")
  }
}

///|
test "Privacy Pass Type 0x0001 rejects Type 0x0002 TokenChallenge (cross-type confusion)" {
  let suite = @voprf.P384Sha384
  let issuer = @privacypass.Issuer::from_seed(
    suite,
    Bytes::make(32, b'\xb1'),
    b"cross-type-issuer",
  )
  let client = @privacypass.Client::new(suite, issuer.public_key())
  let challenge_v1 = @privacypass.TokenChallenge::new(
    b"issuer.example", b"", b"origin.example",
  )
  let challenge_v2 = @privacypass.TokenChallenge::new_blind_rsa(
    b"issuer.example", b"", b"origin.example",
  )
  let mut create_rejected = false
  ignore(
    client.create_request(challenge_v2, Bytes::make(32, b'\x01'), b"blind"),
  ) catch {
    @privacypass.InvalidTokenType(2) => create_rejected = true
    _ => ()
  }
  assert_true(create_rejected)
  let (req, st) = client.create_request(
    challenge_v1,
    Bytes::make(32, b'\x02'),
    b"blind",
  )
  let resp = issuer.issue(req, b"pseed")
  let token = client.finalize_token(st, resp, issuer.public_key())
  let registry = @privacypass.NonceRegistry::new()
  let mut redeem_rejected = false
  ignore(issuer.verify_and_redeem(token, challenge_v2, registry)) catch {
    @privacypass.InvalidTokenType(2) => redeem_rejected = true
    _ => ()
  }
  assert_true(redeem_rejected)
  assert_eq(registry.count(), 0)
  issuer.verify_and_redeem(token, challenge_v1, registry)
  assert_eq(registry.count(), 1)
}

///|
test "Privacy Pass Blind RSA rejects 2041-bit modulus and enforces batch limit" {
  let n = pp_hex(
    "01c2529678021f7961ad89e09516977b6eb01307d80f1b862da8de8086b862a1cf0ec08f1ee3a4bd8dc12ac8c8d084686f2d0551630496568061a9de43b6c573f06a5cab963217aceed3917e33114cfbb297ca5c383fc8ced02d8a0fba8bdbf123425fb28485c4c6c7a2aacad303c90033a55e94041171d29da87863604af727ec707cee9afa2adf7675335076c695745c51e4798b065f8210eea46df6b9313148d86096d8d3bcf47e5c3140d66c32b07d48da05bafcb41618c5d677c3c5d1f398fedfbda47dca8bc1bc017fda53456d15f8633204e1eeb83a3cb72ad5619e0d2da08a68f8ece148e6c81bbec736afa7d0ef247ea22fac1249ce3f05d3c726d5",
  )
  let pk = @rsa.RsaPublicKey::from_modulus_exponent(n, pp_hex("03"))
  assert_eq(pk.modulus_bits(), 2041)
  let spki = pk.spki_der()
  let mut client_rejected = false
  ignore(@privacypass.BlindRsaClient::new(spki)) catch {
    @privacypass.VoprfFailed(_) => client_rejected = true
    _ => ()
  }
  assert_true(client_rejected)
  let challenge = @privacypass.TokenChallenge::new_blind_rsa(
    b"issuer.example", b"", b"origin.example",
  )
  let token : @privacypass.Token = {
    token_type: @privacypass.TOKEN_TYPE_BLIND_RSA,
    nonce: Bytes::make(32, b'\x01'),
    challenge_digest: challenge.context_digest(),
    token_key_id: pk.token_key_id(),
    authenticator: Bytes::make(256, b'\x00'),
  }
  let mut verify_rejected = false
  ignore(@privacypass.verify_blind_rsa_token(spki, token, challenge)) catch {
    @privacypass.VoprfFailed(_) => verify_rejected = true
    _ => ()
  }
  assert_true(verify_rejected)

  let pk_spki = pp_hex(
    "30820152303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a2030201300382010f003082010a0282010100cb1aed6b6a95f5b1ce013a4cfcab25b94b2e64a23034e4250a7eab43c0df3a8c12993af12b111908d4b471bec31d4b6c9ad9cdda90612a2ee903523e6de5a224d6b02f09e5c374d0cfe01d8f529c500a78a2f67908fa682b5a2b430c81eaf1af72d7b5e794fc98a3139276879757ce453b526ef9bf6ceb99979b8423b90f4461a22af37aab0cf5733f7597abe44d31c732db68a181c6cbbe607d8c0e52e0655fd9996dc584eca0be87afbcd78a337d17b1dba9e828bbd81e291317144e7ff89f55619709b096cbb9ea474cead264c2073fe49740c01f00e109106066983d21e5f83f086e2e823c879cd43cef700d2a352a9babd612d03cad02db134b7e225a5f0203010001",
  )
  let client = @privacypass.BlindRsaClient::new(pk_spki)
  let (_, state) = client.create_request(
    challenge,
    Bytes::make(32, b'\x02'),
    Bytes::make(48, b'\x03'),
    Bytes::make(256, b'\x04'),
  )
  let states : Array[@privacypass.BlindRsaClientState] = []
  for _i = 0; _i < 65536; _i = _i + 1 {
    states.push(state)
  }
  let mut batch_rejected = false
  ignore(client.finalize_batch(states, [])) catch {
    @privacypass.InvalidLength(65536) => batch_rejected = true
    _ => ()
  }
  assert_true(batch_rejected)
}

///|
test "Privacy Pass Debug output redacts client secrets" {
  let suite = @voprf.P384Sha384
  let issuer = @privacypass.Issuer::from_seed(
    suite,
    Bytes::make(32, b'\xc1'),
    b"debug-issuer",
  )
  let client = @privacypass.Client::new(suite, issuer.public_key())
  let challenge = @privacypass.TokenChallenge::new(
    b"issuer.example", b"", b"origin.example",
  )
  let (_, state) = client.create_request(
    challenge,
    Bytes::make(32, b'\x05'),
    b"debug-blind-seed",
  )
  let state_debug = @debug.to_string(state)
  assert_true(state_debug.contains("<redacted>"))
  assert_false(state_debug.contains("blind: <Bytes"))
  let pk_spki = pp_hex(
    "30820152303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a2030201300382010f003082010a0282010100cb1aed6b6a95f5b1ce013a4cfcab25b94b2e64a23034e4250a7eab43c0df3a8c12993af12b111908d4b471bec31d4b6c9ad9cdda90612a2ee903523e6de5a224d6b02f09e5c374d0cfe01d8f529c500a78a2f67908fa682b5a2b430c81eaf1af72d7b5e794fc98a3139276879757ce453b526ef9bf6ceb99979b8423b90f4461a22af37aab0cf5733f7597abe44d31c732db68a181c6cbbe607d8c0e52e0655fd9996dc584eca0be87afbcd78a337d17b1dba9e828bbd81e291317144e7ff89f55619709b096cbb9ea474cead264c2073fe49740c01f00e109106066983d21e5f83f086e2e823c879cd43cef700d2a352a9babd612d03cad02db134b7e225a5f0203010001",
  )
  let rsa_client = @privacypass.BlindRsaClient::new(pk_spki)
  let rsa_challenge = @privacypass.TokenChallenge::new_blind_rsa(
    b"issuer.example", b"", b"origin.example",
  )
  let (_, rsa_state) = rsa_client.create_request(
    rsa_challenge,
    Bytes::make(32, b'\x06'),
    Bytes::make(48, b'\x07'),
    Bytes::make(256, b'\x08'),
  )
  let rsa_debug = @debug.to_string(rsa_state)
  assert_true(rsa_debug.contains("<redacted>"))
  assert_false(rsa_debug.contains("inv: <Bytes"))
  assert_false(rsa_debug.contains("nonce: <Bytes"))
}
