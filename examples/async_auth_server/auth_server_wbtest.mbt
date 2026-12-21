///|
fn flip_last_bit(data : Bytes) -> Bytes {
  let n = data.length()
  Bytes::makei(n, fn(i) {
    if i == n - 1 {
      (data[i].to_uint() ^ 0x01U).to_byte()
    } else {
      data[i]
    }
  })
}

///|
fn split_fields(s : String) -> Array[String] {
  let out : Array[String] = []
  let sb = StringBuilder()
  for i = 0; i < s.length(); i = i + 1 {
    let ch = s.code_unit_at(i).to_int()
    if ch == 124 {
      out.push(sb.to_string())
      sb.reset()
    } else {
      sb.write_char(ch.unsafe_to_char())
    }
  }
  out.push(sb.to_string())
  out
}

///|
async fn run_native_http_e2e(
  opaque_suite : @opaque.CipherSuite,
  pp_suite : @voprf.CipherSuite,
  seed_tag : Int32,
) -> Unit {
  let gateway = AuthGateway::new(opaque_suite, pp_suite, seed_tag)
  let server = @http.Server::Server(@socket.Addr::parse("127.0.0.1:0"))
  let port = server.addr.port()
  let base = "http://127.0.0.1:" + port.to_string()

  @async.with_task_group(async fn(group) {
    group.spawn_bg(no_wait=true, async fn() { gateway.serve(server) })

    // 1. Health check over real loopback TCP HTTP
    let (h_resp, h_body) = @http.get(base + "/health")
    assert_eq(h_resp.code, 200)
    assert_eq(h_body.text(), "ok")

    // 2. Full OPAQUE-3DH Registration + Mutual Login over real HTTP
    let cfg = @opaque.Config::new(
      opaque_suite,
      b"moonvoprf-native-async-v1",
      @opaque.Ksf::Identity,
    )
    let username = "alice@async.moonvoprf.dev"
    let user_bytes = @utf8.encode(username)
    let server_id = b"auth.async.moonvoprf.dev"
    let password = b"correct-horse-battery-staple-async"

    let (reg_st, reg_req) = @opaque.create_registration_request_with_random(
      cfg,
      password,
      det_bytes32(seed_tag, 41),
    ).unwrap()
    let (rs_resp, rs_body) = @http.post(
      base + "/opaque/register/start",
      username + "|" + @kdf.hex_encode(reg_req.to_bytes()),
    )
    assert_eq(rs_resp.code, 200)
    let reg_resp = @opaque.RegistrationResponse::from_bytes(
      opaque_suite,
      @kdf.hex_decode(rs_body.text()).unwrap(),
    ).unwrap()
    let (record, reg_export_key) = @opaque.finalize_registration_request(
      cfg,
      reg_st,
      reg_resp,
      Some(user_bytes),
      Some(server_id),
      det_bytes32(seed_tag, 42),
    ).unwrap()

    let (rf_resp, rf_body) = @http.post(
      base + "/opaque/register/finish",
      username + "|" + @kdf.hex_encode(record.to_bytes()),
    )
    assert_eq(rf_resp.code, 201)
    assert_eq(rf_body.text(), "OK:registered")

    // Duplicate registration of existing user must be rejected with 409 Conflict
    let (dup_rf_resp, dup_rf_body) = @http.post(
      base + "/opaque/register/finish",
      username + "|" + @kdf.hex_encode(record.to_bytes()),
    )
    assert_eq(dup_rf_resp.code, 409)
    assert_eq(dup_rf_body.text(), "ERR:UserAlreadyRegistered")

    let (c_st, ke1) = @opaque.generate_ke1_with_random(
      cfg,
      password,
      det_bytes32(seed_tag, 43),
    ).unwrap()
    let (ls_resp, ls_body) = @http.post(
      base + "/opaque/login/start",
      username + "|" + @kdf.hex_encode(ke1.to_bytes()),
    )
    assert_eq(ls_resp.code, 200)
    let ls_parts = split_fields(ls_body.text())
    assert_eq(ls_parts.length(), 2)
    let real_ke2_bytes = @kdf.hex_decode(ls_parts[1]).unwrap()
    let real_ke2 = @opaque.KE2::from_bytes(opaque_suite, real_ke2_bytes).unwrap()
    let login = @opaque.generate_ke3(
      cfg,
      c_st,
      Some(user_bytes),
      Some(server_id),
      real_ke2,
    ).unwrap()
    assert_eq(login.export_key(), reg_export_key)

    let (lf_resp, lf_body) = @http.post(
      base + "/opaque/login/finish",
      ls_parts[0] + "|" + @kdf.hex_encode(login.ke3().to_bytes()),
    )
    assert_eq(lf_resp.code, 200)
    assert_eq(lf_body.text(), @kdf.hex_encode(login.session_key()))

    // 3. Unknown User Anti-Enumeration Fake KE2 over real HTTP
    let ghost = "ghost@async.moonvoprf.dev"
    let ghost_bytes = @utf8.encode(ghost)
    let (g_st, g_ke1) = @opaque.generate_ke1_with_random(
      cfg,
      b"guessed-password",
      det_bytes32(seed_tag, 44),
    ).unwrap()
    let (gs_resp, gs_body) = @http.post(
      base + "/opaque/login/start",
      ghost + "|" + @kdf.hex_encode(g_ke1.to_bytes()),
    )
    assert_eq(gs_resp.code, 200)
    let gs_parts = split_fields(gs_body.text())
    let fake_ke2_bytes = @kdf.hex_decode(gs_parts[1]).unwrap()
    assert_eq(fake_ke2_bytes.length(), real_ke2_bytes.length())
    let fake_ke2 = @opaque.KE2::from_bytes(opaque_suite, fake_ke2_bytes).unwrap()
    assert_eq(
      @opaque.generate_ke3(
        cfg,
        g_st,
        Some(ghost_bytes),
        Some(server_id),
        fake_ke2,
      ),
      Err(@opaque.OpaqueError::InvalidEnvelopeTag),
    )
    let (gf_resp, gf_body) = @http.post(
      base + "/opaque/login/finish",
      gs_parts[0] + "|" + @kdf.hex_encode(login.ke3().to_bytes()),
    )
    assert_eq(gf_resp.code, 401)
    assert_eq(gf_body.text(), "ERR:InvalidClientMac")

    // 4. Privacy Pass AI Quota: Blind Issue -> DLEQ Verify -> 200 OK -> 409 Replay
    let (pk_resp, pk_body) = @http.get(base + "/privacypass/public-key")
    assert_eq(pk_resp.code, 200)
    let pk_parts = split_fields(pk_body.text())
    assert_eq(pk_parts.length(), 4)
    let issuer_pk = @kdf.hex_decode(pk_parts[0]).unwrap()
    let issuer_name = @utf8.encode(pk_parts[1])
    let redemption_ctx = @kdf.hex_decode(pk_parts[2]).unwrap()
    let origin_info = @utf8.encode(pk_parts[3])

    let pp_client = @moonvoprf.new_client(pp_suite, issuer_pk)
    let challenge = @pp.TokenChallenge::new(
      issuer_name, redemption_ctx, origin_info,
    )
    let (tok_req, tok_state) = pp_client.create_request(
      challenge,
      det_bytes32(seed_tag, 51),
      det_bytes32(seed_tag, 52),
    )
    let (iss_resp, iss_body) = @http.post(
      base + "/privacypass/issue",
      @kdf.hex_encode(tok_req.encode()),
    )
    assert_eq(iss_resp.code, 200)
    let tok_resp = @pp.TokenResponse::decode(
      pp_suite,
      @kdf.hex_decode(iss_body.text()).unwrap(),
    )
    let token = pp_client.finalize_token(tok_state, tok_resp, issuer_pk)
    let token_bytes = token.encode()

    // Forged authenticator must return 401 and NOT burn the genuine nonce
    let (bad_q_resp, bad_q_body) = @http.post(
      base + "/api/ai-quota",
      @kdf.hex_encode(flip_last_bit(token_bytes)),
    )
    assert_eq(bad_q_resp.code, 401)
    assert_eq(bad_q_body.text(), "ERR:InvalidAuthenticator")

    // First valid redemption -> 200 OK
    let (ok_q_resp, ok_q_body) = @http.post(
      base + "/api/ai-quota",
      @kdf.hex_encode(token_bytes),
    )
    assert_eq(ok_q_resp.code, 200)
    assert_eq(ok_q_body.text(), "granted|1")

    // Replay -> 409 Conflict DuplicateToken
    let (dup_q_resp, dup_q_body) = @http.post(
      base + "/api/ai-quota",
      @kdf.hex_encode(token_bytes),
    )
    assert_eq(dup_q_resp.code, 409)
    assert_eq(dup_q_body.text(), "ERR:DuplicateToken")
  })
}

///|
async test "native async HTTP gateway: Ristretto255 OPAQUE-3DH + Privacy Pass" {
  run_native_http_e2e(
    @opaque.CipherSuite::Ristretto255Sha512,
    @voprf.CipherSuite::Ristretto255Sha512,
    7,
  )
}

///|
async test "native async HTTP gateway: P-256 OPAQUE-3DH + Privacy Pass" {
  run_native_http_e2e(
    @opaque.CipherSuite::P256Sha256,
    @voprf.CipherSuite::P256Sha256,
    19,
  )
}

///|
async test "native async HTTP gateway: Ristretto255 OPAQUE-3DH + P-384 Privacy Pass Type 0x0001" {
  run_native_http_e2e(
    @opaque.CipherSuite::Ristretto255Sha512,
    @voprf.CipherSuite::P384Sha384,
    37,
  )
}
