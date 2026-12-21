///|
fn split_ok(resp : String) -> Array[String] {
  match resp.strip_prefix("OK:") {
    Some(body) => body.split("|").map(fn(v) { v.to_owned() }).collect()
    None => abort("expected OK: response, got: " + resp)
  }
}

///|
fn seed_hex(label : Bytes) -> String {
  @kdf.hex_encode(@sha2.sha256(label))
}

///|
fn flip_last_hex_bit(hex : String) -> String {
  let bytes = @kdf.hex_decode(hex).unwrap()
  let n = bytes.length()
  let mutated = Bytes::makei(n, fn(i) {
    if i == n - 1 {
      (bytes[i].to_uint() ^ 0x01U).to_byte()
    } else {
      bytes[i]
    }
  })
  @kdf.hex_encode(mutated)
}

///|
fn run_full_suite_flow(suite : String, tag : Bytes) -> Unit raise {
  let context = "moonopaque-js-api-test-v1"
  let cred_id = "alice@example.com"
  let client_id = "alice@example.com"
  let server_id = "auth.moonopaque.dev"
  let password = "correct-horse-battery-staple"

  // 1. Server setup
  let setup_parts = split_ok(
    @js_api.server_setup_from_seed(
      suite,
      seed_hex(@kdf.concat_bytes([tag, b":setup"])),
    ),
  )
  assert_eq(setup_parts.length(), 3)
  let oprf_seed = setup_parts[0]
  let sk = setup_parts[1]
  let pk = setup_parts[2]

  // 2. Registration
  let reg_start = split_ok(
    @js_api.client_register_start(
      suite,
      password,
      seed_hex(@kdf.concat_bytes([tag, b":reg-rand"])),
    ),
  )
  assert_eq(reg_start.length(), 2)
  let reg_handle = reg_start[0]
  let reg_req = reg_start[1]

  let reg_resp_parts = split_ok(
    @js_api.server_register_response(suite, oprf_seed, sk, pk, reg_req, cred_id),
  )
  assert_eq(reg_resp_parts.length(), 1)
  let reg_resp = reg_resp_parts[0]

  let reg_fin = split_ok(
    @js_api.client_register_finish(
      suite,
      reg_handle,
      reg_resp,
      client_id,
      server_id,
      seed_hex(@kdf.concat_bytes([tag, b":env-nonce"])),
    ),
  )
  assert_eq(reg_fin.length(), 2)
  let record_hex = reg_fin[0]
  let reg_export_key = reg_fin[1]

  // Consumed registration handle cannot be reused
  assert_eq(
    @js_api.client_register_finish(
      suite,
      reg_handle,
      reg_resp,
      client_id,
      server_id,
      seed_hex(@kdf.concat_bytes([tag, b":env-nonce"])),
    ),
    "ERR:InvalidHandle",
  )

  // 3. Honest 3DH Login
  let login_c = split_ok(
    @js_api.client_login_start(
      suite,
      context,
      password,
      seed_hex(@kdf.concat_bytes([tag, b":ke1-rand"])),
    ),
  )
  assert_eq(login_c.length(), 2)
  let c_handle = login_c[0]
  let ke1_hex = login_c[1]

  let login_s = split_ok(
    @js_api.server_login_start(
      suite,
      context,
      oprf_seed,
      sk,
      pk,
      record_hex,
      cred_id,
      client_id,
      server_id,
      ke1_hex,
      seed_hex(@kdf.concat_bytes([tag, b":mask-nonce"])),
      seed_hex(@kdf.concat_bytes([tag, b":srv-nonce"])),
      seed_hex(@kdf.concat_bytes([tag, b":srv-ks"])),
    ),
  )
  assert_eq(login_s.length(), 2)
  let s_handle = login_s[0]
  let ke2_hex = login_s[1]

  let ke3_res = split_ok(
    @js_api.client_login_finish(
      suite, context, c_handle, client_id, server_id, ke2_hex,
    ),
  )
  assert_eq(ke3_res.length(), 3)
  let ke3_hex = ke3_res[0]
  let client_session_key = ke3_res[1]
  let login_export_key = ke3_res[2]

  let srv_fin = split_ok(@js_api.server_login_finish(s_handle, ke3_hex))
  assert_eq(srv_fin.length(), 1)
  let server_session_key = srv_fin[0]

  assert_eq(client_session_key, server_session_key)
  assert_eq(login_export_key, reg_export_key)

  // Consumed login handles cannot be reused
  assert_eq(
    @js_api.client_login_finish(
      suite, context, c_handle, client_id, server_id, ke2_hex,
    ),
    "ERR:InvalidHandle",
  )
  assert_eq(@js_api.server_login_finish(s_handle, ke3_hex), "ERR:InvalidHandle")

  // 4. Unknown user Anti-Enumeration Fake KE2
  let ghost_c = split_ok(
    @js_api.client_login_start(
      suite,
      context,
      "any-password",
      seed_hex(@kdf.concat_bytes([tag, b":ghost-ke1"])),
    ),
  )
  let ghost_s = split_ok(
    @js_api.server_login_fake(
      suite,
      context,
      oprf_seed,
      sk,
      pk,
      "ghost@example.com",
      "ghost@example.com",
      server_id,
      ghost_c[1],
      seed_hex(@kdf.concat_bytes([tag, b":ghost-fake"])),
    ),
  )
  assert_eq(ghost_s[1].length(), ke2_hex.length())
  assert_eq(
    @js_api.client_login_finish(
      suite,
      context,
      ghost_c[0],
      "ghost@example.com",
      server_id,
      ghost_s[1],
    ),
    "ERR:InvalidEnvelopeTag",
  )
  assert_eq(
    @js_api.server_login_finish(ghost_s[0], ke3_hex),
    "ERR:InvalidClientMac",
  )

  // 5. Wrong password rejection
  let bad_c = split_ok(
    @js_api.client_login_start(
      suite,
      context,
      "wrong-password-123",
      seed_hex(@kdf.concat_bytes([tag, b":bad-pw-ke1"])),
    ),
  )
  let bad_s = split_ok(
    @js_api.server_login_start(
      suite,
      context,
      oprf_seed,
      sk,
      pk,
      record_hex,
      cred_id,
      client_id,
      server_id,
      bad_c[1],
      seed_hex(@kdf.concat_bytes([tag, b":bad-mask"])),
      seed_hex(@kdf.concat_bytes([tag, b":bad-snonce"])),
      seed_hex(@kdf.concat_bytes([tag, b":bad-sks"])),
    ),
  )
  assert_eq(
    @js_api.client_login_finish(
      suite,
      context,
      bad_c[0],
      client_id,
      server_id,
      bad_s[1],
    ),
    "ERR:InvalidEnvelopeTag",
  )
  assert_eq(
    @js_api.server_login_finish(bad_s[0], ke3_hex),
    "ERR:InvalidClientMac",
  )

  // 6. MITM tampered KE2 server_mac rejection
  let mitm2_c = split_ok(
    @js_api.client_login_start(
      suite,
      context,
      password,
      seed_hex(@kdf.concat_bytes([tag, b":mitm2-ke1"])),
    ),
  )
  let mitm2_s = split_ok(
    @js_api.server_login_start(
      suite,
      context,
      oprf_seed,
      sk,
      pk,
      record_hex,
      cred_id,
      client_id,
      server_id,
      mitm2_c[1],
      seed_hex(@kdf.concat_bytes([tag, b":mitm2-mask"])),
      seed_hex(@kdf.concat_bytes([tag, b":mitm2-snonce"])),
      seed_hex(@kdf.concat_bytes([tag, b":mitm2-sks"])),
    ),
  )
  assert_eq(
    @js_api.client_login_finish(
      suite,
      context,
      mitm2_c[0],
      client_id,
      server_id,
      flip_last_hex_bit(mitm2_s[1]),
    ),
    "ERR:InvalidServerMac",
  )
  assert_eq(
    @js_api.server_login_finish(mitm2_s[0], ke3_hex),
    "ERR:InvalidClientMac",
  )

  // 7. MITM tampered KE3 client_mac rejection
  let mitm3_c = split_ok(
    @js_api.client_login_start(
      suite,
      context,
      password,
      seed_hex(@kdf.concat_bytes([tag, b":mitm3-ke1"])),
    ),
  )
  let mitm3_s = split_ok(
    @js_api.server_login_start(
      suite,
      context,
      oprf_seed,
      sk,
      pk,
      record_hex,
      cred_id,
      client_id,
      server_id,
      mitm3_c[1],
      seed_hex(@kdf.concat_bytes([tag, b":mitm3-mask"])),
      seed_hex(@kdf.concat_bytes([tag, b":mitm3-snonce"])),
      seed_hex(@kdf.concat_bytes([tag, b":mitm3-sks"])),
    ),
  )
  let mitm3_ke3 = split_ok(
    @js_api.client_login_finish(
      suite,
      context,
      mitm3_c[0],
      client_id,
      server_id,
      mitm3_s[1],
    ),
  )
  assert_eq(
    @js_api.server_login_finish(mitm3_s[0], flip_last_hex_bit(mitm3_ke3[0])),
    "ERR:InvalidClientMac",
  )
}

///|
test "js_api: ristretto255 full protocol & security scenarios" {
  run_full_suite_flow("ristretto255", b"js-api-ristretto255")
}

///|
test "js_api: curve25519 full protocol & security scenarios" {
  run_full_suite_flow("curve25519", b"js-api-curve25519")
}

///|
test "js_api: p256 full protocol & security scenarios" {
  run_full_suite_flow("p256", b"js-api-p256")
}

///|
test "js_api: invalid inputs and unknown suite error handling" {
  assert_eq(
    @js_api.server_setup_from_seed("unknown-suite", seed_hex(b"seed")),
    "ERR:UnknownSuite",
  )
  assert_eq(
    @js_api.server_setup_from_seed("p256", "not-valid-hex"),
    "ERR:InvalidHex:seed",
  )
  assert_eq(@js_api.server_login_finish("999999", "00"), "ERR:InvalidHandle")
  assert_eq(@js_api.server_login_finish("abc", "00"), "ERR:InvalidHandle")
}

///|
test "js_api: unicode UTF-8 password, context, and identities roundtrip" {
  let suite = "ristretto255"
  let context = "上下文-OPAQUE-🔐"
  let cred_id = "用户@example.com"
  let server_id = "服务器.moonopaque.dev"
  let password = "密码🔑-OPAQUE-日本語"
  let setup = split_ok(
    @js_api.server_setup_from_seed(suite, seed_hex(b"utf8-setup")),
  )
  let reg_c = split_ok(
    @js_api.client_register_start(suite, password, seed_hex(b"utf8-reg-c")),
  )
  let reg_s = split_ok(
    @js_api.server_register_response(
      suite,
      setup[0],
      setup[1],
      setup[2],
      reg_c[1],
      cred_id,
    ),
  )
  let reg_fin = split_ok(
    @js_api.client_register_finish(
      suite,
      reg_c[0],
      reg_s[0],
      cred_id,
      server_id,
      seed_hex(b"utf8-env-nonce"),
    ),
  )
  let login_c = split_ok(
    @js_api.client_login_start(
      suite,
      context,
      password,
      seed_hex(b"utf8-login-c"),
    ),
  )
  let login_s = split_ok(
    @js_api.server_login_start(
      suite,
      context,
      setup[0],
      setup[1],
      setup[2],
      reg_fin[0],
      cred_id,
      cred_id,
      server_id,
      login_c[1],
      seed_hex(b"utf8-mask"),
      seed_hex(b"utf8-snonce"),
      seed_hex(b"utf8-sks"),
    ),
  )
  let login_c_fin = split_ok(
    @js_api.client_login_finish(
      suite,
      context,
      login_c[0],
      cred_id,
      server_id,
      login_s[1],
    ),
  )
  let login_s_fin = split_ok(
    @js_api.server_login_finish(login_s[0], login_c_fin[0]),
  )
  assert_eq(login_c_fin[1], login_s_fin[0])
  assert_eq(login_c_fin[2], reg_fin[1])
}

///|
fn json_extract_string(json : String, key : String) -> String {
  let needle = "\"" + key + "\":\""
  let n = json.length()
  let m = needle.length()
  for i = 0; i <= n - m; i = i + 1 {
    let mut matched = true
    for j = 0; j < m; j = j + 1 {
      if json.code_unit_at(i + j) != needle.code_unit_at(j) {
        matched = false
        break
      }
    }
    if matched {
      let sb = StringBuilder()
      let mut k = i + m
      while k < n {
        let cu = json.code_unit_at(k)
        if cu == '"'.to_int().to_uint16() {
          return sb.to_string()
        }
        if cu == '\\'.to_int().to_uint16() && k + 1 < n {
          sb.write_char(json.code_unit_at(k).to_int().unsafe_to_char())
          sb.write_char(json.code_unit_at(k + 1).to_int().unsafe_to_char())
          k = k + 2
        } else {
          sb.write_char(cu.to_int().unsafe_to_char())
          k = k + 1
        }
      }
    }
  }
  abort("JSON key not found: " + key + " in " + json)
}

///|
fn check_voprf_pp_suite(
  suite : String,
  expected_suite_label : String,
  expected_req_hex_len : Int32,
  expected_proof_hex_len : Int32,
  expected_auth_hex_len : Int32,
) -> Unit raise {
  let route = "/v1/chat/completions"

  // 1. Honest issuance + redemption
  let normal = @js_api.voprf_privacypass_demo(suite, route, false, false)
  assert_true(normal.contains("\"ok\":true"))
  assert_eq(json_extract_string(normal, "suite"), expected_suite_label)
  assert_eq(json_extract_string(normal, "api_route"), route)
  assert_true(normal.contains("\"proof_verified\":true"))
  assert_true(normal.contains("\"tamper_blocked\":false"))
  assert_true(normal.contains("\"redeem_first_ok\":true"))
  assert_true(normal.contains("\"replay_blocked\":false"))
  assert_eq(json_extract_string(normal, "error"), "")
  assert_eq(
    json_extract_string(normal, "token_request_hex").length(),
    expected_req_hex_len,
  )
  assert_eq(
    json_extract_string(normal, "dleq_proof_hex").length(),
    expected_proof_hex_len,
  )
  assert_eq(
    json_extract_string(normal, "authenticator_hex").length(),
    expected_auth_hex_len,
  )

  // 2. Tampered DLEQ proof -> InvalidProof rejection
  let tampered = @js_api.voprf_privacypass_demo(suite, route, true, false)
  assert_true(tampered.contains("\"ok\":true"))
  assert_true(tampered.contains("\"proof_verified\":false"))
  assert_true(tampered.contains("\"tamper_blocked\":true"))
  assert_true(tampered.contains("\"redeem_first_ok\":false"))
  assert_true(tampered.contains("\"replay_blocked\":false"))
  assert_eq(json_extract_string(tampered, "authenticator_hex"), "")
  assert_eq(json_extract_string(tampered, "error"), "InvalidProof")

  // 3. Double-spend replay -> DuplicateToken rejection
  let replay = @js_api.voprf_privacypass_demo(suite, route, false, true)
  assert_true(replay.contains("\"ok\":true"))
  assert_true(replay.contains("\"proof_verified\":true"))
  assert_true(replay.contains("\"tamper_blocked\":false"))
  assert_true(replay.contains("\"redeem_first_ok\":true"))
  assert_true(replay.contains("\"replay_blocked\":true"))
  assert_eq(json_extract_string(replay, "error"), "DuplicateToken")
}

///|
fn check_frost_suite(
  suite : String,
  expected_suite_label : String,
  expected_pk_hex_len : Int32,
  expected_sig_hex_len : Int32,
) -> Unit raise {
  let msg = "Authorize 2-of-3 FROST treasury transfer #2026"

  // 1. Honest 3-round Pedersen DKG + 2-of-3 signing + verification
  let honest = @js_api.frost_threshold_demo(suite, msg, false)
  assert_true(honest.contains("\"ok\":true"))
  assert_eq(json_extract_string(honest, "suite"), expected_suite_label)
  assert_true(honest.contains("\"threshold\":2"))
  assert_true(honest.contains("\"max_signers\":3"))
  assert_true(honest.contains("\"signature_verified\":true"))
  assert_true(honest.contains("\"inject_cheater\":false"))
  assert_true(honest.contains("\"cheater_detected_ids\":[]"))
  assert_eq(json_extract_string(honest, "error"), "")
  assert_eq(
    json_extract_string(honest, "group_pk_hex").length(),
    expected_pk_hex_len,
  )
  assert_eq(
    json_extract_string(honest, "signature_hex").length(),
    expected_sig_hex_len,
  )

  // 2. Malicious Signer #2 share corruption -> Identifiable Abort CheaterDetected([2])
  let cheated = @js_api.frost_threshold_demo(suite, msg, true)
  assert_true(cheated.contains("\"ok\":true"))
  assert_true(cheated.contains("\"signature_verified\":false"))
  assert_true(cheated.contains("\"inject_cheater\":true"))
  assert_true(cheated.contains("\"cheater_detected_ids\":[2]"))
  assert_eq(json_extract_string(cheated, "signature_hex"), "")
  assert_eq(json_extract_string(cheated, "error"), "CheaterDetected([2])")
}

///|
test "js_api: voprf_privacypass_demo p384 normal, tamper & double-spend" {
  // RFC 9578 Type 0x0001 standard suite:
  // TokenRequest = 3 + 49 = 52B (104 hex), Proof = 96B (192 hex), Auth = 48B (96 hex)
  check_voprf_pp_suite("p384", "P384-SHA384", 104, 192, 96)
}

///|
test "js_api: voprf_privacypass_demo ristretto255 normal, tamper & double-spend" {
  // TokenRequest = 3 + 32 = 35B (70 hex), Proof = 64B (128 hex), Auth = 64B (128 hex)
  check_voprf_pp_suite("ristretto255", "ristretto255-SHA512", 70, 128, 128)
}

///|
test "js_api: voprf_privacypass_demo p256 normal, tamper & double-spend" {
  // TokenRequest = 3 + 33 = 36B (72 hex), Proof = 64B (128 hex), Auth = 32B (64 hex)
  check_voprf_pp_suite("p256", "P256-SHA256", 72, 128, 64)
}

///|
test "js_api: frost_threshold_demo ristretto255 DKG+sign & cheater detection" {
  // Ristretto255 PK = 32B (64 hex), Signature = 64B (128 hex)
  check_frost_suite("ristretto255", "FROST-RISTRETTO255-SHA512", 64, 128)
}

///|
test "js_api: frost_threshold_demo p256 DKG+sign & cheater detection" {
  // P-256 compressed PK = 33B (66 hex), Signature = 33 + 32 = 65B (130 hex)
  check_frost_suite("p256", "FROST-P256-SHA256", 66, 130)
}

///|
test "js_api: unified demos unknown suite and JSON string escaping" {
  let bad_pp = @js_api.voprf_privacypass_demo(
    "invalid-suite", "/api", false, false,
  )
  assert_true(bad_pp.contains("\"ok\":false"))
  assert_eq(json_extract_string(bad_pp, "error"), "UnknownSuite")

  let bad_frost = @js_api.frost_threshold_demo("invalid-suite", "msg", false)
  assert_true(bad_frost.contains("\"ok\":false"))
  assert_eq(json_extract_string(bad_frost, "error"), "UnknownSuite")

  let escaped_pp = @js_api.voprf_privacypass_demo(
    "ristretto255", "/v1/\"quoted\"\\path", false, false,
  )
  assert_true(escaped_pp.contains("\"ok\":true"))
  assert_true(escaped_pp.contains("\\\"quoted\\\"\\\\path"))
}

///|
fn run_pp_gateway_flow(suite : String, tag : Bytes) -> Unit raise {
  let issuer_name = "quota.moonvoprf.local"
  let redemption_ctx = seed_hex(@kdf.concat_bytes([tag, b":redemption-ctx"]))
  let origin_info = "/api/ai-quota"

  // 1. Initialize persistent issuer + NonceRegistry
  let init_parts = split_ok(
    @js_api.pp_issuer_init(
      suite,
      seed_hex(@kdf.concat_bytes([tag, b":issuer-seed"])),
      "moonvoprf-http-gateway-test",
    ),
  )
  assert_eq(init_parts.length(), 3)
  let issuer_handle = init_parts[0]
  let issuer_pk = init_parts[1]
  assert_eq(init_parts[2].length(), 64)

  // 2. Client blinds token request & issuer blindly evaluates with DLEQ proof
  let nonce_hex = seed_hex(@kdf.concat_bytes([tag, b":nonce-1"]))
  let req_parts = split_ok(
    @js_api.pp_client_request(
      suite,
      issuer_pk,
      issuer_name,
      redemption_ctx,
      origin_info,
      nonce_hex,
      seed_hex(@kdf.concat_bytes([tag, b":blind-1"])),
    ),
  )
  assert_eq(req_parts.length(), 3)
  let req_handle = req_parts[0]
  let token_req_hex = req_parts[1]
  assert_eq(req_parts[2].length(), 64)

  let issue_parts = split_ok(
    @js_api.pp_issuer_issue(
      issuer_handle,
      token_req_hex,
      seed_hex(@kdf.concat_bytes([tag, b":issue-1"])),
    ),
  )
  assert_eq(issue_parts.length(), 2)
  let token_resp_hex = issue_parts[0]
  let expected_proof_hex_len = if suite == "p384" { 192 } else { 128 }
  assert_eq(issue_parts[1].length(), expected_proof_hex_len)

  // 3. Client verifies DLEQ proof & unblinds token (single-use req_handle)
  let fin_parts = split_ok(
    @js_api.pp_client_finalize(req_handle, token_resp_hex),
  )
  assert_eq(fin_parts.length(), 3)
  let token_hex = fin_parts[0]
  assert_eq(fin_parts[2], nonce_hex)
  assert_eq(
    @js_api.pp_client_finalize(req_handle, token_resp_hex),
    "ERR:InvalidHandle",
  )

  // 4. Forged authenticator rejected WITHOUT burning the real nonce
  assert_eq(
    @js_api.pp_gateway_redeem(
      issuer_handle,
      flip_last_hex_bit(token_hex),
      issuer_name,
      redemption_ctx,
      origin_info,
    ),
    "ERR:InvalidAuthenticator",
  )

  // 5. Genuine first redemption succeeds and records spent_count = 1
  let redeem1 = split_ok(
    @js_api.pp_gateway_redeem(
      issuer_handle, token_hex, issuer_name, redemption_ctx, origin_info,
    ),
  )
  assert_eq(redeem1.length(), 2)
  assert_eq(redeem1[0], "1")
  assert_eq(redeem1[1], nonce_hex)

  // 6. Replay / double-spend is blocked with DuplicateToken
  assert_eq(
    @js_api.pp_gateway_redeem(
      issuer_handle, token_hex, issuer_name, redemption_ctx, origin_info,
    ),
    "ERR:DuplicateToken",
  )

  // 7. Tampered DLEQ proof rejected during pp_client_finalize
  let req2 = split_ok(
    @js_api.pp_client_request(
      suite,
      issuer_pk,
      issuer_name,
      redemption_ctx,
      origin_info,
      seed_hex(@kdf.concat_bytes([tag, b":nonce-2"])),
      seed_hex(@kdf.concat_bytes([tag, b":blind-2"])),
    ),
  )
  let issue2 = split_ok(
    @js_api.pp_issuer_issue(
      issuer_handle,
      req2[1],
      seed_hex(@kdf.concat_bytes([tag, b":issue-2"])),
    ),
  )
  assert_eq(
    @js_api.pp_client_finalize(req2[0], flip_last_hex_bit(issue2[0])),
    "ERR:InvalidProof",
  )
}

///|
test "js_api: stateful Privacy Pass HTTP gateway helpers (p384, ristretto255 & p256)" {
  run_pp_gateway_flow("p384", b"pp-gw-p384")
  run_pp_gateway_flow("ristretto255", b"pp-gw-ristretto255")
  run_pp_gateway_flow("p256", b"pp-gw-p256")
  assert_eq(
    @js_api.pp_issuer_init("bad-suite", seed_hex(b"s"), "info"),
    "ERR:UnknownSuite",
  )
  assert_eq(@js_api.pp_issuer_issue("999999", "00", "00"), "ERR:InvalidHandle")
  assert_eq(
    @js_api.pp_gateway_redeem("999999", "00", "issuer", "", "/api"),
    "ERR:InvalidHandle",
  )
}
