///|
fn[T] dbg_unwrap(
  res : Result[T, @opaque.OpaqueError],
  label : String,
) -> T raise {
  match res {
    Ok(v) => v
    Err(e) => fail(label + " failed: " + Show::to_string(e))
  }
}

///|
test "OPAQUE Debug output redacts long-term and session secrets" {
  let suite = @opaque.CipherSuite::Ristretto255Sha512
  let config = @opaque.Config::ristretto255_sha512(context=b"debug-redaction")
  let setup = dbg_unwrap(
    @opaque.ServerSetup::from_seed(suite, Bytes::make(32, b'\x11')),
    "ServerSetup::from_seed",
  )
  let setup_debug = @debug.to_string(setup)
  assert_true(setup_debug.contains("<redacted>"))
  assert_false(setup_debug.contains("oprf_seed: <Bytes"))
  assert_false(setup_debug.contains("server_private_key: <Bytes"))

  let fake_record = dbg_unwrap(
    @opaque.RegistrationRecord::new_fake(
      suite,
      setup.server_public_key(),
      Bytes::make(64, b'\x22'),
    ),
    "RegistrationRecord::new_fake",
  )
  let record_debug = @debug.to_string(fake_record)
  assert_true(record_debug.contains("<redacted>"))
  assert_false(record_debug.contains("masking_key: <Bytes"))

  let password = b"correct horse battery staple"
  let cred_id = b"user@example.com"
  let (reg_state, reg_req) = dbg_unwrap(
    @opaque.create_registration_request_with_random(
      config,
      password,
      Bytes::make(32, b'\x33'),
    ),
    "create_registration_request_with_random",
  )
  let reg_resp = dbg_unwrap(
    @opaque.create_registration_response(config, setup, reg_req, cred_id),
    "create_registration_response",
  )
  let (record, _) = dbg_unwrap(
    @opaque.finalize_registration_request(
      config,
      reg_state,
      reg_resp,
      Some(cred_id),
      Some(b"server.example"),
      Bytes::make(32, b'\x44'),
    ),
    "finalize_registration_request",
  )
  let (client_state, ke1) = dbg_unwrap(
    @opaque.generate_ke1_with_random(config, password, Bytes::make(32, b'\x55')),
    "generate_ke1_with_random",
  )
  let (_, ke2) = dbg_unwrap(
    @opaque.generate_ke2(
      config,
      setup,
      Some(b"server.example"),
      Some(cred_id),
      record,
      cred_id,
      ke1,
      Bytes::make(32, b'\x66'),
      Bytes::make(32, b'\x77'),
      Bytes::make(32, b'\x88'),
    ),
    "generate_ke2",
  )
  let login = dbg_unwrap(
    @opaque.generate_ke3(
      config,
      client_state,
      Some(cred_id),
      Some(b"server.example"),
      ke2,
    ),
    "generate_ke3",
  )
  let login_debug = @debug.to_string(login)
  assert_true(login_debug.contains("<redacted>"))
  assert_false(login_debug.contains("session_key: <Bytes"))
  assert_false(login_debug.contains("export_key: <Bytes"))
}
