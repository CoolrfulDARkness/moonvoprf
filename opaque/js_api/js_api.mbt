///|
/// JavaScript / ESM bridge for the unified `CoolrfulDARkness/moonvoprf` stack:
/// - RFC 9807 OPAQUE-3DH (`server_setup_from_seed` .. `server_login_finish`)
/// - RFC 9497 VOPRF + RFC 9578 Privacy Pass (`voprf_privacypass_demo`)
/// - RFC 9591 FROST Threshold Signatures + Pedersen DKG (`frost_threshold_demo`)
///
/// Existing OPAQUE-3DH functions take and return plain `String` values so browser
/// and Node.js callers need zero JS glue or memory-marshaling boilerplate:
/// - Success: `"OK:<field1>|<field2>|..."` (all binary fields are lowercase hex)
/// - Failure: `"ERR:<error_code>"`
///
/// The unified `voprf_privacypass_demo` and `frost_threshold_demo` exports return
/// self-contained JSON strings for direct inspection in browsers and test harnesses.
///
/// Ephemeral protocol states (`ClientRegistrationState`, `ClientLoginState`,
/// `ServerLoginState`) remain encapsulated inside MoonBit via single-use
/// integer session handles that are removed immediately upon completion.

///|
let next_handle : Ref[Int32] = Ref(1)

///|
let reg_sessions : Map[
  Int32,
  (@opaque.CipherSuite, @opaque.ClientRegistrationState),
] = Map([])

///|
let client_login_sessions : Map[
  Int32,
  (@opaque.CipherSuite, String, @opaque.ClientLoginState),
] = Map([])

///|
let server_login_sessions : Map[
  Int32,
  (@opaque.CipherSuite, @opaque.ServerLoginState),
] = Map([])

///|
let pp_issuers : Map[Int32, (@pp.Issuer, @pp.NonceRegistry)] = Map([])

///|
let pp_client_sessions : Map[
  Int32,
  (@voprf.CipherSuite, @pp.Client, Bytes, @pp.ClientRequestState),
] = Map([])

///|
fn alloc_handle() -> Int32 {
  let id = next_handle.val
  next_handle.val = id + 1
  id
}

///|
fn ok(payload : String) -> String {
  "OK:" + payload
}

///|
fn err(msg : String) -> String {
  "ERR:" + msg
}

///|
fn utf8_bytes(s : String) -> Bytes {
  @utf8.encode(s)
}

///|
fn optional_identity(id : String) -> Bytes? {
  if id.length() == 0 {
    None
  } else {
    Some(utf8_bytes(id))
  }
}

///|
fn parse_suite(suite : String) -> Result[@opaque.CipherSuite, String] {
  match suite {
    "ristretto255" | "OPAQUE-Ristretto255-SHA512" | "Ristretto255Sha512" =>
      Ok(@opaque.CipherSuite::Ristretto255Sha512)
    "curve25519"
    | "ristretto255-curve25519"
    | "OPAQUE-Ristretto255-Curve25519-SHA512"
    | "Ristretto255Curve25519Sha512" =>
      Ok(@opaque.CipherSuite::Ristretto255Curve25519Sha512)
    "p256" | "P256" | "OPAQUE-P256-SHA256" | "P256Sha256" =>
      Ok(@opaque.CipherSuite::P256Sha256)
    _ => Err("UnknownSuite")
  }
}

///|
fn decode_hex(hex : String, field : String) -> Result[Bytes, String] {
  match @kdf.hex_decode(hex) {
    Some(bytes) => Ok(bytes)
    None => Err("InvalidHex:" + field)
  }
}

///|
fn parse_handle(handle : String) -> Int32? {
  let len = handle.length()
  if len == 0 || len > 9 {
    return None
  }
  let mut acc = 0
  for i = 0; i < len; i = i + 1 {
    let ch = handle.code_unit_at(i).to_int()
    if ch < 48 || ch > 57 {
      return None
    }
    acc = acc * 10 + (ch - 48)
  }
  if acc <= 0 {
    None
  } else {
    Some(acc)
  }
}

///|
fn build_server_setup(
  suite : @opaque.CipherSuite,
  oprf_seed_hex : String,
  sk_hex : String,
  pk_hex : String,
) -> Result[@opaque.ServerSetup, String] {
  let oprf_seed = match decode_hex(oprf_seed_hex, "oprf_seed") {
    Ok(b) => b
    Err(e) => return Err(e)
  }
  let sk = match decode_hex(sk_hex, "server_sk") {
    Ok(b) => b
    Err(e) => return Err(e)
  }
  let pk = match decode_hex(pk_hex, "server_pk") {
    Ok(b) => b
    Err(e) => return Err(e)
  }
  match @opaque.ServerSetup::from_keys(suite, oprf_seed, sk, pk) {
    Ok(setup) => Ok(setup)
    Err(e) => Err(Show::to_string(e))
  }
}

///|
/// Derives a deterministic `ServerSetup` from a caller-supplied hex seed (`>= 32` bytes).
/// Returns `"OK:<oprf_seed_hex>|<server_sk_hex>|<server_pk_hex>"`.
#export_name("server_setup_from_seed")
pub fn server_setup_from_seed(suite : String, seed_hex : String) -> String {
  let s = match parse_suite(suite) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let seed = match decode_hex(seed_hex, "seed") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  match @opaque.ServerSetup::from_seed(s, seed) {
    Ok(setup) =>
      ok(
        @kdf.hex_encode(setup.oprf_seed()) +
        "|" +
        @kdf.hex_encode(setup.server_private_key()) +
        "|" +
        @kdf.hex_encode(setup.server_public_key()),
      )
    Err(e) => err(Show::to_string(e))
  }
}

///|
/// Starts RFC 9807 §5.2.1 client registration using caller-supplied random hex (`>= 32` bytes).
/// Returns `"OK:<handle>|<registration_request_hex>"`.
#export_name("client_register_start")
pub fn client_register_start(
  suite : String,
  password : String,
  random_hex : String,
) -> String {
  let s = match parse_suite(suite) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let random_bytes = match decode_hex(random_hex, "random") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let config = @opaque.Config::new(s, b"", @opaque.Ksf::Identity)
  match
    @opaque.create_registration_request_with_random(
      config,
      utf8_bytes(password),
      random_bytes,
    ) {
    Ok((state, req)) => {
      let handle = alloc_handle()
      reg_sessions.set(handle, (s, state))
      ok(handle.to_string() + "|" + @kdf.hex_encode(req.to_bytes()))
    }
    Err(e) => err(Show::to_string(e))
  }
}

///|
/// Executes RFC 9807 §5.2.2 server registration response.
/// Returns `"OK:<registration_response_hex>"`.
#export_name("server_register_response")
pub fn server_register_response(
  suite : String,
  oprf_seed_hex : String,
  sk_hex : String,
  pk_hex : String,
  req_hex : String,
  cred_id : String,
) -> String {
  let s = match parse_suite(suite) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let setup = match build_server_setup(s, oprf_seed_hex, sk_hex, pk_hex) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let req_bytes = match decode_hex(req_hex, "req") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let req = match @opaque.RegistrationRequest::from_bytes(s, req_bytes) {
    Ok(r) => r
    Err(e) => return err(Show::to_string(e))
  }
  let config = @opaque.Config::new(s, b"", @opaque.Ksf::Identity)
  match
    @opaque.create_registration_response(
      config,
      setup,
      req,
      utf8_bytes(cred_id),
    ) {
    Ok(resp) => ok(@kdf.hex_encode(resp.to_bytes()))
    Err(e) => err(Show::to_string(e))
  }
}

///|
/// Finalizes RFC 9807 §5.2.3 client registration and consumes the single-use `handle`.
/// Empty `client_id` / `server_id` uses the RFC 9807 default public-key identity (`None`).
/// Returns `"OK:<registration_record_hex>|<export_key_hex>"`.
#export_name("client_register_finish")
pub fn client_register_finish(
  suite : String,
  handle : String,
  resp_hex : String,
  client_id : String,
  server_id : String,
  env_nonce_hex : String,
) -> String {
  let s = match parse_suite(suite) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let id = match parse_handle(handle) {
    Some(v) => v
    None => return err("InvalidHandle")
  }
  let (stored_suite, state) = match reg_sessions.get(id) {
    Some(entry) => {
      reg_sessions.remove(id)
      entry
    }
    None => return err("InvalidHandle")
  }
  if stored_suite != s {
    return err("SessionMismatch")
  }
  let resp_bytes = match decode_hex(resp_hex, "resp") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let resp = match @opaque.RegistrationResponse::from_bytes(s, resp_bytes) {
    Ok(r) => r
    Err(e) => return err(Show::to_string(e))
  }
  let env_nonce = match decode_hex(env_nonce_hex, "env_nonce") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let config = @opaque.Config::new(s, b"", @opaque.Ksf::Identity)
  match
    @opaque.finalize_registration_request(
      config,
      state,
      resp,
      optional_identity(client_id),
      optional_identity(server_id),
      env_nonce,
    ) {
    Ok((record, export_key)) =>
      ok(@kdf.hex_encode(record.to_bytes()) + "|" + @kdf.hex_encode(export_key))
    Err(e) => err(Show::to_string(e))
  }
}

///|
/// Starts RFC 9807 §6.2.1 client 3DH login (`KE1`) using caller-supplied random hex (`>= 32` bytes).
/// Returns `"OK:<handle>|<ke1_hex>"`.
#export_name("client_login_start")
pub fn client_login_start(
  suite : String,
  context : String,
  password : String,
  random_hex : String,
) -> String {
  let s = match parse_suite(suite) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let random_bytes = match decode_hex(random_hex, "random") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let config = @opaque.Config::new(
    s,
    utf8_bytes(context),
    @opaque.Ksf::Identity,
  )
  match
    @opaque.generate_ke1_with_random(config, utf8_bytes(password), random_bytes) {
    Ok((state, ke1)) => {
      let handle = alloc_handle()
      client_login_sessions.set(handle, (s, context, state))
      ok(handle.to_string() + "|" + @kdf.hex_encode(ke1.to_bytes()))
    }
    Err(e) => err(Show::to_string(e))
  }
}

///|
/// Executes RFC 9807 §6.2.2 server 3DH login response (`KE2`) for a registered user.
/// Returns `"OK:<handle>|<ke2_hex>"`.
#export_name("server_login_start")
pub fn server_login_start(
  suite : String,
  context : String,
  oprf_seed_hex : String,
  sk_hex : String,
  pk_hex : String,
  record_hex : String,
  cred_id : String,
  client_id : String,
  server_id : String,
  ke1_hex : String,
  masking_nonce_hex : String,
  server_nonce_hex : String,
  server_keyshare_seed_hex : String,
) -> String {
  let s = match parse_suite(suite) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let setup = match build_server_setup(s, oprf_seed_hex, sk_hex, pk_hex) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let record_bytes = match decode_hex(record_hex, "record") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let record = match @opaque.RegistrationRecord::from_bytes(s, record_bytes) {
    Ok(r) => r
    Err(e) => return err(Show::to_string(e))
  }
  let ke1_bytes = match decode_hex(ke1_hex, "ke1") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let ke1 = match @opaque.KE1::from_bytes(s, ke1_bytes) {
    Ok(k) => k
    Err(e) => return err(Show::to_string(e))
  }
  let masking_nonce = match decode_hex(masking_nonce_hex, "masking_nonce") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let server_nonce = match decode_hex(server_nonce_hex, "server_nonce") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let server_keyshare_seed = match
    decode_hex(server_keyshare_seed_hex, "server_keyshare_seed") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let config = @opaque.Config::new(
    s,
    utf8_bytes(context),
    @opaque.Ksf::Identity,
  )
  match
    @opaque.generate_ke2(
      config,
      setup,
      optional_identity(server_id),
      optional_identity(client_id),
      record,
      utf8_bytes(cred_id),
      ke1,
      masking_nonce,
      server_nonce,
      server_keyshare_seed,
    ) {
    Ok((state, ke2)) => {
      let handle = alloc_handle()
      server_login_sessions.set(handle, (s, state))
      ok(handle.to_string() + "|" + @kdf.hex_encode(ke2.to_bytes()))
    }
    Err(e) => err(Show::to_string(e))
  }
}

///|
/// Executes RFC 9807 §6.3.2.2 & §10.9 anti-enumeration Fake `KE2` for an unknown user.
/// Returns `"OK:<handle>|<ke2_hex>"`.
#export_name("server_login_fake")
pub fn server_login_fake(
  suite : String,
  context : String,
  oprf_seed_hex : String,
  sk_hex : String,
  pk_hex : String,
  cred_id : String,
  client_id : String,
  server_id : String,
  ke1_hex : String,
  random_hex : String,
) -> String {
  let s = match parse_suite(suite) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let setup = match build_server_setup(s, oprf_seed_hex, sk_hex, pk_hex) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let ke1_bytes = match decode_hex(ke1_hex, "ke1") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let ke1 = match @opaque.KE1::from_bytes(s, ke1_bytes) {
    Ok(k) => k
    Err(e) => return err(Show::to_string(e))
  }
  let random_bytes = match decode_hex(random_hex, "random") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let config = @opaque.Config::new(
    s,
    utf8_bytes(context),
    @opaque.Ksf::Identity,
  )
  match
    @opaque.generate_ke2_for_unknown_user(
      config,
      setup,
      optional_identity(server_id),
      optional_identity(client_id),
      utf8_bytes(cred_id),
      ke1,
      random_bytes,
    ) {
    Ok((state, ke2)) => {
      let handle = alloc_handle()
      server_login_sessions.set(handle, (s, state))
      ok(handle.to_string() + "|" + @kdf.hex_encode(ke2.to_bytes()))
    }
    Err(e) => err(Show::to_string(e))
  }
}

///|
/// Finalizes RFC 9807 §6.2.3 client 3DH login (`KE3`) and consumes the single-use `handle`.
/// Returns `"OK:<ke3_hex>|<session_key_hex>|<export_key_hex>"`.
#export_name("client_login_finish")
pub fn client_login_finish(
  suite : String,
  context : String,
  handle : String,
  client_id : String,
  server_id : String,
  ke2_hex : String,
) -> String {
  let s = match parse_suite(suite) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let id = match parse_handle(handle) {
    Some(v) => v
    None => return err("InvalidHandle")
  }
  let (stored_suite, stored_context, state) = match
    client_login_sessions.get(id) {
    Some(entry) => {
      client_login_sessions.remove(id)
      entry
    }
    None => return err("InvalidHandle")
  }
  if stored_suite != s || stored_context != context {
    return err("SessionMismatch")
  }
  let ke2_bytes = match decode_hex(ke2_hex, "ke2") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let ke2 = match @opaque.KE2::from_bytes(s, ke2_bytes) {
    Ok(k) => k
    Err(e) => return err(Show::to_string(e))
  }
  let config = @opaque.Config::new(
    s,
    utf8_bytes(context),
    @opaque.Ksf::Identity,
  )
  match
    @opaque.generate_ke3(
      config,
      state,
      optional_identity(client_id),
      optional_identity(server_id),
      ke2,
    ) {
    Ok(res) =>
      ok(
        @kdf.hex_encode(res.ke3().to_bytes()) +
        "|" +
        @kdf.hex_encode(res.session_key()) +
        "|" +
        @kdf.hex_encode(res.export_key()),
      )
    Err(e) => err(Show::to_string(e))
  }
}

///|
/// Executes RFC 9807 §6.2.4 server 3DH finalization (`ServerFinish`) and consumes the single-use `handle`.
/// Returns `"OK:<session_key_hex>"`.
#export_name("server_login_finish")
pub fn server_login_finish(handle : String, ke3_hex : String) -> String {
  let id = match parse_handle(handle) {
    Some(v) => v
    None => return err("InvalidHandle")
  }
  let (s, state) = match server_login_sessions.get(id) {
    Some(entry) => {
      server_login_sessions.remove(id)
      entry
    }
    None => return err("InvalidHandle")
  }
  let ke3_bytes = match decode_hex(ke3_hex, "ke3") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let ke3 = match @opaque.KE3::from_bytes(s, ke3_bytes) {
    Ok(k) => k
    Err(e) => return err(Show::to_string(e))
  }
  match @opaque.server_finish(state, ke3) {
    Ok(session_key) => ok(@kdf.hex_encode(session_key))
    Err(e) => err(Show::to_string(e))
  }
}

// ============================================================================
// Unified Stack Demos: RFC 9497 VOPRF + RFC 9578 Privacy Pass & RFC 9591 FROST
// ============================================================================

///|
let demo_counter : Ref[Int32] = Ref(1)

///|
fn next_demo_id() -> Int32 {
  let id = demo_counter.val
  demo_counter.val = id + 1
  id
}

///|
fn hex_digit_lower(n : Int32) -> Char {
  if n < 10 {
    (48 + n).unsafe_to_char()
  } else {
    (87 + n).unsafe_to_char()
  }
}

///|
fn json_quote(s : String) -> String {
  let sb = StringBuilder()
  sb.write_char('"')
  for c in s {
    let code = c.to_int()
    if c == '"' {
      sb.write_string("\\\"")
    } else if c == '\\' {
      sb.write_string("\\\\")
    } else if c == '\n' {
      sb.write_string("\\n")
    } else if c == '\r' {
      sb.write_string("\\r")
    } else if c == '\t' {
      sb.write_string("\\t")
    } else if code < 0x20 {
      sb.write_string("\\u00")
      sb.write_char(hex_digit_lower((code >> 4) & 0x0F))
      sb.write_char(hex_digit_lower(code & 0x0F))
    } else {
      sb.write_char(c)
    }
  }
  sb.write_char('"')
  sb.to_string()
}

///|
fn json_bool(b : Bool) -> String {
  if b {
    "true"
  } else {
    "false"
  }
}

///|
fn json_int_array(ids : Array[Int32]) -> String {
  let sb = StringBuilder()
  sb.write_char('[')
  for i = 0; i < ids.length(); i = i + 1 {
    if i > 0 {
      sb.write_char(',')
    }
    sb.write_string(ids[i].to_string())
  }
  sb.write_char(']')
  sb.to_string()
}

///|
fn derive_demo_bytes(
  domain : Bytes,
  call_id : Int32,
  context : Bytes,
  label : Bytes,
) -> Bytes {
  @sha2.sha256(
    @kdf.concat_bytes([
      domain,
      b":",
      @kdf.i2osp(call_id, 4),
      b":",
      context,
      b":",
      label,
    ]),
  )
}

///|
fn flip_first_bit(data : Bytes) -> Bytes {
  let n = data.length()
  if n == 0 {
    return data
  }
  Bytes::makei(n, fn(i) {
    if i == 0 {
      (data[i].to_uint() ^ 0x01U).to_byte()
    } else {
      data[i]
    }
  })
}

///|
fn pp_error_code(err : @pp.PrivacyPassError) -> String {
  match err {
    @pp.InvalidTokenType(_) => "InvalidTokenType"
    @pp.InvalidLength(_) => "InvalidLength"
    @pp.InvalidChallenge(msg) => "InvalidChallenge:" + msg
    @pp.KeyIdMismatch => "KeyIdMismatch"
    @pp.DoubleSpend => "DuplicateToken"
    @pp.InvalidAuthenticator => "InvalidAuthenticator"
    @pp.ChallengeMismatch => "ChallengeMismatch"
    @pp.InvalidProof => "InvalidProof"
    @pp.EmptyBatch => "EmptyBatch"
    @pp.VoprfFailed(msg) => "VoprfFailed:" + msg
  }
}

///|
fn build_voprf_pp_json(
  ok_flag : Bool,
  suite_label : String,
  api_route : String,
  token_request_hex : String,
  dleq_proof_hex : String,
  proof_verified : Bool,
  tamper_blocked : Bool,
  redeem_first_ok : Bool,
  replay_blocked : Bool,
  authenticator_hex : String,
  error_msg : String,
) -> String {
  "{" +
  "\"ok\":" +
  json_bool(ok_flag) +
  ",\"suite\":" +
  json_quote(suite_label) +
  ",\"api_route\":" +
  json_quote(api_route) +
  ",\"token_request_hex\":" +
  json_quote(token_request_hex) +
  ",\"dleq_proof_hex\":" +
  json_quote(dleq_proof_hex) +
  ",\"proof_verified\":" +
  json_bool(proof_verified) +
  ",\"tamper_blocked\":" +
  json_bool(tamper_blocked) +
  ",\"redeem_first_ok\":" +
  json_bool(redeem_first_ok) +
  ",\"replay_blocked\":" +
  json_bool(replay_blocked) +
  ",\"authenticator_hex\":" +
  json_quote(authenticator_hex) +
  ",\"error\":" +
  json_quote(error_msg) +
  "}"
}

///|
/// Runs an end-to-end pure-MoonBit RFC 9497 VOPRF + RFC 9578 Privacy Pass
/// Type `0x0001` anonymous quota issuance & redemption demo.
///
/// Supported `suite_name` values: `"p384"` (RFC 9578 Type `0x0001` standard),
/// `"ristretto255"`, and `"p256"`.
/// - When `tamper_proof` is `true`, flips 1 bit in the issuer DLEQ proof `c`
///   to demonstrate client-side `InvalidProof` rejection before unblinding.
/// - When `test_double_spend` is `true`, replays the redeemed token against the
///   same `NonceRegistry` to demonstrate `DuplicateToken` (`DoubleSpend`) blocking.
#export_name("voprf_privacypass_demo")
pub fn voprf_privacypass_demo(
  suite_name : String,
  api_route : String,
  tamper_proof : Bool,
  test_double_spend : Bool,
) -> String {
  let effective_route = if api_route.length() == 0 {
    "/v1/chat/completions"
  } else {
    api_route
  }
  let (suite, suite_label) = match suite_name {
    "ristretto255" | "Ristretto255Sha512" | "ristretto255-SHA512" =>
      (@voprf.CipherSuite::Ristretto255Sha512, "ristretto255-SHA512")
    "p256" | "P256" | "P256Sha256" | "P256-SHA256" =>
      (@voprf.CipherSuite::P256Sha256, "P256-SHA256")
    "p384" | "P384" | "P384Sha384" | "P384-SHA384" =>
      (@voprf.CipherSuite::P384Sha384, "P384-SHA384")
    _ =>
      return build_voprf_pp_json(
        false, suite_name, effective_route, "", "", false, false, false, false, "",
        "UnknownSuite",
      )
  }
  let call_id = next_demo_id()
  let route_bytes = utf8_bytes(effective_route)
  let ctx_bytes = @kdf.concat_bytes([utf8_bytes(suite_label), b"|", route_bytes])
  let issuer_seed = derive_demo_bytes(
    b"voprf-pp", call_id, ctx_bytes, b"issuer",
  )
  let redemption_ctx = derive_demo_bytes(
    b"voprf-pp", call_id, ctx_bytes, b"redemption-ctx",
  )
  let nonce = derive_demo_bytes(b"voprf-pp", call_id, ctx_bytes, b"nonce")
  let blind_seed = derive_demo_bytes(b"voprf-pp", call_id, ctx_bytes, b"blind")
  let issue_seed = derive_demo_bytes(b"voprf-pp", call_id, ctx_bytes, b"issue")

  try {
    let issuer = @pp.Issuer::from_seed(
      suite, issuer_seed, b"moonvoprf-ai-quota-issuer",
    )
    let client = @pp.Client::new(suite, issuer.public_key())
    let registry = @pp.NonceRegistry::new()
    let challenge = @pp.TokenChallenge::new(
      b"quota.moonvoprf.dev", redemption_ctx, route_bytes,
    )
    let (req, req_state) = client.create_request(challenge, nonce, blind_seed)
    let token_request_hex = @kdf.hex_encode(req.encode())
    let resp = issuer.issue(req, issue_seed)

    if tamper_proof {
      let tampered_proof : @voprf.Proof = {
        c: flip_first_bit(resp.proof.c),
        s: resp.proof.s,
      }
      let tampered_resp : @pp.TokenResponse = {
        evaluated_msg: resp.evaluated_msg,
        proof: tampered_proof,
      }
      let proof_hex = @kdf.hex_encode(tampered_proof.to_bytes())
      let blocked = try {
        ignore(
          client.finalize_token(req_state, tampered_resp, issuer.public_key()),
        )
        false
      } catch {
        @pp.InvalidProof => true
        err =>
          return build_voprf_pp_json(
            false,
            suite_label,
            effective_route,
            token_request_hex,
            proof_hex,
            false,
            false,
            false,
            false,
            "",
            pp_error_code(err),
          )
      }
      return build_voprf_pp_json(
        blocked,
        suite_label,
        effective_route,
        token_request_hex,
        proof_hex,
        false,
        blocked,
        false,
        false,
        "",
        if blocked {
          "InvalidProof"
        } else {
          "TamperNotBlocked"
        },
      )
    }

    let proof_hex = @kdf.hex_encode(resp.proof.to_bytes())
    let token = client.finalize_token(req_state, resp, issuer.public_key())
    let auth_hex = @kdf.hex_encode(token.authenticator)
    issuer.verify_and_redeem(token, challenge, registry)

    if test_double_spend {
      let replay_blocked = try {
        issuer.verify_and_redeem(token, challenge, registry)
        false
      } catch {
        @pp.DoubleSpend => true
        err =>
          return build_voprf_pp_json(
            false,
            suite_label,
            effective_route,
            token_request_hex,
            proof_hex,
            true,
            false,
            true,
            false,
            auth_hex,
            pp_error_code(err),
          )
      }
      return build_voprf_pp_json(
        replay_blocked,
        suite_label,
        effective_route,
        token_request_hex,
        proof_hex,
        true,
        false,
        true,
        replay_blocked,
        auth_hex,
        if replay_blocked {
          "DuplicateToken"
        } else {
          "ReplayNotBlocked"
        },
      )
    }

    build_voprf_pp_json(
      true, suite_label, effective_route, token_request_hex, proof_hex, true, false,
      true, false, auth_hex, "",
    )
  } catch {
    err =>
      build_voprf_pp_json(
        false,
        suite_label,
        effective_route,
        "",
        "",
        false,
        false,
        false,
        false,
        "",
        pp_error_code(err),
      )
  }
}

///|
fn build_frost_json(
  ok_flag : Bool,
  suite_label : String,
  threshold : Int32,
  max_signers : Int32,
  group_pk_hex : String,
  signature_hex : String,
  signature_verified : Bool,
  inject_cheater : Bool,
  cheater_detected_ids : Array[Int32],
  error_msg : String,
) -> String {
  "{" +
  "\"ok\":" +
  json_bool(ok_flag) +
  ",\"suite\":" +
  json_quote(suite_label) +
  ",\"threshold\":" +
  threshold.to_string() +
  ",\"max_signers\":" +
  max_signers.to_string() +
  ",\"group_pk_hex\":" +
  json_quote(group_pk_hex) +
  ",\"signature_hex\":" +
  json_quote(signature_hex) +
  ",\"signature_verified\":" +
  json_bool(signature_verified) +
  ",\"inject_cheater\":" +
  json_bool(inject_cheater) +
  ",\"cheater_detected_ids\":" +
  json_int_array(cheater_detected_ids) +
  ",\"error\":" +
  json_quote(error_msg) +
  "}"
}

///|
fn[S, E] run_frost_threshold_suite(
  suite_label : String,
  ops : @frost.SuiteOps[S, E],
  message : String,
  inject_cheater : Bool,
  call_id : Int32,
) -> String {
  let threshold = 2
  let max_signers = 3
  let msg_bytes = utf8_bytes(message)
  let ctx_bytes = @kdf.concat_bytes([utf8_bytes(suite_label), b"|", msg_bytes])

  // 1. 3-Round Decentralized Pedersen DKG + Feldman VSS (2-of-3)
  let r1_secs : Array[@frost.DkgRound1Secret[S]] = []
  let r1_pkgs : Array[@frost.DkgRound1Package[S, E]] = []
  for id = 1; id <= max_signers; id = id + 1 {
    let seed = derive_demo_bytes(
      b"frost-dkg",
      call_id,
      ctx_bytes,
      @kdf.i2osp(id, 4),
    )
    let drbg = @frost.drbg_from_seed(seed)
    match @frost.dkg_part1(ops, id, max_signers, threshold, drbg) {
      Ok((sec, pkg)) => {
        r1_secs.push(sec)
        r1_pkgs.push(pkg)
      }
      Err(e) =>
        return build_frost_json(
          false,
          suite_label,
          threshold,
          max_signers,
          "",
          "",
          false,
          inject_cheater,
          [],
          Show::to_string(e),
        )
    }
  }

  let r2_secs : Array[@frost.DkgRound2Secret[S, E]] = []
  let inboxes : Array[Array[@frost.DkgRound2Package[S]]] = [[], [], []]
  for i = 0; i < max_signers; i = i + 1 {
    match @frost.dkg_part2(ops, r1_secs[i], r1_pkgs) {
      Ok((sec, out_pkgs)) => {
        r2_secs.push(sec)
        for j = 0; j < out_pkgs.length(); j = j + 1 {
          inboxes[out_pkgs[j].receiver - 1].push(out_pkgs[j])
        }
      }
      Err(e) =>
        return build_frost_json(
          false,
          suite_label,
          threshold,
          max_signers,
          "",
          "",
          false,
          inject_cheater,
          [],
          Show::to_string(e),
        )
    }
  }

  let kps : Array[@frost.KeyPackage[S, E]] = []
  let mut pub_opt : @frost.PublicKeyPackage[E]? = None
  for i = 0; i < max_signers; i = i + 1 {
    match @frost.dkg_part3(ops, r2_secs[i], r1_pkgs, inboxes[i]) {
      Ok((kp, pub_pkg)) => {
        kps.push(kp)
        pub_opt = Some(pub_pkg)
      }
      Err(e) =>
        return build_frost_json(
          false,
          suite_label,
          threshold,
          max_signers,
          "",
          "",
          false,
          inject_cheater,
          [],
          Show::to_string(e),
        )
    }
  }
  let pub_pkg = match pub_opt {
    Some(p) => p
    None =>
      return build_frost_json(
        false,
        suite_label,
        threshold,
        max_signers,
        "",
        "",
        false,
        inject_cheater,
        [],
        "DkgMissingPublicKeyPackage",
      )
  }
  let group_pk_hex = match (ops.serialize_element)(pub_pkg.verifying_key) {
    Ok(b) => @kdf.hex_encode(b)
    Err(e) =>
      return build_frost_json(
        false,
        suite_label,
        threshold,
        max_signers,
        "",
        "",
        false,
        inject_cheater,
        [],
        e,
      )
  }

  // 2. 2-Round Threshold Signing (Signers #1 and #2)
  let sign_drbg = @frost.drbg_from_seed(
    derive_demo_bytes(b"frost-sign", call_id, ctx_bytes, b"round1"),
  )
  let (n1, c1) = match @frost.commit(ops, kps[0].signing_share(), sign_drbg) {
    Ok(v) => v
    Err(e) =>
      return build_frost_json(
        false,
        suite_label,
        threshold,
        max_signers,
        group_pk_hex,
        "",
        false,
        inject_cheater,
        [],
        Show::to_string(e),
      )
  }
  let (n2, c2) = match @frost.commit(ops, kps[1].signing_share(), sign_drbg) {
    Ok(v) => v
    Err(e) =>
      return build_frost_json(
        false,
        suite_label,
        threshold,
        max_signers,
        group_pk_hex,
        "",
        false,
        inject_cheater,
        [],
        Show::to_string(e),
      )
  }
  let comms : Array[@frost.CommitmentEntry[E]] = [
    @frost.CommitmentEntry::new(1, c1),
    @frost.CommitmentEntry::new(2, c2),
  ]
  let s1 = match @frost.sign(ops, kps[0], n1, msg_bytes, comms) {
    Ok(v) => v
    Err(e) =>
      return build_frost_json(
        false,
        suite_label,
        threshold,
        max_signers,
        group_pk_hex,
        "",
        false,
        inject_cheater,
        [],
        Show::to_string(e),
      )
  }
  let s2 = match @frost.sign(ops, kps[1], n2, msg_bytes, comms) {
    Ok(v) => v
    Err(e) =>
      return build_frost_json(
        false,
        suite_label,
        threshold,
        max_signers,
        group_pk_hex,
        "",
        false,
        inject_cheater,
        [],
        Show::to_string(e),
      )
  }

  if inject_cheater {
    let bad_s2 : @frost.SignatureShare[S] = {
      identifier: 2,
      share: (ops.scalar_add)(s2.share, (ops.scalar_one)()),
    }
    return match
      @frost.aggregate(ops, comms, msg_bytes, pub_pkg, [s1, bad_s2]) {
      Err(@frost.FrostError::CheaterDetected(ids)) =>
        build_frost_json(
          true,
          suite_label,
          threshold,
          max_signers,
          group_pk_hex,
          "",
          false,
          true,
          ids,
          "CheaterDetected(" + json_int_array(ids) + ")",
        )
      Err(e) =>
        build_frost_json(
          false,
          suite_label,
          threshold,
          max_signers,
          group_pk_hex,
          "",
          false,
          true,
          [],
          Show::to_string(e),
        )
      Ok(_) =>
        build_frost_json(
          false,
          suite_label,
          threshold,
          max_signers,
          group_pk_hex,
          "",
          false,
          true,
          [],
          "CheaterNotDetected",
        )
    }
  }

  let sig = match @frost.aggregate(ops, comms, msg_bytes, pub_pkg, [s1, s2]) {
    Ok(v) => v
    Err(e) =>
      return build_frost_json(
        false,
        suite_label,
        threshold,
        max_signers,
        group_pk_hex,
        "",
        false,
        false,
        [],
        Show::to_string(e),
      )
  }
  let sig_bytes = match @frost.serialize_signature(ops, sig) {
    Ok(v) => v
    Err(e) =>
      return build_frost_json(
        false,
        suite_label,
        threshold,
        max_signers,
        group_pk_hex,
        "",
        false,
        false,
        [],
        Show::to_string(e),
      )
  }
  let sig_dec = match @frost.deserialize_signature(ops, sig_bytes) {
    Ok(v) => v
    Err(e) =>
      return build_frost_json(
        false,
        suite_label,
        threshold,
        max_signers,
        group_pk_hex,
        @kdf.hex_encode(sig_bytes),
        false,
        false,
        [],
        Show::to_string(e),
      )
  }
  let verified = match
    @frost.prime_order_verify(ops, msg_bytes, sig_dec, pub_pkg.verifying_key) {
    Ok(v) => v
    Err(e) =>
      return build_frost_json(
        false,
        suite_label,
        threshold,
        max_signers,
        group_pk_hex,
        @kdf.hex_encode(sig_bytes),
        false,
        false,
        [],
        Show::to_string(e),
      )
  }
  build_frost_json(
    verified,
    suite_label,
    threshold,
    max_signers,
    group_pk_hex,
    @kdf.hex_encode(sig_bytes),
    verified,
    false,
    [],
    if verified {
      ""
    } else {
      "SignatureVerificationFailed"
    },
  )
}

///|
/// Runs an end-to-end pure-MoonBit RFC 9591 FROST 2-of-3 decentralized
/// 3-round Pedersen DKG + Feldman VSS + 2-round threshold signing (signers 1 & 2)
/// + signature aggregation + `prime_order_verify` demo.
///
/// Supported `suite_name` values: `"ristretto255"` and `"p256"`.
/// When `inject_cheater` is `true`, corrupts signer 2's signature share so
/// aggregation triggers RFC 9591 §5.4 Identifiable Abort (`CheaterDetected([2])`).
#export_name("frost_threshold_demo")
pub fn frost_threshold_demo(
  suite_name : String,
  message : String,
  inject_cheater : Bool,
) -> String {
  let call_id = next_demo_id()
  match suite_name {
    "ristretto255"
    | "FROST-RISTRETTO255-SHA512"
    | "Ristretto255Sha512"
    | "ristretto255-SHA512" =>
      run_frost_threshold_suite(
        "FROST-RISTRETTO255-SHA512",
        @frost.ristretto255_sha512(),
        message,
        inject_cheater,
        call_id,
      )
    "p256" | "P256" | "FROST-P256-SHA256" | "P256Sha256" | "P256-SHA256" =>
      run_frost_threshold_suite(
        "FROST-P256-SHA256",
        @frost.p256_sha256(),
        message,
        inject_cheater,
        call_id,
      )
    _ =>
      build_frost_json(
        false,
        suite_name,
        2,
        3,
        "",
        "",
        false,
        inject_cheater,
        [],
        "UnknownSuite",
      )
  }
}

// ============================================================================
// Stateful RFC 9578 Privacy Pass HTTP Gateway Helpers
// ============================================================================

///|
fn parse_pp_suite(suite : String) -> Result[@voprf.CipherSuite, String] {
  match suite {
    "p384" | "P384" | "P384Sha384" | "P384-SHA384" =>
      // RFC 9578 Type 0x0001 tokens are fixed to the standard
      // VOPRF(P-384, SHA-384) suite; it is the default Privacy Pass suite.
      Ok(@voprf.CipherSuite::P384Sha384)
    "ristretto255" | "Ristretto255Sha512" | "ristretto255-SHA512" =>
      Ok(@voprf.CipherSuite::Ristretto255Sha512)
    "p256" | "P256" | "P256Sha256" | "P256-SHA256" =>
      Ok(@voprf.CipherSuite::P256Sha256)
    _ => Err("UnknownSuite")
  }
}

///|
/// Initializes a stateful RFC 9578 Privacy Pass Type `0x0001` Issuer paired with
/// an anti-double-spend `NonceRegistry` for HTTP gateway workflows.
/// Returns `"OK:<issuer_handle>|<public_key_hex>|<token_key_id_hex>"`.
#export_name("pp_issuer_init")
pub fn pp_issuer_init(
  suite : String,
  seed_hex : String,
  key_info : String,
) -> String {
  let s = match parse_pp_suite(suite) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let seed = match decode_hex(seed_hex, "seed") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  try {
    let issuer = @pp.Issuer::from_seed(s, seed, utf8_bytes(key_info))
    let handle = alloc_handle()
    pp_issuers.set(handle, (issuer, @pp.NonceRegistry::new()))
    ok(
      handle.to_string() +
      "|" +
      @kdf.hex_encode(issuer.public_key()) +
      "|" +
      @kdf.hex_encode(issuer.token_key_id()),
    )
  } catch {
    e => err(pp_error_code(e))
  }
}

///|
/// Blinds a fresh 32-byte `nonce` and RFC 9577 `TokenChallenge` into a wire
/// `TokenRequest` and stores single-use client blinding state under a handle.
/// Returns `"OK:<req_handle>|<token_request_hex>|<challenge_digest_hex>"`.
#export_name("pp_client_request")
pub fn pp_client_request(
  suite : String,
  issuer_pk_hex : String,
  issuer_name : String,
  redemption_ctx_hex : String,
  origin_info : String,
  nonce_hex : String,
  blind_seed_hex : String,
) -> String {
  let s = match parse_pp_suite(suite) {
    Ok(v) => v
    Err(e) => return err(e)
  }
  let issuer_pk = match decode_hex(issuer_pk_hex, "issuer_pk") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let redemption_ctx = match decode_hex(redemption_ctx_hex, "redemption_ctx") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let nonce = match decode_hex(nonce_hex, "nonce") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let blind_seed = match decode_hex(blind_seed_hex, "blind_seed") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  try {
    let client = @pp.Client::new(s, issuer_pk)
    let challenge = @pp.TokenChallenge::new(
      utf8_bytes(issuer_name),
      redemption_ctx,
      utf8_bytes(origin_info),
    )
    let digest = challenge.context_digest()
    let (req, state) = client.create_request(challenge, nonce, blind_seed)
    let handle = alloc_handle()
    pp_client_sessions.set(handle, (s, client, issuer_pk, state))
    ok(
      handle.to_string() +
      "|" +
      @kdf.hex_encode(req.encode()) +
      "|" +
      @kdf.hex_encode(digest),
    )
  } catch {
    e => err(pp_error_code(e))
  }
}

///|
/// Blindly evaluates a wire-encoded RFC 9578 `TokenRequest` using a persistent
/// `issuer_handle` and produces a DLEQ-verifiable `TokenResponse`.
/// Returns `"OK:<token_response_hex>|<dleq_proof_hex>"`.
#export_name("pp_issuer_issue")
pub fn pp_issuer_issue(
  issuer_handle : String,
  token_request_hex : String,
  issue_seed_hex : String,
) -> String {
  let id = match parse_handle(issuer_handle) {
    Some(v) => v
    None => return err("InvalidHandle")
  }
  let (issuer, _registry) = match pp_issuers.get(id) {
    Some(entry) => entry
    None => return err("InvalidHandle")
  }
  let req_bytes = match decode_hex(token_request_hex, "token_request") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let issue_seed = match decode_hex(issue_seed_hex, "issue_seed") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  try {
    let req = @pp.TokenRequest::decode(issuer.suite(), req_bytes)
    let resp = issuer.issue(req, issue_seed)
    ok(
      @kdf.hex_encode(resp.encode()) +
      "|" +
      @kdf.hex_encode(resp.proof.to_bytes()),
    )
  } catch {
    e => err(pp_error_code(e))
  }
}

///|
/// Verifies the Issuer's DLEQ proof, unblinds the evaluation, and consumes the
/// single-use `req_handle` to return a ready-to-redeem RFC 9578 `Token`.
/// Returns `"OK:<token_hex>|<authenticator_hex>|<nonce_hex>"`.
#export_name("pp_client_finalize")
pub fn pp_client_finalize(
  req_handle : String,
  token_response_hex : String,
) -> String {
  let id = match parse_handle(req_handle) {
    Some(v) => v
    None => return err("InvalidHandle")
  }
  let (s, client, issuer_pk, state) = match pp_client_sessions.get(id) {
    Some(entry) => {
      pp_client_sessions.remove(id)
      entry
    }
    None => return err("InvalidHandle")
  }
  let resp_bytes = match decode_hex(token_response_hex, "token_response") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  try {
    let resp = @pp.TokenResponse::decode(s, resp_bytes)
    let token = client.finalize_token(state, resp, issuer_pk)
    ok(
      @kdf.hex_encode(token.encode()) +
      "|" +
      @kdf.hex_encode(token.authenticator) +
      "|" +
      @kdf.hex_encode(token.nonce),
    )
  } catch {
    e => err(pp_error_code(e))
  }
}

///|
/// Verifies a presented wire-encoded RFC 9578 `Token` against `TokenChallenge`
/// and atomically marks its nonce spent in the issuer's persistent
/// `NonceRegistry`, rejecting replays with `"ERR:DuplicateToken"`.
/// Returns `"OK:<spent_count>|<nonce_hex>"`.
#export_name("pp_gateway_redeem")
pub fn pp_gateway_redeem(
  issuer_handle : String,
  token_hex : String,
  issuer_name : String,
  redemption_ctx_hex : String,
  origin_info : String,
) -> String {
  let id = match parse_handle(issuer_handle) {
    Some(v) => v
    None => return err("InvalidHandle")
  }
  let (issuer, registry) = match pp_issuers.get(id) {
    Some(entry) => entry
    None => return err("InvalidHandle")
  }
  let token_bytes = match decode_hex(token_hex, "token") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  let redemption_ctx = match decode_hex(redemption_ctx_hex, "redemption_ctx") {
    Ok(b) => b
    Err(e) => return err(e)
  }
  try {
    let token = @pp.Token::decode(issuer.suite(), token_bytes)
    let challenge = @pp.TokenChallenge::new(
      utf8_bytes(issuer_name),
      redemption_ctx,
      utf8_bytes(origin_info),
    )
    issuer.verify_and_redeem(token, challenge, registry)
    ok(registry.count().to_string() + "|" + @kdf.hex_encode(token.nonce))
  } catch {
    e => err(pp_error_code(e))
  }
}
