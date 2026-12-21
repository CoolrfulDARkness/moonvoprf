///|
/// Native MoonBit Async HTTP/TCP Authentication & Privacy Pass Quota Gateway
/// built over `moonbitlang/async/http` + `moonbitlang/async/socket` consuming
/// the published zero-dependency `CoolrfulDARkness/moonvoprf` package.
///
/// Endpoints:
/// - `GET  /health`
/// - `POST /opaque/register/start`   body: `username|reg_req_hex`
/// - `POST /opaque/register/finish`  body: `username|record_hex`
/// - `POST /opaque/login/start`      body: `username|ke1_hex`
/// - `POST /opaque/login/finish`     body: `session_id|ke3_hex`
/// - `GET  /privacypass/public-key`
/// - `POST /privacypass/issue`       body: `token_request_hex`
/// - `POST /api/ai-quota`            body: `token_hex`

///|
/// DEMO-ONLY deterministic byte generator for reproducible loopback tests.
/// Production deployments MUST inject OS CSPRNG bytes for all seeds and nonces.
fn det_bytes32(tag : Int32, step : Int32) -> Bytes {
  Bytes::makei(32, fn(i) {
    ((tag * 31 + step * 17 + i * 13 + 7) & 0xFF).to_byte()
  })
}

///|
let max_http_body_bytes : Int32 = 65536

///|
fn split_two(s : String) -> (String, String)? {
  let len = s.length()
  let mut sep = -1
  for i = 0; i < len; i = i + 1 {
    if s.code_unit_at(i).to_int() == 124 {
      sep = i
      break
    }
  }
  if sep < 0 {
    return None
  }
  Some((s.unsafe_substring(start=0, end=sep), s.unsafe_substring(start=sep + 1, end=len)))
}

///|
pub struct AuthGateway {
  priv opaque_cfg : @opaque.Config
  priv server_setup : @opaque.ServerSetup
  priv server_id : Bytes
  priv records : Map[String, @opaque.RegistrationRecord]
  priv pending_logins : Map[String, @opaque.ServerLoginState]
  priv pp_issuer : @pp.Issuer
  priv pp_registry : @pp.NonceRegistry
  priv pp_issuer_name : String
  priv pp_redemption_ctx : Bytes
  priv pp_origin_info : String
  priv mut counter : Int32
}

///|
pub fn AuthGateway::new(
  opaque_suite : @opaque.CipherSuite,
  pp_suite : @voprf.CipherSuite,
  seed_tag : Int32,
) -> AuthGateway raise {
  let opaque_cfg = @opaque.Config::new(
    opaque_suite,
    b"moonvoprf-native-async-v1",
    @opaque.Ksf::Identity,
  )
  let server_setup = match
    @opaque.ServerSetup::from_seed(opaque_suite, det_bytes32(seed_tag, 1)) {
    Ok(s) => s
    Err(_) => fail("ServerSetup::from_seed failed")
  }
  let pp_issuer = @moonvoprf.new_issuer(
    pp_suite,
    det_bytes32(seed_tag, 2),
    b"moonvoprf-native-async-pp-issuer",
  )
  {
    opaque_cfg,
    server_setup,
    server_id: b"auth.async.moonvoprf.dev",
    records: Map([]),
    pending_logins: Map([]),
    pp_issuer,
    pp_registry: @moonvoprf.new_nonce_registry(),
    pp_issuer_name: "quota.async.moonvoprf.dev",
    pp_redemption_ctx: det_bytes32(seed_tag, 3),
    pp_origin_info: "/v1/chat/completions",
    counter: 1,
  }
}

///|
fn AuthGateway::next_id(self : AuthGateway) -> Int32 {
  let id = self.counter
  self.counter = id + 1
  id
}

///|
fn AuthGateway::handle_request(
  self : AuthGateway,
  meth : @http.RequestMethod,
  path : String,
  body : String,
) -> (Int32, String, String) {
  match (meth, path) {
    (@http.Get, "/health") => (200, "OK", "ok")
    (@http.Get, "/privacypass/public-key") => {
      let payload = @kdf.hex_encode(self.pp_issuer.public_key()) +
        "|" +
        self.pp_issuer_name +
        "|" +
        @kdf.hex_encode(self.pp_redemption_ctx) +
        "|" +
        self.pp_origin_info
      (200, "OK", payload)
    }
    (@http.Post, "/opaque/register/start") => {
      let (username, req_hex) = match split_two(body) {
        Some(p) => p
        None => return (400, "Bad Request", "ERR:BadFormat")
      }
      if self.records.get(username) is Some(_) {
        return (409, "Conflict", "ERR:UserAlreadyRegistered")
      }
      let req_bytes = match @kdf.hex_decode(req_hex) {
        Some(b) => b
        None => return (400, "Bad Request", "ERR:InvalidHex")
      }
      let req = match
        @opaque.RegistrationRequest::from_bytes(
          self.opaque_cfg.suite(),
          req_bytes,
        ) {
        Ok(r) => r
        Err(_) => return (400, "Bad Request", "ERR:InvalidRequest")
      }
      match
        @opaque.create_registration_response(
          self.opaque_cfg,
          self.server_setup,
          req,
          @utf8.encode(username),
        ) {
        Ok(resp) => (200, "OK", @kdf.hex_encode(resp.to_bytes()))
        Err(_) => (400, "Bad Request", "ERR:RegisterStartFailed")
      }
    }
    (@http.Post, "/opaque/register/finish") => {
      let (username, rec_hex) = match split_two(body) {
        Some(p) => p
        None => return (400, "Bad Request", "ERR:BadFormat")
      }
      if self.records.get(username) is Some(_) {
        return (409, "Conflict", "ERR:UserAlreadyRegistered")
      }
      let rec_bytes = match @kdf.hex_decode(rec_hex) {
        Some(b) => b
        None => return (400, "Bad Request", "ERR:InvalidHex")
      }
      let record = match
        @opaque.RegistrationRecord::from_bytes(
          self.opaque_cfg.suite(),
          rec_bytes,
        ) {
        Ok(r) => r
        Err(_) => return (400, "Bad Request", "ERR:InvalidRecord")
      }
      self.records.set(username, record)
      (201, "Created", "OK:registered")
    }
    (@http.Post, "/opaque/login/start") => {
      let (username, ke1_hex) = match split_two(body) {
        Some(p) => p
        None => return (400, "Bad Request", "ERR:BadFormat")
      }
      let ke1_bytes = match @kdf.hex_decode(ke1_hex) {
        Some(b) => b
        None => return (400, "Bad Request", "ERR:InvalidHex")
      }
      let ke1 = match
        @opaque.KE1::from_bytes(self.opaque_cfg.suite(), ke1_bytes) {
        Ok(k) => k
        Err(_) => return (400, "Bad Request", "ERR:InvalidKE1")
      }
      let seq = self.next_id()
      let sid = "s" + seq.to_string()
      let user_bytes = @utf8.encode(username)
      match self.records.get(username) {
        Some(record) =>
          match
            @opaque.generate_ke2(
              self.opaque_cfg,
              self.server_setup,
              Some(self.server_id),
              Some(user_bytes),
              record,
              user_bytes,
              ke1,
              det_bytes32(seq, 11),
              det_bytes32(seq, 12),
              det_bytes32(seq, 13),
            ) {
            Ok((st, ke2)) => {
              self.pending_logins.set(sid, st)
              (200, "OK", sid + "|" + @kdf.hex_encode(ke2.to_bytes()))
            }
            Err(_) => (500, "Internal Server Error", "ERR:GenerateKE2Failed")
          }
        None =>
          // RFC 9807 Section 6.3.2.2 anti-enumeration indistinguishable Fake KE2
          match
            @opaque.generate_ke2_for_unknown_user(
              self.opaque_cfg,
              self.server_setup,
              Some(self.server_id),
              Some(user_bytes),
              user_bytes,
              ke1,
              det_bytes32(seq, 19),
            ) {
            Ok((st, fake_ke2)) => {
              self.pending_logins.set(sid, st)
              (200, "OK", sid + "|" + @kdf.hex_encode(fake_ke2.to_bytes()))
            }
            Err(_) => (500, "Internal Server Error", "ERR:FakeKE2Failed")
          }
      }
    }
    (@http.Post, "/opaque/login/finish") => {
      let (sid, ke3_hex) = match split_two(body) {
        Some(p) => p
        None => return (400, "Bad Request", "ERR:BadFormat")
      }
      let st = match self.pending_logins.get(sid) {
        Some(s) => {
          self.pending_logins.remove(sid)
          s
        }
        None => return (401, "Unauthorized", "ERR:UnknownSession")
      }
      let ke3_bytes = match @kdf.hex_decode(ke3_hex) {
        Some(b) => b
        None => return (400, "Bad Request", "ERR:InvalidHex")
      }
      let ke3 = match
        @opaque.KE3::from_bytes(self.opaque_cfg.suite(), ke3_bytes) {
        Ok(k) => k
        Err(_) => return (400, "Bad Request", "ERR:InvalidKE3")
      }
      match @opaque.server_finish(st, ke3) {
        Ok(session_key) => (200, "OK", @kdf.hex_encode(session_key))
        Err(_) => (401, "Unauthorized", "ERR:InvalidClientMac")
      }
    }
    (@http.Post, "/privacypass/issue") => {
      let req_bytes = match @kdf.hex_decode(body) {
        Some(b) => b
        None => return (400, "Bad Request", "ERR:InvalidHex")
      }
      let seq = self.next_id()
      let res = try {
        let req = @pp.TokenRequest::decode(self.pp_issuer.suite(), req_bytes)
        let resp = self.pp_issuer.issue(req, det_bytes32(seq, 23))
        (200, "OK", @kdf.hex_encode(resp.encode()))
      } catch {
        _ => (400, "Bad Request", "ERR:IssueFailed")
      }
      res
    }
    (@http.Post, "/api/ai-quota") => {
      let token_bytes = match @kdf.hex_decode(body) {
        Some(b) => b
        None => return (400, "Bad Request", "ERR:InvalidHex")
      }
      let res = try {
        let token = @pp.Token::decode(self.pp_issuer.suite(), token_bytes)
        let challenge = @pp.TokenChallenge::new(
          @utf8.encode(self.pp_issuer_name),
          self.pp_redemption_ctx,
          @utf8.encode(self.pp_origin_info),
        )
        self.pp_issuer.verify_and_redeem(token, challenge, self.pp_registry)
        (200, "OK", "granted|" + self.pp_registry.count().to_string())
      } catch {
        @pp.DoubleSpend => (409, "Conflict", "ERR:DuplicateToken")
        @pp.InvalidAuthenticator =>
          (401, "Unauthorized", "ERR:InvalidAuthenticator")
        _ => (401, "Unauthorized", "ERR:InvalidToken")
      }
      res
    }
    _ => (404, "Not Found", "ERR:NotFound")
  }
}

///|
pub async fn AuthGateway::bind(host_port : String) -> @http.Server {
  @http.Server::Server(@socket.Addr::parse(host_port))
}

///|
pub async fn AuthGateway::serve(
  self : AuthGateway,
  server : @http.Server,
) -> Unit {
  server.run_forever(async fn(req, body_reader, conn) {
    let chunks : Array[Bytes] = []
    let mut total = 0
    let mut too_large = false
    while true {
      match body_reader.read_some(max_len=max_http_body_bytes + 1 - total) {
        None => break
        Some(chunk) => {
          total = total + chunk.length()
          if total > max_http_body_bytes {
            too_large = true
            break
          }
          chunks.push(chunk)
        }
      }
    }
    if too_large {
      conn.send_response(413, "Payload Too Large")
      conn.write("ERR:PayloadTooLarge")
      conn.end_response()
      return
    }
    let body_bytes = @kdf.concat_bytes(chunks)
    let body_text = @utf8.decode(body_bytes) catch {
      _ => {
        conn.send_response(400, "Bad Request")
        conn.write("ERR:InvalidUtf8")
        conn.end_response()
        return
      }
    }
    let (code, reason, resp_body) = self.handle_request(
      req.meth,
      req.path,
      body_text,
    )
    conn.send_response(code, reason)
    conn.write(resp_body)
    conn.end_response()
  })
}
