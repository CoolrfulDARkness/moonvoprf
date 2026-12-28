///|
/// RFC 9578 §6 Type `0x0002` Privacy Pass Publicly Verifiable Tokens
/// (Blind RSA 2048-bit, RFC 9474 `RSABSSA-SHA384-PSS-Deterministic` and
/// `RSABSSA-SHA384-PSSZERO-Deterministic`).

///|
pub const BLIND_RSA_NK : Int32 = 256

///|
pub const BLIND_RSA_REQUEST_LEN : Int32 = 3 + 256

///|
pub const BLIND_RSA_RESPONSE_LEN : Int32 = 256

///|
pub const BLIND_RSA_TOKEN_LEN : Int32 = 2 + 32 + 32 + 32 + 256

///|
pub const BLIND_RSA_SALT_LEN : Int32 = 48

///|
fn rsa_to_pp(err : @rsa.RsaError) -> PrivacyPassError {
  match err {
    @rsa.InvalidLength(n) => InvalidLength(n)
    @rsa.InvalidSignature => InvalidAuthenticator
    @rsa.InvalidInput => InvalidProof
    @rsa.MessageTooLong => InvalidLength(0)
    @rsa.EncodingError => InvalidProof
    @rsa.BlindingError => InvalidProof
    @rsa.SigningFailure => VoprfFailed("RSA signing failure")
    @rsa.InvalidKey(msg) => VoprfFailed("RSA invalid key: " + msg)
    @rsa.UnsupportedKeySize(bits) =>
      VoprfFailed("RSA unsupported key size: " + bits.to_string())
  }
}

///|
/// RFC 9578 §6.2 `TokenResponse` for Type `0x0002` (256-byte blind signature).
#derive(Debug, Eq)
pub(all) struct BlindRsaTokenResponse {
  blind_sig : Bytes
}

///|
pub fn BlindRsaTokenResponse::encode(self : BlindRsaTokenResponse) -> Bytes {
  self.blind_sig
}

///|
pub fn BlindRsaTokenResponse::decode(
  data : Bytes,
) -> BlindRsaTokenResponse raise PrivacyPassError {
  if data.length() != BLIND_RSA_NK {
    raise InvalidLength(data.length())
  }
  { blind_sig: data, }
}

///|
/// RFC 9578 §6 Type `0x0002` Issuer holding a 2048-bit RSA private key.
/// Abstract type: private key material is never exposed; use `public_key()`
/// and `token_key_id()` for public metadata.
struct BlindRsaIssuer {
  sk : @rsa.RsaPrivateKey
  pk : @rsa.RsaPublicKey
  key_id : Bytes
}

///|
fn validate_blind_rsa_public_key(
  pk : @rsa.RsaPublicKey,
) -> Unit raise PrivacyPassError {
  if pk.modulus_len() != BLIND_RSA_NK {
    raise InvalidLength(pk.modulus_len())
  }
  if pk.modulus_bits() != 2048 {
    raise VoprfFailed("Blind RSA modulus must be exactly 2048 bits")
  }
}

///|
pub fn BlindRsaIssuer::from_pkcs8_der(
  der : Bytes,
) -> BlindRsaIssuer raise PrivacyPassError {
  let sk = @rsa.RsaPrivateKey::from_pkcs8_der(der) catch {
    err => raise rsa_to_pp(err)
  }
  let pk = sk.public_key()
  validate_blind_rsa_public_key(pk)
  { sk, pk, key_id: pk.token_key_id(), }
}

///|
pub fn BlindRsaIssuer::from_pkcs8_pem(
  pem : Bytes,
) -> BlindRsaIssuer raise PrivacyPassError {
  let sk = @rsa.RsaPrivateKey::from_pkcs8_pem(pem) catch {
    err => raise rsa_to_pp(err)
  }
  let pk = sk.public_key()
  validate_blind_rsa_public_key(pk)
  { sk, pk, key_id: pk.token_key_id(), }
}

///|
pub fn BlindRsaIssuer::public_key(self : BlindRsaIssuer) -> Bytes {
  self.pk.spki_der()
}

///|
pub fn BlindRsaIssuer::token_key_id(self : BlindRsaIssuer) -> Bytes {
  self.key_id
}

///|
pub fn BlindRsaIssuer::truncated_token_key_id(self : BlindRsaIssuer) -> Byte {
  self.key_id[TOKEN_KEY_ID_LEN - 1]
}

///|
/// RFC 9578 §6.2: validates a Type `0x0002` `TokenRequest` and returns the
/// 256-byte `BlindSign(skI, blinded_msg)` response. `drbg` supplies the fresh
/// RFC 9474 §7.1 blinding scalar for the private-key operation.
pub fn BlindRsaIssuer::issue(
  self : BlindRsaIssuer,
  req : TokenRequest,
  drbg : @kdf.Drbg,
) -> BlindRsaTokenResponse raise PrivacyPassError {
  if req.token_type != TOKEN_TYPE_BLIND_RSA {
    raise InvalidTokenType(req.token_type)
  }
  if req.truncated_token_key_id != self.truncated_token_key_id() {
    raise KeyIdMismatch
  }
  if req.blinded_msg.length() != BLIND_RSA_NK {
    raise InvalidLength(req.blinded_msg.length())
  }
  let blind_sig = @rsa.rsabssa_blind_sign(self.sk, req.blinded_msg, drbg) catch {
    err => raise rsa_to_pp(err)
  }
  { blind_sig, }
}

///|
pub fn BlindRsaIssuer::issue_batch(
  self : BlindRsaIssuer,
  reqs : Array[TokenRequest],
  drbg : @kdf.Drbg,
) -> Array[BlindRsaTokenResponse] raise PrivacyPassError {
  if reqs.length() == 0 {
    raise EmptyBatch
  }
  if reqs.length() > 65535 {
    raise InvalidLength(reqs.length())
  }
  let out : Array[BlindRsaTokenResponse] = Array(capacity=reqs.length())
  for i = 0; i < reqs.length(); i = i + 1 {
    out.push(self.issue(reqs[i], drbg))
  }
  out
}

///|
pub fn BlindRsaIssuer::verify_token(
  self : BlindRsaIssuer,
  token : Token,
  challenge : TokenChallenge,
) -> Bool raise PrivacyPassError {
  verify_blind_rsa_token(self.pk.spki_der(), token, challenge)
}

///|
/// Verifies a Type `0x0002` token and atomically records its nonce in
/// `spent_nonces` to prevent double-spend. Signature verification happens
/// before the nonce is marked spent.
pub fn BlindRsaIssuer::verify_and_redeem(
  self : BlindRsaIssuer,
  token : Token,
  challenge : TokenChallenge,
  spent_nonces : NonceRegistry,
) -> Unit raise PrivacyPassError {
  if !self.verify_token(token, challenge) {
    raise InvalidAuthenticator
  }
  if !spent_nonces.mark_spent(token.nonce) {
    raise DoubleSpend
  }
}

///|
/// Client-side state held between `create_request` and `finalize_token`.
/// `Debug` output redacts the nonce, token input, and blinding inverse.
#derive(Eq)
struct BlindRsaClientState {
  token_type : UInt32
  nonce : Bytes
  challenge_digest : Bytes
  token_key_id : Bytes
  msg : Bytes
  inv : Bytes
  salt_len : Int32
}

///|
pub impl Debug for BlindRsaClientState with fn to_repr(self) {
  Repr::record({
    "token_type": Repr::integer(self.token_type.to_string()),
    "salt_len": Repr::integer(self.salt_len.to_string()),
    "nonce": Repr::string("<redacted>"),
    "challenge_digest": Repr::string("<redacted>"),
    "token_key_id": Repr::string("<redacted>"),
    "msg": Repr::string("<redacted>"),
    "inv": Repr::string("<redacted>"),
  })
}

///|
/// RFC 9578 §6 Type `0x0002` Client holding the Issuer's RSASSA-PSS SPKI key.
pub struct BlindRsaClient {
  pk : @rsa.RsaPublicKey
  key_id : Bytes
}

///|
pub fn BlindRsaClient::new(
  issuer_pk_spki : Bytes,
) -> BlindRsaClient raise PrivacyPassError {
  let pk = @rsa.RsaPublicKey::from_spki_der(issuer_pk_spki) catch {
    err => raise rsa_to_pp(err)
  }
  validate_blind_rsa_public_key(pk)
  { pk, key_id: pk.token_key_id(), }
}

///|
pub fn BlindRsaClient::public_key(self : BlindRsaClient) -> Bytes {
  self.pk.spki_der()
}

///|
pub fn BlindRsaClient::token_key_id(self : BlindRsaClient) -> Bytes {
  self.key_id
}

///|
/// RFC 9578 §6.1 `Blind` with caller-supplied salt and blind scalar.
/// RFC 9578 §6.4/§6.5 require SHA-384 with a 48-byte salt, so `salt` must be
/// exactly 48 bytes; `blind` must be 256 bytes.
pub fn BlindRsaClient::create_request(
  self : BlindRsaClient,
  challenge : TokenChallenge,
  nonce : Bytes,
  salt : Bytes,
  blind : Bytes,
) -> (TokenRequest, BlindRsaClientState) raise PrivacyPassError {
  if challenge.token_type != TOKEN_TYPE_BLIND_RSA {
    raise InvalidTokenType(challenge.token_type)
  }
  if nonce.length() != NONCE_LEN {
    raise InvalidLength(nonce.length())
  }
  if salt.length() != BLIND_RSA_SALT_LEN {
    raise InvalidLength(salt.length())
  }
  if blind.length() != BLIND_RSA_NK {
    raise InvalidLength(blind.length())
  }
  let challenge_digest = challenge.context_digest()
  let token_input = compute_token_input(
    TOKEN_TYPE_BLIND_RSA,
    nonce,
    challenge_digest,
    self.key_id,
  )
  let (blinded_msg, inv) = @rsa.rsabssa_blind_with_randomness(
    self.pk,
    token_input,
    salt,
    blind,
  ) catch {
    err => raise rsa_to_pp(err)
  }
  let req : TokenRequest = {
    token_type: TOKEN_TYPE_BLIND_RSA,
    truncated_token_key_id: self.key_id[TOKEN_KEY_ID_LEN - 1],
    blinded_msg,
  }
  let state : BlindRsaClientState = {
    token_type: TOKEN_TYPE_BLIND_RSA,
    nonce,
    challenge_digest,
    token_key_id: self.key_id,
    msg: token_input,
    inv,
    salt_len: salt.length(),
  }
  (req, state)
}

///|
/// RFC 9578 §6.1 `Blind` with fresh salt and blind scalar drawn from `drbg`.
pub fn BlindRsaClient::create_request_random(
  self : BlindRsaClient,
  challenge : TokenChallenge,
  nonce : Bytes,
  drbg : @kdf.Drbg,
) -> (TokenRequest, BlindRsaClientState) raise PrivacyPassError {
  if challenge.token_type != TOKEN_TYPE_BLIND_RSA {
    raise InvalidTokenType(challenge.token_type)
  }
  if nonce.length() != NONCE_LEN {
    raise InvalidLength(nonce.length())
  }
  let challenge_digest = challenge.context_digest()
  let token_input = compute_token_input(
    TOKEN_TYPE_BLIND_RSA,
    nonce,
    challenge_digest,
    self.key_id,
  )
  let (blinded_msg, inv) = @rsa.rsabssa_blind(
    self.pk,
    token_input,
    BLIND_RSA_SALT_LEN,
    drbg,
  ) catch {
    err => raise rsa_to_pp(err)
  }
  let req : TokenRequest = {
    token_type: TOKEN_TYPE_BLIND_RSA,
    truncated_token_key_id: self.key_id[TOKEN_KEY_ID_LEN - 1],
    blinded_msg,
  }
  let state : BlindRsaClientState = {
    token_type: TOKEN_TYPE_BLIND_RSA,
    nonce,
    challenge_digest,
    token_key_id: self.key_id,
    msg: token_input,
    inv,
    salt_len: BLIND_RSA_SALT_LEN,
  }
  (req, state)
}

///|
/// RFC 9578 §6.3 `Finalize`: unblinds and verifies the Issuer response,
/// producing a publicly verifiable Type `0x0002` `Token`.
pub fn BlindRsaClient::finalize_token(
  self : BlindRsaClient,
  state : BlindRsaClientState,
  resp : BlindRsaTokenResponse,
) -> Token raise PrivacyPassError {
  if state.token_type != TOKEN_TYPE_BLIND_RSA {
    raise InvalidTokenType(state.token_type)
  }
  if state.salt_len != BLIND_RSA_SALT_LEN {
    raise InvalidLength(state.salt_len)
  }
  if resp.blind_sig.length() != BLIND_RSA_NK {
    raise InvalidLength(resp.blind_sig.length())
  }
  let sig = @rsa.rsabssa_finalize(
    self.pk,
    state.msg,
    resp.blind_sig,
    state.inv,
    state.salt_len,
  ) catch {
    err => raise rsa_to_pp(err)
  }
  {
    token_type: TOKEN_TYPE_BLIND_RSA,
    nonce: state.nonce,
    challenge_digest: state.challenge_digest,
    token_key_id: state.token_key_id,
    authenticator: sig,
  }
}

///|
pub fn BlindRsaClient::finalize_batch(
  self : BlindRsaClient,
  states : Array[BlindRsaClientState],
  resps : Array[BlindRsaTokenResponse],
) -> Array[Token] raise PrivacyPassError {
  if states.length() == 0 {
    raise EmptyBatch
  }
  if states.length() > 65535 {
    raise InvalidLength(states.length())
  }
  if states.length() != resps.length() {
    raise InvalidLength(resps.length())
  }
  let out : Array[Token] = Array(capacity=states.length())
  for i = 0; i < states.length(); i = i + 1 {
    out.push(self.finalize_token(states[i], resps[i]))
  }
  out
}

///|
pub fn BlindRsaClient::verify_token(
  self : BlindRsaClient,
  token : Token,
  challenge : TokenChallenge,
) -> Bool raise PrivacyPassError {
  verify_blind_rsa_token(self.pk.spki_der(), token, challenge)
}

///|
/// Publicly verifies a Type `0x0002` token against the Issuer's RSASSA-PSS
/// SPKI public key and the `TokenChallenge` it was issued for.
pub fn verify_blind_rsa_token(
  issuer_pk_spki : Bytes,
  token : Token,
  challenge : TokenChallenge,
) -> Bool raise PrivacyPassError {
  let pk = @rsa.RsaPublicKey::from_spki_der(issuer_pk_spki) catch {
    err => raise rsa_to_pp(err)
  }
  validate_blind_rsa_public_key(pk)
  if token.token_type != TOKEN_TYPE_BLIND_RSA {
    raise InvalidTokenType(token.token_type)
  }
  if challenge.token_type != TOKEN_TYPE_BLIND_RSA {
    raise InvalidTokenType(challenge.token_type)
  }
  if token.nonce.length() != NONCE_LEN {
    raise InvalidLength(token.nonce.length())
  }
  if token.challenge_digest.length() != CHALLENGE_DIGEST_LEN {
    raise InvalidLength(token.challenge_digest.length())
  }
  if token.token_key_id.length() != TOKEN_KEY_ID_LEN {
    raise InvalidLength(token.token_key_id.length())
  }
  if token.authenticator.length() != BLIND_RSA_NK {
    raise InvalidLength(token.authenticator.length())
  }
  let key_id = pk.token_key_id()
  if !@ct.ct_eq(token.token_key_id, key_id) {
    raise KeyIdMismatch
  }
  let expected_digest = challenge.context_digest()
  if !@ct.ct_eq(token.challenge_digest, expected_digest) {
    raise ChallengeMismatch
  }
  let token_input = compute_token_input(
    TOKEN_TYPE_BLIND_RSA,
    token.nonce,
    token.challenge_digest,
    token.token_key_id,
  )
  @rsa.rsabssa_verify(pk, token_input, token.authenticator, BLIND_RSA_SALT_LEN)
}
