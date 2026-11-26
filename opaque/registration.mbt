///|
/// RFC 9807 §5.2.1 `CreateRegistrationRequest` with an explicit canonical non-zero blind scalar.
pub fn create_registration_request(
  config : Config,
  password : Bytes,
  blind_scalar : Bytes,
) -> Result[(ClientRegistrationState, RegistrationRequest), OpaqueError] {
  let blind_state = @voprf.oprf_blind_with_scalar(
    suite_voprf(config.suite),
    password,
    blind_scalar,
  ) catch {
    e => return Err(map_voprf_error(e))
  }
  let state : ClientRegistrationState = { suite: config.suite, blind_state, }
  let request : RegistrationRequest = {
    blinded_message: blind_state.blinded_element,
  }
  Ok((state, request))
}

///|
/// RFC 9807 §5.2.1 `CreateRegistrationRequest` deriving a non-zero blind scalar
/// from caller-supplied `random_bytes` (at least 32 bytes).
pub fn create_registration_request_with_random(
  config : Config,
  password : Bytes,
  random_bytes : Bytes,
) -> Result[(ClientRegistrationState, RegistrationRequest), OpaqueError] {
  if random_bytes.length() < nseed_len {
    return Err(InvalidInput)
  }
  let blind_state = @voprf.oprf_blind(
    suite_voprf(config.suite),
    password,
    random_bytes,
  ) catch {
    e => return Err(map_voprf_error(e))
  }
  let state : ClientRegistrationState = { suite: config.suite, blind_state, }
  let request : RegistrationRequest = {
    blinded_message: blind_state.blinded_element,
  }
  Ok((state, request))
}

///|
/// RFC 9807 §5.2.2 `CreateRegistrationResponse`.
pub fn create_registration_response(
  config : Config,
  server_setup : ServerSetup,
  request : RegistrationRequest,
  credential_identifier : Bytes,
) -> Result[RegistrationResponse, OpaqueError] {
  if config.suite != server_setup.suite {
    return Err(InvalidInput)
  }
  if request.blinded_message.length() != suite_noe(config.suite) {
    return Err(InvalidMessageLength)
  }
  let oprf_key = match
    derive_oprf_key(config.suite, server_setup.oprf_seed, credential_identifier) {
    Ok(k) => k
    Err(e) => return Err(e)
  }
  let evaluated_message = @voprf.oprf_blind_evaluate(
    suite_voprf(config.suite),
    oprf_key,
    request.blinded_message,
  ) catch {
    e => return Err(map_voprf_error(e))
  }
  Ok({ evaluated_message, server_public_key: server_setup.server_public_key, })
}

///|
/// RFC 9807 §5.2.3 `FinalizeRegistrationRequest`.
/// Returns `(record, export_key)`.
pub fn finalize_registration_request(
  config : Config,
  state : ClientRegistrationState,
  response : RegistrationResponse,
  client_identity : Bytes?,
  server_identity : Bytes?,
  envelope_nonce : Bytes,
) -> Result[(RegistrationRecord, Bytes), OpaqueError] {
  if config.suite != state.suite {
    return Err(InvalidInput)
  }
  if response.evaluated_message.length() != suite_noe(config.suite) ||
    response.server_public_key.length() != suite_npk(config.suite) {
    return Err(InvalidMessageLength)
  }
  // RFC 9807 §5 & §10.7: client MUST validate the server public key before use.
  match validate_ake_public_key(config.suite, response.server_public_key) {
    Err(e) => return Err(e)
    Ok(_) => ()
  }
  let oprf_output = @voprf.oprf_finalize(
    state.blind_state,
    response.evaluated_message,
  ) catch {
    e => return Err(map_voprf_error(e))
  }
  let randomized_password = match
    derive_randomized_password(config, oprf_output) {
    Ok(rp) => rp
    Err(e) => return Err(e)
  }
  let (envelope, client_public_key, masking_key, export_key) = match
    envelope_store(
      config.suite,
      randomized_password,
      response.server_public_key,
      server_identity,
      client_identity,
      envelope_nonce,
    ) {
    Ok(res) => res
    Err(e) => return Err(e)
  }
  let record : RegistrationRecord = {
    client_public_key,
    masking_key,
    envelope,
  }
  Ok((record, export_key))
}
