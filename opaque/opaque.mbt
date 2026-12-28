///|
/// Pure-MoonBit, zero-FFI, Sans-I/O implementation of the IETF RFC 9807 OPAQUE
/// (OPAQUE-3DH) Augmented Password-Authenticated Key Exchange protocol.
///
/// Reuses `CoolrfulDARkness/moonvoprf/voprf` directly for RFC 9497 Base OPRF
/// (Mode 0x00), `crypto/ristretto255`, `crypto/p256`, `crypto/x25519`,
/// `crypto/sha2`, and `crypto/kdf` (zero duplicated cryptographic primitives).

///|
/// Nonce length `Nn` in bytes (RFC 9807 §2).
let nn_len : Int32 = 32

///|
/// Seed length `Nseed` in bytes (RFC 9807 §2).
let nseed_len : Int32 = 32

///|
/// Maximum length of 2-byte length-prefixed fields (`<..2^16-1>`).
let max_u16_len : Int32 = 65535

///|
fn slice_bytes(data : Bytes, start : Int32, len : Int32) -> Bytes {
  Bytes::makei(len, i => data[start + i])
}

///|
fn ct_is_zero_u25519(data : Bytes) -> Bool {
  if data.length() != 32 {
    return true
  }
  let mut acc = 0
  for i = 0; i < 31; i = i + 1 {
    acc = acc | data[i].to_int()
  }
  acc = acc | (data[31].to_int() & 127)
  acc == 0
}

///|
fn map_voprf_error(err : @voprf.VoprfError) -> OpaqueError {
  match err {
    @voprf.InvalidInput => InvalidInput
    @voprf.InvalidElement => InvalidElement
    @voprf.InvalidScalar => InvalidKey
    @voprf.DeriveKeyPairError => KeyDerivationFailed
    @voprf.InverseError => InvalidKey
    @voprf.LengthMismatch => InvalidMessageLength
    @voprf.InvalidProof => OprfError("InvalidProof")
    @voprf.ModeMismatch => OprfError("ModeMismatch")
    @voprf.EmptyBatch => OprfError("EmptyBatch")
    @voprf.InternalError(msg) => OprfError(msg)
  }
}

///|
fn suite_voprf(suite : CipherSuite) -> @voprf.CipherSuite {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 =>
      @voprf.CipherSuite::Ristretto255Sha512
    P256Sha256 => @voprf.CipherSuite::P256Sha256
  }
}

///|
fn suite_nh(suite : CipherSuite) -> Int32 {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 => 64
    P256Sha256 => 32
  }
}

///|
fn suite_nx(suite : CipherSuite) -> Int32 {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 => 64
    P256Sha256 => 32
  }
}

///|
fn suite_nm(suite : CipherSuite) -> Int32 {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 => 64
    P256Sha256 => 32
  }
}

///|
fn suite_noe(suite : CipherSuite) -> Int32 {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 => 32
    P256Sha256 => 33
  }
}

///|
fn suite_nok(suite : CipherSuite) -> Int32 {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 => 32
    P256Sha256 => 32
  }
}

///|
fn suite_npk(suite : CipherSuite) -> Int32 {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 => 32
    P256Sha256 => 33
  }
}

///|
fn suite_nsk(suite : CipherSuite) -> Int32 {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 => 32
    P256Sha256 => 32
  }
}

///|
fn suite_envelope_len(suite : CipherSuite) -> Int32 {
  nn_len + suite_nm(suite)
}

///|
fn suite_masked_response_len(suite : CipherSuite) -> Int32 {
  suite_npk(suite) + nn_len + suite_nm(suite)
}

///|
fn suite_hash(suite : CipherSuite, msg : Bytes) -> Bytes {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 => @sha2.sha512(msg)
    P256Sha256 => @sha2.sha256(msg)
  }
}

///|
fn suite_hmac(suite : CipherSuite, key : Bytes, msg : Bytes) -> Bytes {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 =>
      @kdf.hmac_sha512(key, msg)
    P256Sha256 => @kdf.hmac_sha256(key, msg)
  }
}

///|
fn suite_hkdf_extract(suite : CipherSuite, salt : Bytes, ikm : Bytes) -> Bytes {
  match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 =>
      @kdf.hkdf_extract_sha512(salt, ikm)
    P256Sha256 => @kdf.hkdf_extract_sha256(salt, ikm)
  }
}

///|
fn suite_hkdf_expand(
  suite : CipherSuite,
  prk : Bytes,
  info : Bytes,
  length : Int32,
) -> Result[Bytes, OpaqueError] {
  let max_len = 255 * suite_nx(suite)
  if length < 0 || length > max_len {
    return Err(KeyDerivationFailed)
  }
  let out = match suite {
    Ristretto255Sha512 | Ristretto255Curve25519Sha512 =>
      @kdf.hkdf_expand_sha512(prk, info, length)
    P256Sha256 => @kdf.hkdf_expand_sha256(prk, info, length)
  }
  Ok(out)
}

///|
fn suite_stretch(
  config : Config,
  oprf_output : Bytes,
) -> Result[Bytes, OpaqueError] {
  let nh = suite_nh(config.suite)
  let zero_salt = Bytes::make(16, b'\x00')
  match config.ksf {
    Identity => Ok(oprf_output)
    Pbkdf2Sha256(iterations) =>
      if iterations <= 0 {
        Err(InvalidInput)
      } else {
        Ok(@kdf.pbkdf2_hmac_sha256(oprf_output, zero_salt, iterations, nh))
      }
    Pbkdf2Sha512(iterations) =>
      if iterations <= 0 {
        Err(InvalidInput)
      } else {
        Ok(@kdf.pbkdf2_hmac_sha512(oprf_output, zero_salt, iterations, nh))
      }
    Argon2id(t_cost, m_cost_kib, parallelism) =>
      match
        @kdf.argon2id_checked(
          oprf_output, zero_salt, t_cost, m_cost_kib, parallelism, nh,
        ) {
        Some(out) => Ok(out)
        None => Err(InvalidInput)
      }
    Scrypt(n, r, p) =>
      match @kdf.scrypt_checked(oprf_output, zero_salt, n, r, p, nh) {
        Some(out) => Ok(out)
        None => Err(InvalidInput)
      }
    Custom(stretch_fn) => Ok(stretch_fn(oprf_output))
  }
}

///|
/// Validates an OPRF group element (`blinded_message` or `evaluated_message`)
/// via shared `@voprf.validate_public_key`.
fn validate_oprf_element(
  suite : CipherSuite,
  bytes : Bytes,
) -> Result[Unit, OpaqueError] {
  try {
    @voprf.validate_public_key(suite_voprf(suite), bytes)
    Ok(())
  } catch {
    _ => Err(InvalidElement)
  }
}

///|
/// Validates an AKE group public key (`server_public_key`, `client_public_key`,
/// `client_public_keyshare`, or `server_public_keyshare`).
fn validate_ake_public_key(
  suite : CipherSuite,
  bytes : Bytes,
) -> Result[Unit, OpaqueError] {
  match suite {
    Ristretto255Sha512 => {
      let elem = @ristretto255.Point::decode(bytes) catch {
        _ => return Err(InvalidElement)
      }
      if elem.is_identity() {
        Err(InvalidElement)
      } else {
        Ok(())
      }
    }
    Ristretto255Curve25519Sha512 =>
      if bytes.length() != 32 || ct_is_zero_u25519(bytes) {
        Err(InvalidElement)
      } else {
        Ok(())
      }
    P256Sha256 => {
      let pt = @p256.Point::decode_compressed(bytes) catch {
        _ => return Err(InvalidElement)
      }
      if pt.is_identity() {
        Err(InvalidElement)
      } else {
        Ok(())
      }
    }
  }
}

///|
fn base_mul_public_key(
  suite : CipherSuite,
  sk_bytes : Bytes,
) -> Result[Bytes, OpaqueError] {
  match suite {
    Ristretto255Sha512 => {
      let sk = @ristretto255.Scalar::from_bytes_canonical(sk_bytes) catch {
        _ => return Err(InvalidKey)
      }
      if sk.is_zero() {
        return Err(InvalidKey)
      }
      let pk = @ristretto255.Point::mul_base(sk)
      if pk.is_identity() {
        Err(InvalidKey)
      } else {
        Ok(pk.encode())
      }
    }
    Ristretto255Curve25519Sha512 =>
      match @x25519.x25519_base(sk_bytes) {
        Ok(pk) => if ct_is_zero_u25519(pk) { Err(InvalidKey) } else { Ok(pk) }
        Err(_) => Err(InvalidKey)
      }
    P256Sha256 => {
      let sk = @p256.Scalar::from_bytes_canonical(sk_bytes) catch {
        _ => return Err(InvalidKey)
      }
      if sk.is_zero() {
        return Err(InvalidKey)
      }
      let pk = @p256.Point::mul_base(sk)
      let pk_bytes = pk.encode_compressed() catch {
        _ => return Err(InvalidKey)
      }
      Ok(pk_bytes)
    }
  }
}

///|
fn derive_oprf_key(
  suite : CipherSuite,
  oprf_seed : Bytes,
  credential_identifier : Bytes,
) -> Result[Bytes, OpaqueError] {
  let seed = match
    suite_hkdf_expand(
      suite,
      oprf_seed,
      @kdf.concat_bytes([credential_identifier, b"OprfKey"]),
      suite_nok(suite),
    ) {
    Ok(s) => s
    Err(e) => return Err(e)
  }
  let kp = @voprf.derive_key_pair_for_mode(
    suite_voprf(suite),
    @voprf.Mode::Oprf,
    seed,
    b"OPAQUE-DeriveKeyPair",
  ) catch {
    e => return Err(map_voprf_error(e))
  }
  Ok(kp.secret_key())
}
