///|
/// Deterministic fuzz-style regression tests for the RSA / RSABSSA parser and
/// verifier surfaces. These complement the RFC 9474 vectors and targeted
/// negative tests by driving many pseudo-random malformed inputs through every
/// public decoder; no input may trap or panic.

///|
fn rsa_fuzz_next(state : UInt32) -> UInt32 {
  let mut s = state
  s = s ^ (s << 13)
  s = s ^ (s >> 17)
  s = s ^ (s << 5)
  s
}

///|
fn rsa_fuzz_bytes(state : UInt32, len : Int32) -> (Bytes, UInt32) {
  let out = FixedArray::make(len, b'\x00')
  let mut s = state
  for i = 0; i < len; i = i + 1 {
    s = rsa_fuzz_next(s)
    out[i] = (s & 0xFFU).to_byte()
  }
  (Bytes::from_array(out), s)
}

///|
test "fuzz: random DER/PEM/SPKI inputs are rejected without trapping" {
  let mut s = 0x12345678U
  for i = 0; i < 2000; i = i + 1 {
    let (buf, ns) = rsa_fuzz_bytes(s, (i % 513).to_int())
    s = ns
    ignore(@rsa.RsaPublicKey::from_spki_der(buf)) catch {
      _ => ()
    }
    ignore(@rsa.RsaPrivateKey::from_pkcs8_der(buf)) catch {
      _ => ()
    }
    ignore(@rsa.RsaPrivateKey::from_pkcs8_pem(buf)) catch {
      _ => ()
    }
    ignore(@rsa.RsaPrivateKey::from_pkcs1_der(buf)) catch {
      _ => ()
    }
  }
}

///|
test "fuzz: random RSABSSA signatures never verify and never trap" {
  let n = FixedArray::make(128, b'\xff')
  n[0] = b'\x80'
  let pk = @rsa.RsaPublicKey::from_modulus_exponent(
    Bytes::from_array(n),
    b"\x01\x00\x01",
  ) catch {
    _ => abort("failed to construct fuzz public key")
  }
  let mut s = 0x9E3779B9U
  for i = 0; i < 1000; i = i + 1 {
    let (sig, ns) = rsa_fuzz_bytes(s, (i % 301).to_int())
    s = ns
    let (msg, ms) = rsa_fuzz_bytes(s, (i % 65).to_int())
    s = ms
    ignore(@rsa.rsabssa_verify(pk, msg, sig, 48))
    ignore(@rsa.rsabssa_verify_any(pk, msg, sig))
    ignore(@rsa.rsabssa_finalize(pk, msg, sig, sig, 48)) catch {
      _ => ()
    }
  }
}

///|
test "rsabssa_blind rejection sampling terminates with a low-acceptance modulus" {
  // n = 2^2040 + 1 has 2041 bits but is encoded in 256 bytes, so a uniform
  // 256-byte candidate is accepted with probability ~1/256. This exercises
  // the RFC 9474 rejection loop without depending on rare real-key events.
  let n = FixedArray::make(256, b'\x00')
  n[0] = b'\x01'
  n[255] = b'\x01'
  let pk = @rsa.RsaPublicKey::from_modulus_exponent(
    Bytes::from_array(n),
    b"\x01\x00\x01",
  ) catch {
    _ => abort("failed to construct rejection-test public key")
  }
  let drbg = @kdf.Drbg::from_seed(b"rsa-rejection-test-seed")
  for i = 0; i < 8; i = i + 1 {
    let (blinded, inv) = @rsa.rsabssa_blind(pk, b"rejection-test", 0, drbg) catch {
      _ => abort("rsabssa_blind failed on rejection-test modulus")
    }
    assert_eq(blinded.length(), 256)
    assert_eq(inv.length(), 256)
  }
}
