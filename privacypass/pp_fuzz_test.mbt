///|
/// Deterministic fuzz-style regression tests for the Privacy Pass wire
/// decoders. Every public decoder must reject malformed bytes with a typed
/// PrivacyPassError and must never trap or panic.

///|
fn pp_fuzz_next(state : UInt32) -> UInt32 {
  let mut s = state
  s = s ^ (s << 13)
  s = s ^ (s >> 17)
  s = s ^ (s << 5)
  s
}

///|
fn pp_fuzz_bytes(state : UInt32, len : Int32) -> (Bytes, UInt32) {
  let out = FixedArray::make(len, b'\x00')
  let mut s = state
  for i = 0; i < len; i = i + 1 {
    s = pp_fuzz_next(s)
    out[i] = (s & 0xFFU).to_byte()
  }
  (Bytes::from_array(out), s)
}

///|
test "fuzz: Privacy Pass wire decoders reject random bytes without trapping" {
  let suite = @voprf.P384Sha384
  let mut s = 0xA5A5A5A5U
  for i = 0; i < 1500; i = i + 1 {
    let (buf, ns) = pp_fuzz_bytes(s, (i % 1025).to_int())
    s = ns
    ignore(@privacypass.Token::decode(suite, buf)) catch {
      _ => ()
    }
    ignore(@privacypass.TokenRequest::decode(suite, buf)) catch {
      _ => ()
    }
    ignore(@privacypass.TokenResponse::decode(suite, buf)) catch {
      _ => ()
    }
    ignore(@privacypass.Token::decode_blind_rsa(buf)) catch {
      _ => ()
    }
    ignore(@privacypass.TokenRequest::decode_blind_rsa(buf)) catch {
      _ => ()
    }
    ignore(@privacypass.BlindRsaTokenResponse::decode(buf)) catch {
      _ => ()
    }
  }
}
