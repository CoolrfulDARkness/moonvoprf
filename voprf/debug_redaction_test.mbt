///|
test "VOPRF Debug output redacts secret key and blind scalar" {
  let suite = @voprf.CipherSuite::Ristretto255Sha512
  let kp = @voprf.derive_key_pair(
    suite,
    Bytes::make(32, b'\x11'),
    b"debug-key-info",
  )
  let kp_debug = @debug.to_string(kp)
  assert_true(kp_debug.contains("<redacted>"))
  assert_false(kp_debug.contains("sk: <Bytes"))
  let state = @voprf.voprf_blind(
    suite,
    b"debug message",
    Bytes::make(32, b'\x22'),
  )
  let state_debug = @debug.to_string(state)
  assert_true(state_debug.contains("<redacted>"))
  assert_false(state_debug.contains("blind: <Bytes"))
  assert_false(state_debug.contains("input: <Bytes"))
}
