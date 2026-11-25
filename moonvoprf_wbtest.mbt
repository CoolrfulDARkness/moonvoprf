///|
/// Whitebox sanity check confirming root facade delegates cleanly to `voprf`.
test "derive_key_pair uses Voprf mode context by default" {
  let seed = Bytes::make(32, b'\xa3')
  let kp1 = derive_key_pair(@voprf.Ristretto255Sha512, seed, b"test key")
  let kp2 = derive_key_pair_for_mode(
    @voprf.Ristretto255Sha512,
    @voprf.Voprf,
    seed,
    b"test key",
  )
  assert_eq(kp1, kp2)
}
