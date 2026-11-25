///|
test "SSWU exceptional input u = 0 maps cleanly to a valid on-curve P-256 point" {
  let pt = map_to_curve_sswu(fp_zero())
  assert_true(!pt.is_identity())
  let enc = pt.encode_compressed()
  let dec = Point::decode_compressed(enc)
  assert_true(pt.equals(dec))
  // Also test u such that Z*u^2 == -1 (if any) and general field inversion inv0(0) == 0
  assert_eq(fp_is_zero(fp_inv(fp_zero())), 1U)
}
