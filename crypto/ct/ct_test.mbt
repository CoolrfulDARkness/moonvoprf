///|
test "ct primitives" {
  assert_true(@ct.ct_eq(b"voprf", b"voprf"))
  assert_false(@ct.ct_eq(b"voprf", b"voprF"))
  assert_false(@ct.ct_eq(b"voprf", b"vopr"))
  assert_true(@ct.ct_eq_view(b"abcdef"[1:4], b"bcd"[:]))
  assert_eq(@ct.ct_is_zero_u32(0U), 1U)
  assert_eq(@ct.ct_is_zero_u32(1U), 0U)
  assert_eq(@ct.ct_is_zero_u64(0UL), 1UL)
  assert_eq(@ct.ct_is_zero_u64(0x8000000000000000UL), 0UL)
  assert_eq(@ct.ct_select_u32(1U, 10U, 20U), 10U)
  assert_eq(@ct.ct_select_u32(0U, 10U, 20U), 20U)
  assert_eq(@ct.ct_select_u64(1UL, 100UL, 200UL), 100UL)
  assert_eq(@ct.ct_select_u64(0UL, 100UL, 200UL), 200UL)
  let buf = FixedArray::make(4, b'\xAA')
  @ct.zeroize(buf)
  assert_eq(buf[0], b'\x00')
  assert_eq(buf[3], b'\x00')
}
