///|
/// Minimal DER / PEM helpers for RSA keys and RFC 9578 SPKI token key IDs.
/// Only the subset needed for PKCS#8 / PKCS#1 private keys and RSASSA-PSS
/// SubjectPublicKeyInfo objects is implemented.

///|
fn der_read_len(b : Bytes, off : Int32) -> (Int32, Int32)? {
  if off >= b.length() {
    return None
  }
  let first = b[off].to_int()
  if first < 0x80 {
    return Some((first, off + 1))
  }
  let n = first & 0x7F
  if n == 0 || n > 4 || off + 1 + n > b.length() {
    return None
  }
  // DER requires the minimal length encoding: no leading zero octet and no
  // long form for lengths below 128.
  if b[off + 1] == b'\x00' {
    return None
  }
  let mut len = 0
  for i = 0; i < n; i = i + 1 {
    len = (len << 8) | b[off + 1 + i].to_int()
  }
  if len < 0x80 {
    return None
  }
  Some((len, off + 1 + n))
}

///|
fn der_read_tlv(b : Bytes, off : Int32) -> (Byte, Bytes, Int32)? {
  if off >= b.length() {
    return None
  }
  let tag = b[off]
  let (len, content_off) = match der_read_len(b, off + 1) {
    Some(v) => v
    None => return None
  }
  if len < 0 ||
    content_off < 0 ||
    content_off > b.length() ||
    len > b.length() - content_off {
    return None
  }
  let content = FixedArray::make(len, b'\x00')
  for i = 0; i < len; i = i + 1 {
    content[i] = b[content_off + i]
  }
  Some((tag, Bytes::from_array(content), content_off + len))
}

///|
fn der_read_integer(content : Bytes) -> Bytes? {
  if content.length() == 0 {
    return None
  }
  if (content[0].to_uint() & 0x80U) != 0U {
    return None
  }
  if content.length() > 1 &&
    content[0] == b'\x00' &&
    (content[1].to_uint() & 0x80U) == 0U {
    return None
  }
  let mut start = 0
  while start + 1 < content.length() && content[start] == b'\x00' {
    start = start + 1
  }
  let len = content.length() - start
  let out = FixedArray::make(len, b'\x00')
  for i = 0; i < len; i = i + 1 {
    out[i] = content[start + i]
  }
  Some(Bytes::from_array(out))
}

///|
fn der_oid_eq(content : Bytes, oid : FixedArray[Byte]) -> Bool {
  if content.length() != oid.length() {
    return false
  }
  for i = 0; i < oid.length(); i = i + 1 {
    if content[i] != oid[i] {
      return false
    }
  }
  true
}

///|
let oid_rsa_encryption : FixedArray[Byte] = [
  b'\x2a', b'\x86', b'\x48', b'\x86', b'\xf7', b'\x0d', b'\x01', b'\x01', b'\x01',
]

///|
let oid_rsassa_pss : FixedArray[Byte] = [
  b'\x2a', b'\x86', b'\x48', b'\x86', b'\xf7', b'\x0d', b'\x01', b'\x01', b'\x0a',
]

///|
let oid_mgf1 : FixedArray[Byte] = [
  b'\x2a', b'\x86', b'\x48', b'\x86', b'\xf7', b'\x0d', b'\x01', b'\x01', b'\x08',
]

///|
let oid_sha384 : FixedArray[Byte] = [
  b'\x60', b'\x86', b'\x48', b'\x01', b'\x65', b'\x03', b'\x04', b'\x02', b'\x02',
]

///|
fn der_encode_len(len : Int32) -> Bytes {
  if len < 0x80 {
    Bytes::from_array([len.to_byte()])
  } else if len < 0x100 {
    Bytes::from_array([b'\x81', len.to_byte()])
  } else if len < 0x10000 {
    Bytes::from_array([
      b'\x82',
      ((len >> 8) & 0xFF).to_byte(),
      (len & 0xFF).to_byte(),
    ])
  } else {
    Bytes::from_array([
      b'\x83',
      ((len >> 16) & 0xFF).to_byte(),
      ((len >> 8) & 0xFF).to_byte(),
      (len & 0xFF).to_byte(),
    ])
  }
}

///|
fn der_encode_tlv(tag : Byte, content : Bytes) -> Bytes {
  let len_bytes = der_encode_len(content.length())
  let out = FixedArray::make(1 + len_bytes.length() + content.length(), b'\x00')
  out[0] = tag
  for i = 0; i < len_bytes.length(); i = i + 1 {
    out[1 + i] = len_bytes[i]
  }
  for i = 0; i < content.length(); i = i + 1 {
    out[1 + len_bytes.length() + i] = content[i]
  }
  Bytes::from_array(out)
}

///|
fn der_encode_integer(unsigned_be : Bytes) -> Bytes {
  let mut start = 0
  while start + 1 < unsigned_be.length() && unsigned_be[start] == b'\x00' {
    start = start + 1
  }
  let len = unsigned_be.length() - start
  let needs_pad = len > 0 && (unsigned_be[start].to_uint() & 0x80U) != 0U
  let content = FixedArray::make(len + (if needs_pad { 1 } else { 0 }), b'\x00')
  let off = if needs_pad { 1 } else { 0 }
  for i = 0; i < len; i = i + 1 {
    content[off + i] = unsigned_be[start + i]
  }
  der_encode_tlv(b'\x02', Bytes::from_array(content))
}

///|
fn der_encode_sequence(parts : Array[Bytes]) -> Bytes {
  let mut total = 0
  for i = 0; i < parts.length(); i = i + 1 {
    total = total + parts[i].length()
  }
  let content = FixedArray::make(total, b'\x00')
  let mut off = 0
  for i = 0; i < parts.length(); i = i + 1 {
    let p = parts[i]
    for j = 0; j < p.length(); j = j + 1 {
      content[off + j] = p[j]
    }
    off = off + p.length()
  }
  der_encode_tlv(b'\x30', Bytes::from_array(content))
}

///|
fn der_encode_oid(oid : FixedArray[Byte]) -> Bytes {
  der_encode_tlv(b'\x06', Bytes::from_array(oid))
}

///|
fn der_encode_bit_string(content : Bytes) -> Bytes {
  der_encode_tlv(b'\x03', content)
}

///|
fn der_encode_context(tag_num : Int32, content : Bytes) -> Bytes {
  der_encode_tlv((0xA0 + tag_num).to_byte(), content)
}

///|
/// Builds the RFC 9578 §6.5 / §8.2.2 RSASSA-PSS SubjectPublicKeyInfo:
/// id-RSASSA-PSS with SHA-384, MGF1-SHA384, and saltLength 48.
fn build_rsassa_pss_spki(n_be : Bytes, e_be : Bytes) -> Bytes {
  let rsa_pub = der_encode_sequence([
    der_encode_integer(n_be),
    der_encode_integer(e_be),
  ])
  let bit_string = der_encode_bit_string(
    @kdf.concat_bytes([Bytes::from_array([b'\x00']), rsa_pub]),
  )
  let sha384_alg = der_encode_sequence([der_encode_oid(oid_sha384)])
  let mgf1_alg = der_encode_sequence([der_encode_oid(oid_mgf1), sha384_alg])
  let params = der_encode_sequence([
    der_encode_context(0, sha384_alg),
    der_encode_context(1, mgf1_alg),
    der_encode_context(2, der_encode_integer(Bytes::from_array([b'\x30']))),
  ])
  let alg_id = der_encode_sequence([der_encode_oid(oid_rsassa_pss), params])
  der_encode_sequence([alg_id, bit_string])
}

///|
/// Parses and validates an RSASSA-PSS SPKI object, returning `(n_be, e_be)`.
fn parse_rsassa_pss_spki(der : Bytes) -> (Bytes, Bytes)? {
  let (tag, seq, end) = match der_read_tlv(der, 0) {
    Some(v) => v
    None => return None
  }
  if tag != b'\x30' || end != der.length() {
    return None
  }
  let (alg_tag, alg, off1) = match der_read_tlv(seq, 0) {
    Some(v) => v
    None => return None
  }
  if alg_tag != b'\x30' {
    return None
  }
  let (oid_tag, oid, off_alg) = match der_read_tlv(alg, 0) {
    Some(v) => v
    None => return None
  }
  if oid_tag != b'\x06' || !der_oid_eq(oid, oid_rsassa_pss) {
    return None
  }
  let (params_tag, params, params_end) = match der_read_tlv(alg, off_alg) {
    Some(v) => v
    None => return None
  }
  if params_tag != b'\x30' || params_end != alg.length() {
    return None
  }
  // Validate hashAlgorithm = SHA-384, maskGenAlgorithm = MGF1-SHA384,
  // saltLength = 48, and optional trailerField = 1. All three mandatory
  // fields must appear exactly once; unknown or duplicate parameters are
  // rejected per RFC 9578 §6.5 / RFC 4055.
  let mut has_hash = false
  let mut has_mgf = false
  let mut has_salt = false
  let mut has_trailer = false
  let mut poff = 0
  while poff < params.length() {
    let (ptag, pcontent, next) = match der_read_tlv(params, poff) {
      Some(v) => v
      None => return None
    }
    poff = next
    if ptag == b'\xa0' {
      if has_hash {
        return None
      }
      let (st, scontent, send) = match der_read_tlv(pcontent, 0) {
        Some(v) => v
        None => return None
      }
      if st != b'\x30' || send != pcontent.length() {
        return None
      }
      let (ot, ocontent, oend) = match der_read_tlv(scontent, 0) {
        Some(v) => v
        None => return None
      }
      if ot != b'\x06' ||
        oend != scontent.length() ||
        !der_oid_eq(ocontent, oid_sha384) {
        return None
      }
      has_hash = true
    } else if ptag == b'\xa1' {
      if has_mgf {
        return None
      }
      let (st, scontent, send) = match der_read_tlv(pcontent, 0) {
        Some(v) => v
        None => return None
      }
      if st != b'\x30' || send != pcontent.length() {
        return None
      }
      let (ot, ocontent, moff) = match der_read_tlv(scontent, 0) {
        Some(v) => v
        None => return None
      }
      if ot != b'\x06' || !der_oid_eq(ocontent, oid_mgf1) {
        return None
      }
      let (mt, mcontent, mend) = match der_read_tlv(scontent, moff) {
        Some(v) => v
        None => return None
      }
      if mt != b'\x30' || mend != scontent.length() {
        return None
      }
      let (hot, hocontent, hoend) = match der_read_tlv(mcontent, 0) {
        Some(v) => v
        None => return None
      }
      if hot != b'\x06' ||
        hoend != mcontent.length() ||
        !der_oid_eq(hocontent, oid_sha384) {
        return None
      }
      has_mgf = true
    } else if ptag == b'\xa2' {
      if has_salt {
        return None
      }
      let (it, icontent, iend) = match der_read_tlv(pcontent, 0) {
        Some(v) => v
        None => return None
      }
      if it != b'\x02' ||
        iend != pcontent.length() ||
        icontent.length() != 1 ||
        icontent[0].to_int() != 48 {
        return None
      }
      has_salt = true
    } else if ptag == b'\xa3' {
      if has_trailer {
        return None
      }
      let (it, icontent, iend) = match der_read_tlv(pcontent, 0) {
        Some(v) => v
        None => return None
      }
      if it != b'\x02' ||
        iend != pcontent.length() ||
        icontent.length() != 1 ||
        icontent[0].to_int() != 1 {
        return None
      }
      has_trailer = true
    } else {
      return None
    }
  }
  if !has_hash || !has_mgf || !has_salt {
    return None
  }
  let (bs_tag, bs, bs_end) = match der_read_tlv(seq, off1) {
    Some(v) => v
    None => return None
  }
  if bs_tag != b'\x03' ||
    bs_end != seq.length() ||
    bs.length() < 2 ||
    bs[0] != b'\x00' {
    return None
  }
  let rsa_der = FixedArray::make(bs.length() - 1, b'\x00')
  for i = 0; i < rsa_der.length(); i = i + 1 {
    rsa_der[i] = bs[1 + i]
  }
  let (rsa_tag, rsa_seq, rsa_end) = match
    der_read_tlv(Bytes::from_array(rsa_der), 0) {
    Some(v) => v
    None => return None
  }
  if rsa_tag != b'\x30' || rsa_end != rsa_der.length() {
    return None
  }
  let (nt, ncontent, noff) = match der_read_tlv(rsa_seq, 0) {
    Some(v) => v
    None => return None
  }
  if nt != b'\x02' {
    return None
  }
  let n_be = match der_read_integer(ncontent) {
    Some(v) => v
    None => return None
  }
  let (et, econtent, eend) = match der_read_tlv(rsa_seq, noff) {
    Some(v) => v
    None => return None
  }
  if et != b'\x02' || eend != rsa_seq.length() {
    return None
  }
  let e_be = match der_read_integer(econtent) {
    Some(v) => v
    None => return None
  }
  Some((n_be, e_be))
}

///|
/// Parses a PKCS#1 RSAPrivateKey SEQUENCE into
/// `(n, e, d, p, q, dp, dq, qinv)`.
fn parse_pkcs1_rsa_private(der : Bytes) -> Array[Bytes]? {
  let (tag, seq, end) = match der_read_tlv(der, 0) {
    Some(v) => v
    None => return None
  }
  if tag != b'\x30' || end != der.length() {
    return None
  }
  let fields : Array[Bytes] = []
  let mut off = 0
  while off < seq.length() {
    let (ft, fcontent, next) = match der_read_tlv(seq, off) {
      Some(v) => v
      None => return None
    }
    if ft != b'\x02' {
      return None
    }
    let value = match der_read_integer(fcontent) {
      Some(v) => v
      None => return None
    }
    fields.push(value)
    off = next
  }
  if fields.length() != 9 {
    return None
  }
  // version must be 0 (two-prime RSA)
  if fields[0].length() != 1 || fields[0][0] != b'\x00' {
    return None
  }
  let out : Array[Bytes] = []
  for i = 1; i < 9; i = i + 1 {
    out.push(fields[i])
  }
  Some(out)
}

///|
/// Parses a PKCS#8 PrivateKeyInfo wrapping an RSAPrivateKey.
fn parse_pkcs8_rsa_private(der : Bytes) -> Array[Bytes]? {
  let (tag, seq, end) = match der_read_tlv(der, 0) {
    Some(v) => v
    None => return None
  }
  if tag != b'\x30' || end != der.length() {
    return None
  }
  let (vt, vcontent, off1) = match der_read_tlv(seq, 0) {
    Some(v) => v
    None => return None
  }
  if vt != b'\x02' || vcontent.length() != 1 || vcontent[0] != b'\x00' {
    return None
  }
  let (at, acontent, off2) = match der_read_tlv(seq, off1) {
    Some(v) => v
    None => return None
  }
  if at != b'\x30' {
    return None
  }
  let (ot, ocontent, oend) = match der_read_tlv(acontent, 0) {
    Some(v) => v
    None => return None
  }
  if ot != b'\x06' {
    return None
  }
  let is_rsa_encryption = der_oid_eq(ocontent, oid_rsa_encryption)
  let is_rsassa_pss = der_oid_eq(ocontent, oid_rsassa_pss)
  if !is_rsa_encryption && !is_rsassa_pss {
    return None
  }
  if oend < acontent.length() {
    let (pt, pcontent, pend) = match der_read_tlv(acontent, oend) {
      Some(v) => v
      None => return None
    }
    if pend != acontent.length() {
      return None
    }
    if is_rsa_encryption {
      if pt != b'\x05' || pcontent.length() != 0 {
        return None
      }
    } else if pt != b'\x30' {
      return None
    }
  }
  let (kt, kcontent, kend) = match der_read_tlv(seq, off2) {
    Some(v) => v
    None => return None
  }
  if kt != b'\x04' || kend != seq.length() {
    return None
  }
  parse_pkcs1_rsa_private(kcontent)
}

///|
fn base64_val(c : Int32) -> Int32 {
  if c >= 65 && c <= 90 {
    c - 65
  } else if c >= 97 && c <= 122 {
    c - 97 + 26
  } else if c >= 48 && c <= 57 {
    c - 48 + 52
  } else if c == 43 {
    62
  } else if c == 47 {
    63
  } else {
    -1
  }
}

///|
fn bytes_find(haystack : Bytes, needle : Bytes, start : Int32) -> Int32? {
  let n = haystack.length()
  let m = needle.length()
  if m == 0 {
    return Some(start)
  }
  if start < 0 || start + m > n {
    return None
  }
  for i = start; i <= n - m; i = i + 1 {
    let mut ok = true
    for j = 0; j < m; j = j + 1 {
      if haystack[i + j] != needle[j] {
        ok = false
        break
      }
    }
    if ok {
      return Some(i)
    }
  }
  None
}

///|
/// Decodes the base64 body of a PEM block (ignoring whitespace). Strictly
/// validates matching BEGIN/END labels, a multiple-of-four base64 body,
/// canonical padding only in the final quantum, and no trailing non-whitespace.
fn pem_decode(pem : Bytes) -> Bytes? {
  let begin_marker = b"-----BEGIN "
  let dash_marker = b"-----"
  let end_marker = b"-----END "
  let begin = match bytes_find(pem, begin_marker, 0) {
    Some(i) => i
    None => return None
  }
  let label_start = begin + 11
  let header_end = match bytes_find(pem, dash_marker, label_start) {
    Some(i) => i + 5
    None => return None
  }
  let label_len = header_end - 5 - label_start
  if label_len <= 0 {
    return None
  }
  let end_pos = match bytes_find(pem, end_marker, header_end) {
    Some(i) => i
    None => return None
  }
  let end_label_start = end_pos + 9
  let end_label_end = match bytes_find(pem, dash_marker, end_label_start) {
    Some(i) => i + 5
    None => return None
  }
  let end_label_len = end_label_end - 5 - end_label_start
  if end_label_len != label_len {
    return None
  }
  for i = 0; i < label_len; i = i + 1 {
    if pem[label_start + i] != pem[end_label_start + i] {
      return None
    }
  }
  for i = end_label_end; i < pem.length(); i = i + 1 {
    let c = pem[i].to_int()
    if c != 32 && c != 9 && c != 10 && c != 13 {
      return None
    }
  }
  let vals : Array[Int32] = []
  for i = header_end; i < end_pos; i = i + 1 {
    let c = pem[i].to_int()
    if c == 32 || c == 9 || c == 10 || c == 13 {
      continue
    }
    if c == 61 {
      vals.push(-2)
    } else {
      let v = base64_val(c)
      if v < 0 {
        return None
      }
      vals.push(v)
    }
  }
  if vals.length() == 0 || vals.length() % 4 != 0 {
    return None
  }
  let out : Array[Byte] = []
  let blocks = vals.length() / 4
  for b = 0; b < blocks; b = b + 1 {
    let i = b * 4
    let a = vals[i]
    let b1 = vals[i + 1]
    let c = vals[i + 2]
    let d = vals[i + 3]
    let last = b == blocks - 1
    if a < 0 || b1 < 0 {
      return None
    }
    if c < 0 {
      if !last || d != -2 || (b1 & 0x0F) != 0 {
        return None
      }
      out.push(((a << 2) | (b1 >> 4)).to_byte())
    } else if d < 0 {
      if !last || d != -2 || (c & 0x03) != 0 {
        return None
      }
      out.push(((a << 2) | (b1 >> 4)).to_byte())
      out.push((((b1 & 15) << 4) | (c >> 2)).to_byte())
    } else {
      out.push(((a << 2) | (b1 >> 4)).to_byte())
      out.push((((b1 & 15) << 4) | (c >> 2)).to_byte())
      out.push((((c & 3) << 6) | d).to_byte())
    }
  }
  let fixed = FixedArray::make(out.length(), b'\x00')
  for j = 0; j < out.length(); j = j + 1 {
    fixed[j] = out[j]
  }
  Some(Bytes::from_array(fixed))
}
