# MoonVOPRF 恒定时间（Constant-Time）逐访问点审计清单

> **版本**：v0.5.0（`feat/v0.5.0`）· **定位**：覆盖 `CoolrfulDARkness/moonvoprf` 全密码底座与四大上层协议（`crypto/{ct,sha2,kdf,ristretto255,p256,p384,x25519,rsa}`、`voprf`、`privacypass`、`opaque`、`frost`）的逐访问点秘密相关内存访问、秘密依赖分支与内存清零完整审计清单，及 Wasm / Native MSVC 实测性能与产物体积基线。
>
> **判定标准**：密码核心的（a）内存访问集合（地址序列）与（b）控制流（分支 / 循环次数）必须与秘密数据（私钥、盲化标量、Nonce、中间点/域状态、MAC/Tag 校验值）无关；下标严格来自公开值（轮常数、公开循环计数、固定窗口扫描计数、显式十六进制序列化工具）的访问视为合规；标准规范强制定义的数据相关内存硬访问（RFC 9106 Argon2id 后半程、RFC 7914 scrypt `ROMix`）单独显式分类并透明披露。

---

## 1. 审计范围与方法

- **审计范围**：全部 12 个密码与协议核心子包（共 46 个非测试源码 `.mbt` 文件）：
  `crypto/ct`、`crypto/sha2`、`crypto/kdf`、`crypto/ristretto255`、`crypto/p256`、`crypto/p384`、`crypto/x25519`、`crypto/rsa`、`voprf`、`privacypass`、`opaque`、`frost`。
- **审计方法**：
  1. 枚举全仓全部 `FixedArray` / `Array` 常量表与变量下标访问，核查下标来源是**秘密数据**还是**公开索引**；
  2. 枚举核心域算术、标量算术、点乘、解包与 MAC 校验路径上的全部 `if` / `while` / 早退 `return` / 数据相关循环次数；
  3. 逐项核查敏感中间状态与一次性 Nonce 的 `@ct.zeroize*`（带防死代码消除 sink）与逻辑清零覆盖情况；
  4. 全部修复项经 Wasm / JS / Native 三端 225/225 回归测试、IETF 官方向量、OpenSSL 3.5.6（10/10）、纯 Python RFC 预言机（11/11）、Go Cloudflare CIRCL（20/20）与 Rust Zcash FROST（8/8）全量验证。

---

## 2. 逐访问点审计结论总表（V-01 → V-25）

| 编号 | 源码锚点（`file:line`） | 访问 / 分支对象 | 下标 / 条件来源 | 审计分类 | 落实与修复状态 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **V-01** | `crypto/ct/ct.mbt:7-88` | `ct_eq` / `ct_eq_view` / `ct_eq_fixed_bytes` / `ct_is_zero_u32/u64` / `ct_eq_u32` / `ct_select_u32/u64/byte` | 固定全长按位异或累加（`acc \|= a[i] ^ b[i]`）与纯位掩码 `0U - cond` | **合规**（0 秘密分支） | 确认合规 |
| **V-02** | `crypto/ct/ct.mbt:92-127` | `zeroize` / `zeroize_u32` / `zeroize_u64` | 覆写全缓冲并累加至模块级可变 sink 防死代码消除（DSE） | **合规**（防 DSE 清零） | 确认合规 |
| **V-03** | `crypto/sha2/{sha256,sha384,sha512,xmd}.mbt` | 轮常量 `K[i]`、消息调度 `W[i]`、压缩循环 | **公开**（固定 64 / 80 轮索引 `i`，纯 ARX 位运算，无 S-box 查表） | **合规**（0 秘密查表/分支） | 确认合规 |
| **V-04** | `crypto/ristretto255/field.mbt:106-118` | `raw_sub8` 8×32-bit limb 减法借位传播 | **秘密**（原实现存在 `if ai >= bi` 借位分支） | 历史秘密分支（**AUD-06**） | **已修复（v0.3.6）**：改为 64-bit 无符号无分支借位 `d = a[i] - b[i] - borrow; borrow = (d >> 63) & 1UL` |
| **V-05** | `crypto/ristretto255/field.mbt:142-296` | `fe_ct_select` / `fe_is_zero_ct` / `fe_sqrt_ratio_m1` | 固定指数链（公开常数 $(p-5)/8$）+ 掩码条件选择（`fe_from_bytes_canonical:329-337` 归入 V-24 公开边界） | **合规**（0 秘密分支） | 确认合规 |
| **V-06** | `crypto/ristretto255/scalar.mbt:153-211` | `Scalar::add` / `Scalar::sub` / `sc_mont_mul` 模 $\ell$ 规约 | **秘密**（原实现存在 `if carry != 0U \|\| borrow == 0U` 分支） | 历史秘密分支（**AUD-04**） | **已修复（`8face6d`）**：改为位掩码 `carry \| (1U - borrow)` + `sc_ct_select` |
| **V-07** | `crypto/ristretto255/scalar.mbt:248-262` | `Scalar::invert` | 公开固定加链指数 $\ell - 2$，无数据相关分支 | **合规** | 确认合规 |
| **V-08** | `crypto/ristretto255/ristretto255.mbt:137-172` | `Point::mul` / `Point::mul_base` 4-bit 窗口表 `table[j]` | **公开**（每 nibble 遍历全部 `j = 0..15` 并经 `@ct.ct_eq_u32` + `point_ct_select` 掩码选取；固定 64 个 nibble） | **合规**（内存访问集合与秘密标量无关） | 确认合规 |
| **V-09** | `crypto/ristretto255/ristretto255.mbt:81-87,176-203,275-280` | `Point::equals` / `Point::encode` / `Point::from_uniform_bytes`（Elligator-2） | 全程 `fe_ct_select` / `fe_is_zero_ct` 无分支符号与旋转选择 | **合规** | 确认合规 |
| **V-10** | `crypto/p256/field.mbt:205-216,364-426,468-582` | `u256_ct_select` / `mont_mul` / `fp_add` / `fp_sub` / `fp_mul` / `fp_inv` / `fn_add` / `fn_mul` | 无分支 8×32-bit CIOS Montgomery + 公开指数链 $p-2$ / $n-2$ | **合规**（0 秘密分支） | 确认合规 |
| **V-11** | `crypto/p256/curve.mbt:168-266` | `point_double` / 完备 `Point::add` / 4-bit 固定窗口 `Point::mul` | **公开**（`Point::add` 经 `point_ct_select` 掩码覆盖 $P=\mathcal{O}$/$Q=\mathcal{O}$/$P=Q$/$P=-Q$；`Point::mul` 每 nibble 全扫描 `j = 0..15`） | **合规**（0 秘密分支/查表） | 确认合规 |
| **V-12** | `crypto/p256/curve.mbt:275-291` | `Point::encode_compressed` SEC1 前缀字节选择 | **秘密**（原实现使用 `if fp_sgn0(y_aff) == 1U`） | 历史秘密分支（**AUD-06**） | **已修复（v0.3.6）**：改为 `@ct.ct_select_byte(fp_sgn0(y_aff), b'\x03', b'\x02')` |
| **V-13** | `crypto/p384/field.mbt:289-304,490-564,606-727` | `u384_ct_select` / `mont_mul` / `fp_add` / `fp_sub` / `fp_mul` / `fp_inv` / `fn_add` / `fn_mul` | 无分支 12×32-bit CIOS Montgomery + 公开指数链 $p-2$ / $n-2$ | **合规**（0 秘密分支） | 确认合规 |
| **V-14** | `crypto/p384/curve.mbt:199-297` | `point_double` / 完备 `Point::add` / 4-bit 固定窗口 `Point::mul` | **公开**（完备无分支 Jacobian + 48B 固定 96 nibble × 16 项全线性扫描掩码选择） | **合规**（0 秘密分支/查表） | 确认合规 |
| **V-15** | `crypto/p384/curve.mbt:306-322` | `Point::encode_compressed` SEC1 前缀字节选择 | **秘密**（原实现使用 `if fp_sgn0(y_aff) == 1U`） | 历史秘密分支（**AUD-06**） | **已修复（v0.3.6）**：改为 `@ct.ct_select_byte(fp_sgn0(y_aff), b'\x03', b'\x02')` |
| **V-16** | `crypto/x25519/{field,x25519}.mbt` | `montgomery_ladder`（`t = 254..0`）、`fe_cswap`、`ct_is_all_zero_32` | 固定 255 轮无分支 `fe_cswap`（位掩码 `0L - swap`）+ 10-limb 25.5-bit 无分支域算术 + 全量 OR 零点检测 | **合规**（0 秘密分支/查表） | 确认合规 |
| **V-17** | `crypto/kdf/{hmac,hkdf,pbkdf2,blake2b,drbg}.mbt` | HMAC / HKDF / PBKDF2 / BLAKE2b / ChaCha20 DRBG | 固定轮 ARX（BLAKE2b `SIGMA[r%10][i]` 与 ChaCha20 均为公开轮下标）；HMAC `ipad`/`opad` 与 DRBG 棘轮状态均 `@ct.zeroize`（注：HMAC 的 `ipad`/`opad` 随后馈入流式哈希状态） | **合规**（0 秘密查表/分支） | 确认合规 |
| **V-18** | `crypto/kdf/argon2id.mbt:159-354` | `argon2id_full_checked`（内存矩阵 `mem`、地址块与工作缓冲） | **RFC 9106 规范强制定义**：Pass 0 Slice 0–1 使用数据无关地址块（Argon2i）；Pass 0 Slice 2–3 与 Pass ≥ 1 使用数据相关块索引（Argon2d）以抗 ASIC/GPU | **RFC 规范边界**（透明披露；**AUD-06** 补齐清零） | **已加固（v0.3.6 / v0.4.1）**：返回前调用 `@ct.zeroize*` 清零全部 9 组中间缓冲与内存矩阵，并拦截 `tag_len > 0x7FFFFF00` 溢出 |
| **V-19** | `crypto/kdf/scrypt.mbt:18-97,129-178,189-252` | `scrypt_salsa20_8_core` / `scrypt_romix`（`j = X mod N` 查表 `v[j]`） / `scrypt_checked` | `scrypt_salsa20_8_core` 为纯固定 8 轮 ARX；`ROMix` 中 `v[j]` 为 **RFC 7914 规范强制定义**的数据相关内存硬访问 | **RFC 规范边界**（透明披露；**AUD-06** 补齐清零） | **已加固（v0.3.6 / v0.4.1）**：返回前调用 `@ct.zeroize*` 清零 `v`/`x_buf`/`y_buf`/`tmp`/`b_out`，并拦截 `dk_len > 0x7FFFFF00` 溢出 |
| **V-20** | `voprf/{dleq,protocol}.mbt` | `generate_proof_with_r` / `verify_proof` / `derive_proof_r` | 标量乘全经 V-08/V-11/V-14 恒定时间路径；DLEQ 挑战比对走 `@ct.ct_eq`；Hedged DLEQ Nonce 绑定 `seed \|\| sk \|\| info \|\| blinded[]`（**AUD-01**） | **合规** | 确认合规 |
| **V-21** | `privacypass/privacypass.mbt:317,472-492` | `Issuer::verify_and_redeem` & `NonceRegistry::is_spent` | `token_key_id`、`challenge_digest`、`authenticator` 全部走 `@ct.ct_eq`，严格先验签后标记 Nonce 防污染 | **合规** | 确认合规 |
| **V-22** | `opaque/{ake,envelope}.mbt` | `recover_envelope`、`generate_ke3`、`server_finish`、`generate_ke2_for_unknown_user` | `Envelope.auth_tag`、`KE2.server_mac`、`KE3.client_mac` 全走 `@kdf.ct_equal`（委托 `@ct.ct_eq`）；`generate_ke2_for_unknown_user` 采用预置常量有效假公钥 `dummy_client_public_key` + 随机 `masking_key` + 全零 `Envelope`（RFC 9807 §6.3.2.2），与已知用户 `generate_ke2` 执行**完全相同的 6 次椭圆曲线标量乘** | **已加固（v0.4.1）** | 消除未知用户额外密钥派生引起的 +7%–13% 时序差 |
| **V-23** | `frost/{nonce,dkg,signing}.mbt` | `SigningNonces::consume`、`dkg_part2`、`sign`、`aggregate` | `SigningNonces::consume`（`nonce.mbt:79-80`）与 `dkg_part2`（`dkg.mbt:329-332`）立即以 `(ops.scalar_zero)()` 覆写结构体/数组槽位并置 `used = true`，阻断逻辑复用；`frost` 未直接依赖 `crypto/ct`（因 `p256::Scalar` 为不可变值结构体，旧堆副本交由宿主 GC 回收，与 §5-C 声明一致）；`aggregate` 仅处理公开承诺与公开验证份额 | **合规（逻辑防复用 + GC 边界声明）** | 确认合规 |
| **V-24** | 显式边界验证与十六进制编解码（`from_bytes` / `decode` / `hex_encode`） | `Scalar::from_bytes_canonical`、`Point::decode*`、`hex_encode` | 仅作用于显式外部 Wire 输入的规范性校验（结果即 API 错误码）或显式测试/日志序列化工具 | **声明边界**（见 §5-B） | 声明合规 |
| **V-25** | `crypto/rsa/{bigint,rsabssa,der}.mbt` | `mont_mul` / `mont_pow` / `limbs_mod_inv` / `limbs_cmp` / `rsa_private_op` / `rsabssa_blind_sign` / `rsabssa_finalize` / DER-PEM-SPKI 解析 | 固定长度 CIOS Montgomery 循环与公开指数位宽；`limbs_mod_inv` 固定 `2*32*k+2` 轮并以无分支掩码选择 `x1/x2`、`limbs_half_mod` 进位选择改为无分支掩码；`limbs_cmp` 改为全 limb 无早退扫描；`rsa_private_op` 的 CRT/非 CRT 路径循环次数仅依赖公开模数位宽；`rsabssa_blind_sign` 执行 `s^e == m` 故障检查并清零关键中间秘密（`limbs_mod_inv`/`mont_pow` 内部数组与非 CRT 路径由 GC 回收）；DER/PEM/SPKI 解析为公开输入校验边界 | **部分合规 + 残余风险披露**（见 §5-D） | **已加固（v0.5.0 红队修复）**：`limbs_cmp` 去除早退、`limbs_mod_inv` 结果无分支选择、`limbs_half_mod` 无分支进位、关键中间秘密清零、DER 长度溢出/非最小编码/重复参数/尾部数据严格拒绝；**未实现随机化 RSA blinding，未做实际时序测量** |

**总评**：全部椭圆曲线点乘、域算术、标量规约、SHA-2、X25519、HMAC/HKDF/PBKDF2/BLAKE2b/DRBG 及 MAC/Tag 校验热路径均实现 **0 秘密相关表下标、0 秘密相关控制流分支**；历史检出的 AUD-04 与 AUD-06 共 5 处细节分支/清零缺陷已全部修复并锁定回归。`crypto/rsa` 的模幂/模逆/比较已按固定循环与无分支选择加固，但**尚未实现随机化 RSA blinding 且未做时序实测**，按 §5-D 诚实披露为部分合规。

---

## 3. 核心恒定时间机制要点

1. **全线性扫描 4-bit 固定窗口标量乘（Ristretto255 / P-256 / P-384）**：
   - `Point::mul` 预先构造 16 项表 `tbl[0..15] = {0·P, 1·P, ..., 15·P}`，对标量的每个 4-bit nibble 固定执行 4 次倍点，并以公开循环索引 `j = 0..15` 遍历全部 16 项，通过 `@ct.ct_eq_u32(nib, j)` 生成全 1/全 0 位掩码喂入 `point_ct_select`，**秘密标量 nibble 从不作为数组下标**。
2. **完备无分支群加法与 CIOS Montgomery 算术**：
   - P-256（8×32-bit limb）与 P-384（12×32-bit limb）的 `Point::add` 同时计算一般加法与倍点结果，并用无分支 `point_ct_select` 依次覆盖 `h == 0 && r == 0`、`P == O`、`Q == O` 全部退化情况；
   - Ristretto255 的 `raw_sub8`、`Scalar::add`/`sub`/`sc_mont_mul` 与 `Point::encode` 全程采用 64-bit 无符号借位传播与位掩码选择。
3. **防 DSE 内存清零与逻辑槽位擦除（`crypto/ct::zeroize*` & `frost`）**：
   - `crypto/ct::zeroize*` 在写零后将结果累加到模块级可变变量，阻止编译器将敏感缓冲清零识别为死存储而优化消除；已覆盖 `crypto/kdf` 全部可变工作缓冲（`argon2id`、`scrypt`、`hmac`、`drbg`）；
   - `frost/nonce.mbt`（`SigningNonces::consume`）与 `frost/dkg.mbt`（`dkg_part2`）在消费后立即将秘密标量槽位覆写为 `(ops.scalar_zero)()` 并置 `used = true`，阻断一切逻辑复用或后续访问（前序不可变 `Scalar` 堆对象按 §5-C 边界交由宿主 GC 回收）。

---

## 4. 实测性能基线与发布产物体积（v0.4.1 历史基线；v0.5.0 未重新采集）

> 测量环境：Windows AMD64，MoonBit `0.1.20261119`（`moonc v0.10.22+124d61d05`），VS 2022 MSVC Build Tools。以下数字为 v0.4.1 历史基线；`v0.5.0` 新增 RSA/FROST 能力后尚未重新采集基准；产物体积见 §4.1（`b235055` RC3 实测）。  
> 复现命令：`moon bench --target wasm bench`、`vcvars64.bat && moon bench --target native bench`、`moon build cmd/main --target wasm --release`。

### 4.1 发布产物体积（零外部依赖、包含全部四大 IETF 协议栈）

| 产物 | 构建命令 | 体积 | 说明 |
| :--- | :--- | ---: | :--- |
| **`cmd/main` Release `.wasm`（`v0.4.1` 基线）** | `moon build cmd/main --target wasm --release` | **225,228 B (`220.0 KB`)** | 完整包含 Ristretto255 + P-256 + P-384 + X25519 + SHA-256/384/512 + Argon2id + scrypt + VOPRF + Privacy Pass + OPAQUE-3DH + FROST + 7 阶段 CLI |
| **`opaque/js_api` Release ESM `.js`（`v0.4.1` 基线）** | `moon build opaque/js_api --target js --release` | **999,026 B (`975.6 KB`)** | 零 npm 依赖、未压缩 ES Module（16 个导出函数，直接驱动 GitHub Pages 浏览器实验室与 Node HTTP 网关） |
| **`cmd/main` Release `.wasm`（`v0.5.0`）** | `moon build cmd/main --target wasm --release` | **197,026 B (`192.4 KB`)** | `b235055` RC3 实测（新增 RSA/FROST 后） |
| **`opaque/js_api` Release ESM `.js`（`v0.5.0`）** | `moon build opaque/js_api --target js --release` | **999,337 B (`975.9 KB`)** | `b235055` RC3 实测 |

### 4.2 23 项跨协议性能基准（Wasm vs. Native MSVC，均开启全量恒定时间）

| # | 基准项 | Wasm (`mean ± σ`) | Native MSVC (`mean ± σ`) |
| :---: | :--- | ---: | ---: |
| 1 | SHA-256 1KB | `65.47 µs ± 2.03 µs` | `39.45 µs ± 634.46 ns` |
| 2 | SHA-512 1KB | `51.19 µs ± 1.02 µs` | `29.81 µs ± 387.72 ns` |
| 3 | RFC 9380 XMD SHA-256 96B | `46.72 µs ± 517.20 ns` | `29.83 µs ± 338.11 ns` |
| 4 | Ristretto255 `hash_to_group` (Elligator-2) | `1.32 ms ± 35.79 µs` | `1.32 ms ± 28.51 µs` |
| 5 | Ristretto255 scalar mul (4-bit CT) | `10.65 ms ± 252.41 µs` | `16.11 ms ± 7.40 ms` |
| 6 | P-256 Simplified SWU `hash_to_curve` | `8.83 ms ± 257.67 µs` | `7.37 ms ± 138.83 µs` |
| 7 | P-256 scalar mul (4-bit CT) | `16.58 ms ± 301.93 µs` | `15.87 ms ± 278.32 µs` |
| 8 | Ristretto255 Base OPRF (Mode 0) full roundtrip | `38.18 ms ± 584.56 µs` | `41.79 ms ± 2.24 ms` |
| 9 | Ristretto255 VOPRF (Mode 1 + DLEQ) full roundtrip | `171.53 ms ± 4.51 ms` | `193.75 ms ± 21.74 ms` |
| 10 | Ristretto255 POPRF (Mode 2 + DLEQ) full roundtrip | `185.79 ms ± 3.70 ms` | `208.33 ms ± 6.17 ms` |
| 11 | P-256 Base OPRF (Mode 0) full roundtrip | `65.64 ms ± 892.53 µs` | `63.49 ms ± 722.56 µs` |
| 12 | P-256 VOPRF (Mode 1 + DLEQ) full roundtrip | `266.91 ms ± 1.92 ms` | `260.75 ms ± 5.33 ms` |
| 13 | P-256 POPRF (Mode 2 + DLEQ) full roundtrip | `300.12 ms ± 6.90 ms` | `292.05 ms ± 8.58 ms` |
| 14 | Ristretto255 VOPRF Batch-4 evaluate + verify | `323.71 ms ± 3.42 ms` | `364.10 ms ± 5.55 ms` |
| 15 | RFC 7748 X25519 scalar multiplication | `1.09 ms ± 17.77 µs` | `1.51 ms ± 34.58 µs` |
| 16 | RFC 9807 OPAQUE-Ristretto255-SHA512 registration | `60.78 ms ± 717.26 µs` | `65.58 ms ± 836.64 µs` |
| 17 | RFC 9807 OPAQUE-Ristretto255-SHA512 3DH login | `157.84 ms ± 5.64 ms` | `165.81 ms ± 961.89 µs` |
| 18 | RFC 9807 OPAQUE-Curve25519-SHA512 3DH login | `60.30 ms ± 1.19 ms` | `66.42 ms ± 619.35 µs` |
| 19 | RFC 9807 OPAQUE-P256-SHA256 3DH login | `261.35 ms ± 7.04 ms` | `243.08 ms ± 4.94 ms` |
| 20 | RFC 9591 FROST(ristretto255) 3-of-5 Pedersen DKG | `2.17 s ± 43.67 ms` | `2.45 s ± 36.59 ms` |
| 21 | RFC 9591 FROST(ristretto255) 3-of-5 sign+agg+verify | `276.13 ms ± 24.40 ms` | `181.99 ms ± 106.85 ms` |
| 22 | RFC 9591 FROST(P-256) 3-of-5 Pedersen DKG | `3.34 s ± 47.64 ms` | `3.25 s ± 112.98 ms` |
| 23 | RFC 9591 FROST(P-256) 3-of-5 sign+agg+verify | `422.19 ms ± 4.19 ms` | `406.90 ms ± 7.62 ms` |

> 注：OPAQUE-Curve25519-SHA512 3DH 登录在 Wasm 端仅 `60.30 ms`（快于 Ristretto255 AKE 的 `157.84 ms`），源于 X25519 10-limb Montgomery Ladder 的高效率（`1.09 ms`）；所有曲线点乘均保留 16 项全线性扫描以保证严格源码级恒定时间，`v0.5.0` 已评估 `#valtype` / `v128` SIMD（结论：保留纯标量实现，见 `docs/VERIFICATION_LOG.md` §5.3）；后续可在工具链成熟后重新评估值类型布局。

---

## 5. 声明的边界与非目标（诚实分类，绝不虚报）

**A. 规范强制定义的内存硬数据相关访问（V-18 / V-19）**：
- **RFC 9106 Argon2id**：第 1 轮前半段（Slices 0–1）使用数据无关寻址（Argon2i）防御同机缓存计时攻击；第 1 轮后半段及后续轮次（Slices 2–3 / Pass ≥ 1）按 RFC 9106 强制使用数据相关块索引（Argon2d）以抵抗 ASIC/GPU 硬件暴力破解。
- **RFC 7914 scrypt**：`ROMix` 步骤按标准定义以 `j = Integerify(X) mod N` 索引大内存表 `V[j]`。二者均属对应密码学标准的预期设计语义，本项目在返回前统一清零全部工作内存。

**B. 公开校验边界与极低概率标准重试（V-24）**：
- `Point::decode*`、`Scalar::from_bytes_canonical`、`Token::decode` 等入口对外部提交的 Wire 数据做合法性检查并返回明确错误，结果对调用方公开可见；
- `derive_key_pair_for_mode` 的 RFC 9497 计数器循环（`counter = 0..255` 跳过零标量）触发概率约 $2^{-252}$ / $2^{-256}$ / $2^{-384}$，与 RFC 9497 规范及 Cloudflare CIRCL 一致。

**C. Sans-I/O 宿主职责与运行时微架构边界**：
- **CSPRNG 与持久化防双花**：本库保持 0 外部依赖、源码 0 C/FFI，真随机种子与多节点原子 `NonceRegistry` 持久化均由宿主层负责；
- **JIT / Wasm / GC 信任基（TCB）**：源码与算法层恒定时间无法阻止 JS JIT 推测编译、Wasm VM 指令重排或托管 GC 搬移旧对象副本，亦不宣称免疫同机 Flush+Reload / Spectre 等硬件微架构攻击。

**D. `crypto/rsa` 审计状态与残余风险（V-25）**：
- **已落实**：32-bit limb CIOS Montgomery 乘法/模幂固定循环；二进制扩展 GCD 模逆固定轮数且结果选择无分支、`limbs_half_mod` 进位选择无分支；`limbs_cmp` 全 limb 扫描无早退；`rsabssa_blind_sign` 返回前执行 `s^e == m` 故障检查；`rsabssa_blind_sign`/`rsabssa_finalize` 与 CRT 路径清零关键中间秘密（`limbs_mod_inv`/`mont_pow` 内部数组、非 CRT 路径与 `rsabssa_blind_with_randomness` 的 `em`/`salt` 未显式清零，由 GC 回收）；DER/PEM/SPKI 解析严格拒绝长度溢出、非最小编码、重复/未知参数与尾部数据；Privacy Pass 层强制精确 2048-bit 模数与 48 字节盐。
- **未覆盖 / 残余风险**：`rsa_private_op` **未实现 RFC 9474 §7.1 建议的随机化 RSA blinding**；`rsabssa_blind` 的拒绝采样循环与错误路径分支仍依赖秘密值（仅泄露极小概率的拒绝事件）；未对 RSA 路径做实际时序测量或形式化验证；`crypto/rsa` 尚未经过独立第三方审计。高价值签发密钥应部署在 HSM/隔离进程，或在独立审计后再用于生产。

---

## 6. 回归与互操作验证链

- `moon fmt --check`、`moon info`（18 包 `.mbti` 0 意外漂移）、`moon check -d`（0 警告）；
- `moon test --target wasm/js/native -d`：**225 / 225 PASS**（三端一致，0 失败）；
- 跨语言双向互操作：**OpenSSL 3.5.6（10/10）** + **纯 Python RFC 预言机（11/11）** + **Go Cloudflare CIRCL（20/20，CI）** + **Rust ZcashFoundation FROST（8/8，CI）**。
