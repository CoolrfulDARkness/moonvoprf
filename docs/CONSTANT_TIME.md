# MoonVOPRF 恒定时间（Constant-Time）逐访问点审计清单

> **版本**：v0.6.1（`main`）· **定位**：覆盖 `CoolrfulDARkness/moonvoprf` 全密码底座与四大上层协议（`crypto/{ct,sha2,kdf,ristretto255,p256,p384,x25519,rsa}`、`voprf`、`privacypass`、`opaque`、`frost`）的逐访问点秘密相关内存访问、秘密依赖分支与内存清零完整审计清单，及 Wasm / Native MSVC 实测性能与产物体积基线。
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
  4. 全部修复项经 Wasm / JS / Native 三端回归测试（当前 229/229）、IETF 官方向量、OpenSSL 3.5.6（10/10）、纯 Python RFC 预言机（11/11）、Go Cloudflare CIRCL（20/20）与 Rust Zcash FROST（8/8）全量验证。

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
| **V-25** | `crypto/rsa/{bigint,rsabssa,der}.mbt` | `mont_mul` / `mont_pow` / `limbs_mod_inv` / `limbs_cmp` / `rsa_private_op` / `rsabssa_blind_sign` / `rsabssa_finalize` / DER-PEM-SPKI 解析 | 固定长度 CIOS Montgomery 循环与公开指数位宽；`limbs_mod_inv` 固定 `2*32*k+2` 轮并以无分支掩码选择 `x1/x2`、`limbs_half_mod` 进位选择改为无分支掩码；`limbs_cmp` 改为全 limb 无早退扫描；`rsa_private_op` 的 CRT/非 CRT 路径循环次数仅依赖公开模数位宽；`rsabssa_blind_sign` 执行 `s^e == m` 故障检查并清零关键中间秘密（`limbs_mod_inv`/`mont_pow` 内部数组与非 CRT 路径由 GC 回收）；DER/PEM/SPKI 解析为公开输入校验边界 | **部分合规 + 残余风险披露**（见 §5-D） | **已加固（v0.5.0 红队修复 + v0.6.0 RSA blinding）**：`limbs_cmp` 去除早退、`limbs_mod_inv` 结果无分支选择、`limbs_half_mod` 无分支进位、关键中间秘密清零、DER 长度溢出/非最小编码/重复参数/尾部数据严格拒绝；**v0.6.0 已实现 RFC 9474 §7.1 随机化 RSA blinding**（`rsa_private_op_blinded`，`rsabssa_blind_sign`/`BlindRsaIssuer::issue` 接收 `@kdf.Drbg`）；未做实际时序测量，未经过独立第三方审计 |

**总评**：全部椭圆曲线点乘、域算术、标量规约、SHA-2、X25519、HMAC/HKDF/PBKDF2/BLAKE2b/DRBG 及 MAC/Tag 校验热路径均实现 **0 秘密相关表下标、0 秘密相关控制流分支**；历史检出的 AUD-04 与 AUD-06 共 5 处细节分支/清零缺陷已全部修复并锁定回归。`crypto/rsa` 的模幂/模逆/比较已按固定循环与无分支选择加固，并在 `v0.6.0` 实现 **RFC 9474 §7.1 随机化 RSA blinding**；尚未做实际时序测量与独立第三方审计，按 §5-D 诚实披露为部分合规。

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

## 4. 实测性能基线与发布产物体积（v0.6.0 基准实测，v0.6.1 库源码未变并沿用；RC3 3 轮；v0.4.1 历史基线保留对照）

> 测量环境：Windows AMD64，MoonBit `0.1.20261218`（`moonc v1.0.0-rc3+59b6157b9`），VS 2022 MSVC Build Tools；下表为 `v0.6.0` 3 轮独立运行均值 ± 标准差。`v0.4.1` 历史基线（`moon 0.1.20261119`）保留在 `docs/VERIFICATION_LOG.md` §5 对照；产物体积见 §4.1。
> 复现命令：`moon bench --target wasm bench`、`vcvars64.bat && moon bench --target native bench`、`moon build cmd/main --target wasm --release`。

### 4.1 发布产物体积（零外部依赖、包含全部四大 IETF 协议栈）

| 产物 | 构建命令 | 体积 | 说明 |
| :--- | :--- | ---: | :--- |
| **`cmd/main` Release `.wasm`（`v0.4.1` 基线）** | `moon build cmd/main --target wasm --release` | **225,228 B (`220.0 KB`)** | 完整包含 Ristretto255 + P-256 + P-384 + X25519 + SHA-256/384/512 + Argon2id + scrypt + VOPRF + Privacy Pass + OPAQUE-3DH + FROST + 7 阶段 CLI |
| **`opaque/js_api` Release ESM `.js`（`v0.4.1` 基线）** | `moon build opaque/js_api --target js --release` | **999,026 B (`975.6 KB`)** | 零 npm 依赖、未压缩 ES Module（16 个导出函数，直接驱动 GitHub Pages 浏览器实验室与 Node HTTP 网关） |
| **`cmd/main` Release `.wasm`（`v0.5.0`）** | `moon build cmd/main --target wasm --release` | **197,026 B (`192.4 KB`)** | `b235055` RC3 实测（新增 RSA/FROST 后） |
| **`opaque/js_api` Release ESM `.js`（`v0.5.0`）** | `moon build opaque/js_api --target js --release` | **999,337 B (`975.9 KB`)** | `b235055` RC3 实测 |
| **`cmd/main` Release `.wasm`（`v0.6.0`）** | `moon build cmd/main --target wasm --release` | **196,807 B (`192.2 KB`)** | `v0.6.0` RC3 实测（RSA blinding + 秘密字段封装） |
| **`opaque/js_api` Release ESM `.js`（`v0.6.0`）** | `moon build opaque/js_api --target js --release` | **999,467 B (`976.0 KB`)** | `v0.6.0` RC3 实测 |

### 4.2 23 项跨协议性能基准（Wasm vs. Native MSVC，均开启全量恒定时间）

| # | 基准项 | Wasm (`mean ± σ`) | Native MSVC (`mean ± σ`) |
| :---: | :--- | ---: | ---: |
| 1 | SHA-256 1KB | `12.10 µs ± 1.07 µs` | `8.30 µs ± 332.97 ns` |
| 2 | SHA-512 1KB | `9.65 µs ± 841.70 ns` | `6.88 µs ± 247.84 ns` |
| 3 | RFC 9380 XMD SHA-256 96B | `9.93 µs ± 895.67 ns` | `7.34 µs ± 1.56 µs` |
| 4 | Ristretto255 `hash_to_group` (Elligator-2) | `292.26 µs ± 24.72 µs` | `298.19 µs ± 10.06 µs` |
| 5 | Ristretto255 scalar mul (4-bit CT) | `2.71 ms ± 288.79 µs` | `2.75 ms ± 222.26 µs` |
| 6 | P-256 Simplified SWU `hash_to_curve` | `1.66 ms ± 148.55 µs` | `1.61 ms ± 83.80 µs` |
| 7 | P-256 scalar mul (4-bit CT) | `3.63 ms ± 332.57 µs` | `3.37 ms ± 129.70 µs` |
| 8 | Ristretto255 Base OPRF (Mode 0) full roundtrip | `9.02 ms ± 735.22 µs` | `8.89 ms ± 101.43 µs` |
| 9 | Ristretto255 VOPRF (Mode 1 + DLEQ) full roundtrip | `40.35 ms ± 3.63 ms` | `40.21 ms ± 868.15 µs` |
| 10 | Ristretto255 POPRF (Mode 2 + DLEQ) full roundtrip | `46.98 ms ± 3.91 ms` | `44.91 ms ± 722.23 µs` |
| 11 | P-256 Base OPRF (Mode 0) full roundtrip | `14.45 ms ± 1.07 ms` | `12.82 ms ± 334.10 µs` |
| 12 | P-256 VOPRF (Mode 1 + DLEQ) full roundtrip | `58.66 ms ± 5.46 ms` | `53.84 ms ± 676.21 µs` |
| 13 | P-256 POPRF (Mode 2 + DLEQ) full roundtrip | `66.34 ms ± 5.80 ms` | `61.05 ms ± 1.19 ms` |
| 14 | Ristretto255 VOPRF Batch-4 evaluate + verify | `80.73 ms ± 8.15 ms` | `81.51 ms ± 729.95 µs` |
| 15 | RFC 7748 X25519 scalar multiplication | `268.78 µs ± 26.82 µs` | `360.62 µs ± 2.64 µs` |
| 16 | RFC 9807 OPAQUE-Ristretto255-SHA512 registration | `14.73 ms ± 1.25 ms` | `14.38 ms ± 95.68 µs` |
| 17 | RFC 9807 OPAQUE-Ristretto255-SHA512 3DH login | `37.55 ms ± 3.31 ms` | `36.22 ms ± 2.13 ms` |
| 18 | RFC 9807 OPAQUE-Curve25519-SHA512 3DH login | `14.57 ms ± 1.32 ms` | `14.06 ms ± 1.39 ms` |
| 19 | RFC 9807 OPAQUE-P256-SHA256 3DH login | `57.25 ms ± 2.54 ms` | `47.58 ms ± 4.51 ms` |
| 20 | RFC 9591 FROST(ristretto255) 3-of-5 Pedersen DKG | `554.90 ms ± 1.56 ms` | `518.23 ms ± 21.92 ms` |
| 21 | RFC 9591 FROST(ristretto255) 3-of-5 sign+agg+verify | `66.46 ms ± 956.71 µs` | `62.08 ms ± 456.82 µs` |
| 22 | RFC 9591 FROST(P-256) 3-of-5 Pedersen DKG | `800.04 ms ± 2.95 ms` | `654.01 ms ± 62.27 ms` |
| 23 | RFC 9591 FROST(P-256) 3-of-5 sign+agg+verify | `96.32 ms ± 551.60 µs` | `78.28 ms ± 6.65 ms` |

> 注：OPAQUE-Curve25519-SHA512 3DH 登录在 Wasm 端仅 `14.57 ms`（快于 Ristretto255 AKE 的 `37.55 ms`），源于 X25519 10-limb Montgomery Ladder 的高效率（`268.78 µs`）；所有曲线点乘均保留 16 项全线性扫描以保证严格源码级恒定时间，`v0.5.0` 已评估 `#valtype` / `v128` SIMD（结论：保留纯标量实现，见 `docs/VERIFICATION_LOG.md` §5.3）；后续可在工具链成熟后重新评估值类型布局。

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
- **JIT / Wasm / GC 信任基（TCB）**：源码与算法层恒定时间无法阻止 JS JIT 推测编译、Wasm VM 指令重排或托管 GC 搬移旧对象副本，亦不宣称免疫同机 Flush+Reload / Spectre 等硬件微架构攻击。可落地的缩小/控制措施（Native 优先、独立签名进程、HSM/KMS、关闭 core dump、CPU 隔离、部署硬件时序回归等）见 [`DEPLOYMENT_HARDENING.md`](DEPLOYMENT_HARDENING.md)。

**D. `crypto/rsa` 审计状态与残余风险（V-25）**：
- **已落实**：32-bit limb CIOS Montgomery 乘法/模幂固定循环；二进制扩展 GCD 模逆固定轮数且结果选择无分支、`limbs_half_mod` 进位选择无分支；`limbs_cmp` 全 limb 扫描无早退；`rsabssa_blind_sign` 返回前执行 `s^e == m` 故障检查；`rsabssa_blind_sign`/`rsabssa_finalize` 与 CRT 路径清零关键中间秘密（`limbs_mod_inv`/`mont_pow` 内部数组、非 CRT 路径与 `rsabssa_blind_with_randomness` 的 `em`/`salt` 未显式清零，由 GC 回收）；**`v0.6.0` 实现 RFC 9474 §7.1 随机化 RSA blinding**：`rsa_private_op_blinded` 从调用方 `@kdf.Drbg` 采样与 `n` 互素的随机 `r`，计算 `(m·r^e)^d·r^-1 mod n`，并在返回前清零 `r`/`r^-1`/`r^e`/`m_blind`/`s_blind`；`rsabssa_blind_sign` 与 `BlindRsaIssuer::issue`/`issue_batch` 现要求传入 `@kdf.Drbg`；DER/PEM/SPKI 解析严格拒绝长度溢出、非最小编码、重复/未知参数与尾部数据；Privacy Pass 层强制精确 2048-bit 模数与 48 字节盐。
- **已补充的实际时序测量（`v0.6.1`）**：新增 [`scripts/rsa_timing_ttest.py`](../scripts/rsa_timing_ttest.py)，在 Windows 11 x64（Intel i9-13900HX，Native MSVC，RC3）上以 RFC 9578 A.2 的 2048-bit 密钥对 `rsabssa_blind_sign` 做 3 轮 × 600 样本（低/高汉明重量两类 256 字节盲消息按确定性伪随机顺序交错），每轮用 `@bench.monotonic_clock_start/end` 记录单次耗时并计算 Welch `t`：

  | 轮次 | 样本（低/高） | 均值（µs，低/高） | 中位数（µs，低/高） | Welch `t` | 均值差 |
  | :---: | :---: | :---: | :---: | :---: | :---: |
  | 1 | 292 / 308 | 25,125.2 / 25,143.3 | 24,908.2 / 24,926.0 | -0.136 | -0.07% |
  | 2 | 292 / 308 | 25,058.8 / 25,112.7 | 24,835.0 / 24,860.7 | -0.399 | -0.22% |
  | 3 | 292 / 308 | 25,245.1 / 25,127.2 | 24,963.0 / 24,903.7 | +0.872 | +0.47% |

  `max |t| = 0.872`（脚本默认阈值 4.0），未观察到输入类别相关的时序差异；测量仅覆盖当前宿主/工具链/密钥，不是形式化证明，Wasm/JS、ARM、macOS 与共享物理核环境仍需单独测量。
- **拒绝采样边界（不可由代码消除，但可量化与控制）**：`rsabssa_blind` 按 RFC 9474 在客户端均匀采样 256 字节候选，接受条件为 `0 < r < n`；对标准 2048-bit 模数（最高位为 1），单次接受概率 ≥ 1/2，期望尝试 ≤ 2 次，`P(≥k 次尝试) ≤ 2^{-(k-1)}`。拒绝事件只依赖客户端新鲜随机候选，不涉及消息或私钥；调用方如需完全掌控采样，可用 `rsabssa_blind_with_randomness` 自行提供均匀 blind。`v0.6.1` 新增低接受率模数回归测试，覆盖拒绝循环终止与输出长度。
- **模糊/畸形输入回归（`v0.6.1` 新增）**：RSA 侧 2,000 组随机 DER/PEM/SPKI、1,000 组随机签名/收尾输入；Privacy Pass 侧 1,500 组随机缓冲 × 6 个公开解码器（共 9,000 次调用），均要求类型化拒绝且不触发 panic/abort。
- **仍未覆盖 / 残余风险**：尚未经过独立第三方商业密码审计；未做形式化验证；时序测量未覆盖全部平台/运行时。高价值签发密钥应部署在 HSM/隔离进程，并在独立审计后再用于生产。

---

## 6. 回归与互操作验证链

- `moon fmt --check`、`moon info`（18 包 `.mbti` 0 意外漂移）、`moon check -d`（0 警告）；
- `moon test --target wasm/js/native -d`：**229 / 229 PASS**（三端一致，0 失败；含新增 RSA/Privacy Pass 模糊回归）；
- 跨语言双向互操作：**OpenSSL 3.5.6（10/10）** + **纯 Python RFC 预言机（11/11）** + **Go Cloudflare CIRCL（20/20，CI）** + **Rust ZcashFoundation FROST（8/8，CI）**。
