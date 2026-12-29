# MoonVOPRF 工程验证日志与三端实测实录

> 覆盖统一协议栈 **RFC 9497 VOPRF + RFC 9578 Privacy Pass + RFC 9807 OPAQUE-3DH + RFC 9591 FROST** 的六层验证闭环、各子包精确测试明细与零重复架构核验实录。

---

## 1. 六层验证闭环体系

```mermaid
flowchart LR
    L1["Layer 1\nIETF & FIPS 官方向量全覆盖\nRFC 9497 (24组)\nRFC 9578 A.1 (5组 P-384) · A.2 (5组 RSA)\nRFC 9474 A.3/A.4 (2组) · RFC 9807 (9组) · RFC 9591 (E.3+E.4)\nRFC 9380/9496/7748/9106/7914"]
    L2["Layer 2\n跨语言工业级双向对拍\nOpenSSL 3.5.6 (10/10) · Python RFC (11/11)\nGo Cloudflare CIRCL (20/20, CI)\nRust Zcash FROST (8/8, CI)"]
    L3["Layer 3\n90+ 项协议安全对抗测试\nVOPRF (24) / Privacy Pass (13)\nOPAQUE (27) / FROST (34)"]
    L4["Layer 4\n三端零警告回归\nWasm / JS / Native MSVC\n229/229 PASS · 0 Warnings"]
    L5["Layer 5\nWeb / HTTP / Native Async 冒烟\nWeb Lab (31/31) · Node HTTP (9/9)\nNative Async (3/3) · Consumer (4/4)"]
    L6["Layer 6\n23 项跨协议性能基准\nVOPRF / X25519 / OPAQUE / FROST\nbench/bench_wbtest.mbt"]

    L1 --> L2 --> L3 --> L4 --> L5 --> L6
```

---

## 2. 最新全量三端实测结果（Windows AMD64, MoonBit `0.1.20261218` / `moonc 1.0.0-rc3`, MSVC 2022, `v0.6.1`）

| 验证门禁 | 命令 | 实测结果 | 警告 / 失败 |
| :--- | :--- | :--- | :---: |
| 接口与格式检查 | `moon info && moon fmt --check && moon check -d` | 全 18 包通过（0 `.mbti` 意外变更） | **0 / 0** |
| **Wasm 全量测试** | `moon test --target wasm -d` | **229 / 229 PASSED** | **0 / 0** |
| **JS 全量测试** | `moon test --target js -d` | **229 / 229 PASSED** | **0 / 0** |
| **Native (MSVC) 全量测试** | `vcvars64.bat && moon test --target native -d` | **229 / 229 PASSED** | **0 / 0** |
| **RSA 模糊/畸形输入回归（`v0.6.1`）** | `moon test -p crypto/rsa -d` | **13 / 13 PASSED**（2,000 DER/PEM/SPKI + 1,000 随机签名/收尾 + 低接受率拒绝采样） | **0 / 0** |
| **Privacy Pass 模糊解码回归（`v0.6.1`）** | `moon test -p privacypass -d` | **25 / 25 PASSED**（1,500 随机缓冲 × 6 解码器 = 9,000 次调用） | **0 / 0** |
| **RSA Native 时序回归（`v0.6.1`）** | `python scripts/rsa_timing_ttest.py --rounds 3 --samples 600` | **3 轮 PASS**，`max |t| = 0.872`，均值差 ≤ 0.47% | **0 / 0** |
| **OpenSSL 3.5.6 双向互验** | `python harness/interop_openssl.py` | **10 / 10 PASSED**（SHA-256/384/512 + P-256/P-384，Wasm & JS） | **0 / 0** |
| **纯 Python RFC Wire 预言机** | `python harness/interop_rfc_suite.py` | **11 / 11 PASSED**（含 P384-SHA384 POPRF/PrivacyPass DLEQ） | **0 / 0** |
| **Go Cloudflare CIRCL 双向互验（Linux CI）** | `harness/external_interop/circl_interop` (`circl v1.6.1`) | **20 / 20**（RFC 9497 3 套件 × 3 模式双方向 + RFC 9578 P-384） | **0 / 0** |
| **Rust Zcash FROST 双向互验（Linux CI）** | `harness/external_interop/frost_interop` (`v2.2.0`) | **8 / 8**（`frost-ristretto255` & `frost-p256` 双方向 + 篡改拦截） | **0 / 0** |
| **7 阶段统一 CLI 演示** | `moon run --target wasm cmd/main` | **7 / 7 阶段全部 PASS**（覆盖 R255/P256/P384） | **0 / 0** |
| **四协议 JS ESM 浏览器冒烟** | `moon build opaque/js_api --target js --release && node examples/web-demo/smoke.mjs` | **31 / 31 PASSED**（含 P384-SHA384 Privacy Pass） | **0 / 0** |
| **零依赖 Node HTTP 网关冒烟** | `node examples/http-auth-demo/smoke_http.mjs` | **9 / 9 PASSED**（默认 P384-SHA384 Privacy Pass） | **0 / 0** |
| **原生 MoonBit Async HTTP 网关** | `cd examples/async_auth_server && moon test --target native -d` | **3 / 3 PASSED**（`@0.6.1`，含 R255 OPAQUE + P-384 Privacy Pass） | **0 / 0** |
| **外部消费端包验证** | `cd examples/consumer && moon test --target wasm -d && moon test --target js -d` | **4 / 4 PASSED**（`@0.6.1`，Wasm & JS，覆盖 R255/P256/P384） | **0 / 0** |
| **23 项跨协议性能基准 & 产物体积** | `moon bench --target wasm/native bench` & `cmd/main` `.wasm` | **23 / 23 PASS** · Release `.wasm` **`192.2 KB`**（`196,807 B`，`v0.6.0` RC3 3 轮实测；`opaque/js_api` `999,467 B`；`v0.4.1` 基线 `220.0 KB` / `225,228 B`，详见 [`CONSTANT_TIME.md`](CONSTANT_TIME.md) §4） | **0 / 0** |
| **RFC 9578 A.2 Blind RSA 官方向量** | `moon test -p privacypass --target wasm -d` | **5 / 5 端到端逐字节 PASS**（另含随机签发/批量/PSSZERO 拒绝/跨类型/2041-bit/Debug 脱敏等 19 项） | **0 / 0** |
| **RFC 9474 A.3/A.4 Blind RSA 官方向量** | `moon test -p crypto/rsa --target wasm -d` | **10 / 10 PASS**（含 A.3/A.4 向量、2041-bit 截断拒绝、DER 溢出、CRT 校验、PEM/SPKI 严格化、`limbs_cmp`） | **0 / 0** |
| **FROST Refresh / Resharing / Batch 测试** | `moon test -p CoolrfulDARkness/moonvoprf/frost --target wasm -d` | **54 / 54 PASS**（含 Refresh/Resharing/Batch 与 rogue resharing/可预测种子/Debug 脱敏回归） | **0 / 0** |
| **独立多节点协调示例** | `cd examples/frost_coordinator && moon run . --target wasm` | **5 / 5 阶段 PASS**（DKG → Refresh → Resharing → 批量签名/校验 → 作弊归因） | **0 / 0** |

### 2.1 各子包测试分布明细（合计 229 项）

| 包路径 | 测试数 | 核心覆盖内容 |
| :--- | :---: | :--- |
| `.` (`moonvoprf`) | 4 | 顶层门面 smoke 与 API 兼容回归 |
| `crypto/ct` | 1 | 恒定时间比较、选择与防 DSE 清零 |
| `crypto/sha2` | 3 | FIPS 180-4 SHA-256/384/512 + RFC 9380 XMD 官方向量（SHA-384 含两块消息与流式/clone KAT） |
| `crypto/ristretto255` | 5 | RFC 9496 编解码、非规范点拒绝、Elligator-2、无分支域/标量算术（含 `raw_sub8`） |
| `crypto/p256` | 6 | CIOS Montgomery 域/标量、完备 Jacobian 点加、无分支 SEC1 压缩、RFC 9380 SSWU |
| `crypto/p384` | 5 | 12×32-bit limb CIOS Montgomery 域/标量、无分支 SEC1 49B 压缩编解码、标量乘同态性与 `(n−1)G = −G`、确定性 hash_to_group（RFC 9380 §8.7 P384 套件） |
| `crypto/kdf` | 16 | RFC 4231 HMAC、RFC 5869 HKDF、RFC 8018 PBKDF2、RFC 7693 BLAKE2b、RFC 9106 §5.3 Argon2id、RFC 7914 §12 scrypt（含 `N=16384`、参数与输出长度溢出防护及工作缓冲清零）、ChaCha20 DRBG 快速密钥擦除与重播种子、RFC 9380 K.2/K.3 超长 DST 校验 |
| `crypto/x25519` | 7 | RFC 7748 §5.2（含 1,000 次迭代向量）、§6.1 ECDH、全部 14 个低阶/非规范小阶点拒收、RFC 9807 Curve25519 交叉校验、域算术白盒测试 |
| `crypto/rsa` | 13 | RFC 9474 Appendix A.3/A.4 官方向量（`RSABSSA-SHA384-PSS-Deterministic` 与 `PSSZERO-Deterministic`）、2041-bit 截断拒绝、DER 长度溢出、CRT 素数校验、PEM/SPKI 严格化、`limbs_cmp` 正确性 + **3 项 `v0.6.1` 模糊/拒绝采样回归** |
| `voprf` | 34 | IETF RFC 9497 `allVectors.json` **24/24 官方向量**（三套件 × 三模式，含单条与批量 DLEQ；A.4 P384-SHA384 8 组见 `rfc9497_p384_vectors_test.mbt`）+ 24 项安全对抗回归 + Debug 脱敏 |
| `privacypass` | 25 | RFC 9578 Type `0x0001` **标准 VOPRF(P-384, SHA-384) 套件**：**Appendix A.1 全部 5 组官方向量端到端逐字节校验**（`rfc9578_vectors_test.mbt`）+ 10 项单次/批量签发与核销、双花阻断、伪造证明与跨上下文拦截；Type `0x0002` **Blind RSA (2048-bit)**：**Appendix A.2 全部 5 组官方向量端到端逐字节校验**（`rfc9578_a2_vectors_test.mbt`）+ 随机签发/批量/PSSZERO 拒绝/跨类型/2041-bit/批量上限/Debug 脱敏 |
| `opaque` | 40 | **RFC 9807 Appendix C 全部 9 组官方向量**（Real 1–6 + Fake 1–3，覆盖 Ristretto255 / Curve25519 / P-256）+ **27 项对抗安全测试**（错口令、Fake `KE2` 抗枚举、Envelope/MAC 1-bit 翻转、重放、跨上下文/身份绑定、Argon2id/scrypt/PBKDF2 KSF）+ Debug 脱敏 |
| `opaque/js_api` | 12 | 3 套件 OPAQUE + 全三套件 Privacy Pass（含 `p384` 52B/96B/48B）+ FROST 演示 + 状态化 Privacy Pass 网关句柄 + 单次句柄防重放 + UTF-8（中/日/Emoji）+ 非法输入边界 |
| `frost` | 54 | **RFC 9591 Appendix E.3 & E.4 逐字节官方向量** + 2-of-3 / 3-of-5 Pedersen DKG + Feldman VSS + **34 项安全对抗测试**（Identifiable Abort 单/多作弊者归因、Nonce 复用拦截、未排序/重复/缺席承诺拒绝、DKG PoK 伪造与 Split-View 替换拦截、单位元注入、非规范点/标量拒绝）+ **10 项新增测试**（Proactive Share Refresh 2 项、2-of-3→3-of-5 动态 Resharing 2 项、Ristretto255/P-256 批量聚合与随机化批量校验 2 项、rogue resharing/深拷贝/可预测种子/Debug 脱敏 4 项） |
| `bench` | 1 | 基准套件健全性测试（另有 23 项 `@bench.T` 基准供 `moon bench bench` 运行） |
| `harness` | 3 | OpenSSL 3.5.6 实时动态生成的 SHA-256/384/512、NIST P-256（33B）与 NIST P-384（49B）密钥对/ECDH 反向互验快照 |
| **总计** | **229** | **全量通过（0 警告，0 失败）** |

---

## 3. 架构整合与真实工程防错实录

1. **零重复共享底座重构（消除 32 文件 / 9,613 LOC 冗余）**：
   - 将 `moonopaque` 的 RFC 9497 OPRF 调用完整迁移至共享 `CoolrfulDARkness/moonvoprf/voprf`（`oprf_blind` / `oprf_blind_with_scalar` / `oprf_blind_evaluate` / `oprf_finalize` / `derive_key_pair_for_mode(..., Mode::Oprf, ...)` / `validate_public_key`），`ClientRegistrationState` 与 `ClientLoginState` 直接封装 `@voprf.BlindState`，无需维护任何重复 OPRF 逻辑，**9/9 RFC 9807 官方向量与 27/27 对抗测试一次性全绿**。
   - 将 `moonfrost` 的 `ristretto255_sha512()` 与 `p256_sha256()` `SuiteOps` 直接实例化在共享 `crypto/ristretto255` 与 `crypto/p256` 之上（仅增量补充恒定时间 `Scalar::from_u32` 与 `Scalar::compare`），并严格遵循 RFC 9591 §6.2/§6.4 在 `serialize_element`/`deserialize_element` 中显式拒收单位元，**RFC 9591 Appendix E.3 & E.4 与 34 项对抗测试一次性全绿**。
   - `crypto/kdf/hmac.mbt` 通过共享 `@sha2.Sha256::clone()` / `@sha2.Sha512::clone()` 保留预计算 ipad/opad 压缩状态加速，同时彻底消除 2 份冗余 SHA-2 实现。
2. **Windows PowerShell UTF-8 编码防踩坑**：
   - 在 Windows PowerShell 5.1 下，`Get-Content` 默认使用本地代码页读取，会导致 `js_api_test.mbt` 中 UTF-8 测试用例（含中文/日文/Emoji）出现词法截断。采用 `.NET [System.IO.File]` 无 BOM UTF-8 读写后，Wasm / JS / Native 三端及 Node.js UTF-8 冒烟测试全部逐字节通过。
3. **MoonBit `v0.10.22` 错误处理语法对齐**：
   - `v0.10.22` 已移除 `try?` 简写；将 FROST 底层曲线异常解码测试统一改写为显式 `try Some(...) catch { _ => None }`，实现全仓 `-d` 严格模式 0 警告编译。
4. **`0.3.5` — RFC 9578 Type `0x0001` 标准套件合规整改（赛事驳回修复实录）**：
   - **驳回事由**：Type `0x0001` 指定 P-384/SHA-384，但既有签发/核销闭环绑定在 Ristretto255/SHA-512 或 P-256/SHA-256 上，请求与令牌与标准不兼容。
   - **整改**：新增 `crypto/p384`（12×32-bit limb CIOS Montgomery、恒定时间 4-bit 窗口标量乘、SEC1 49B 压缩、RFC 9380 §8.7 `P384_XMD:SHA-384_SSWU_RO_`，Z = −12、L = 72、k = 192）与 `crypto/sha2` SHA-384（SHA-512 换 IV + 48 字节截断，`expand_message_xmd` 参数 b=48/s=128）；`voprf` 增列 `P384Sha384` 套件并全模式接通；`privacypass` Type `0x0001` 全链路切换至标准套件。
   - **全部 P-384 常量独立复核**：p、a、b、Gx、Gy、n 逐字对照 SEC2/NIST 与 RFC 9497 §4.4，`n·G = O`（独立 EC 二进制法验证）、`G` 在曲线上、`p ≡ 3 (mod 4)`、R¹² ≡ R²（mod p 与 mod n）、`n·n₀ ≡ 1 (mod 2³²)`（与 P-256 既有 `n₀ = 0xEE00BC4F` 交叉验证同法）、SSWU `c1 = −B/A`、`c2 = B/(Z·A)`（与既有通过向量测试的 P-256 常量同式复核）。
   - **官方向量铁证**：RFC 9497 A.4 全部 8 组 P384-SHA384 向量（来源 cfrg/draft-irtf-cfrg-voprf `allVectors.json`，与 RFC 9497 发布文本 A.4.1 逐字段比对一致）与 RFC 9578 A.1 全部 5 组 VOPRF(P-384, SHA-384) 端到端向量（来源 RFC 9578 发布文本）均**一次性逐字节通过**；向量值提取后经 40 字段有序机器 diff 与源文本零差异确认。
   - **过程中的两处实现级防错**：(1) 常量 limb 誊写方向错误（12-limb 大端序打印顺序误读为 l0-first）由包内 `(n−1)·G = −G` 测试即时暴露并修正；(2) RFC 9578 A.1 向量测试首版误用 MoonBit 已弃用的字符串字面量直接转 `Bytes`（得到 ASCII 字节而非 hex 解码），以探针测试定位后改为显式 `a1_hex` 解码，随即 5/5 全绿。
   - 全量回归 **191/191 PASS**（新增 14 项：p384 核心 5 + A.4 向量 3 + A.1 向量 5 + SHA-384 KAT 1），`moon fmt --check` 与 `moon info` 干净，`.mbti` 变更均为预期新增导出。

---

## 4. 可复现验证命令清单

### Windows (PowerShell + VS 2022 MSVC Build Tools)

```powershell
$env:PATH = "$env:USERPROFILE\.moon\bin;$env:PATH"

# 1. 接口、格式与严格零警告类型检查
moon info; moon fmt --check; moon check -d

# 2. Wasm / JS / Native MSVC 三端全量回归 (229/229)
moon test --target wasm -d
moon test --target js -d
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && moon test --target native -d'

# 3. 7 阶段统一 CLI 演示 & OpenSSL 3.5.6 (10/10) + 纯 Python RFC 预言机 (11/11)
moon run --target wasm cmd/main
python harness/interop_openssl.py
python harness/interop_rfc_suite.py

# 4. 四协议 JS ESM 打包、Web/HTTP 冒烟 (31/31 + 9/9) 与 Native Async HTTP (3/3)
moon build opaque/js_api --target js --release
node examples/web-demo/smoke.mjs
node examples/http-auth-demo/smoke_http.mjs

# 5. 23 项跨协议性能基准 (VOPRF + X25519 + OPAQUE + FROST)
moon bench --target wasm bench
```

## 5. `v0.5.0` 新增能力与 `#valtype` / `v128` SIMD 评估实录

### 5.1 RFC 9578 Type `0x0002` Blind RSA (2048-bit)

- 新增 `crypto/rsa`：32-bit limb 大整数、CIOS Montgomery 乘法、常量时间模幂与二进制扩展 GCD 模逆、CRT 私钥运算、PKCS#8 PEM 与 PKCS#8/PKCS#1 DER 解析、RSASSA-PSS SPKI 构造/解析、EMSA-PSS-ENCODE/VERIFY、MGF1-SHA384，以及 `rsabssa_blind_with_randomness` / `rsabssa_blind` / `rsabssa_blind_sign` / `rsabssa_finalize` / `rsabssa_verify` / `rsabssa_verify_any`。
- 实现遵循 RFC 9578 §6 与 RFC 9474：`token_key_id = SHA256(RSASSA-PSS SPKI DER)`，`emBits = modBits - 1`（RFC 9474 errata 9089）；`crypto/rsa` 底层支持 `RSABSSA-SHA384-PSS-Deterministic` 与 `RSABSSA-SHA384-PSSZERO-Deterministic` 两种变体（A.3/A.4 向量均通过），但 Privacy Pass Type `0x0002` 层按 RFC 9578 §6.4/§6.5 强制 2048-bit 模数与 48 字节盐，拒绝 0 字节盐（PSSZERO）令牌。
- `privacypass` 新增 `BlindRsaIssuer`（抽象类型）/ `BlindRsaClient`（字段私有）/ `BlindRsaTokenResponse`（公开字段）/ `verify_blind_rsa_token`，支持单次与批量签发/核销；`TokenChallenge::encode` 允许 Type `0x0002`，Type `0x0001` 路径显式拒绝 Type `0x0002` challenge。
- 官方向量：RFC 9578 Appendix A.2 全部 5 组端到端逐字节通过；RFC 9474 Appendix A.3/A.4 全部 2 组通过。

### 5.2 FROST Proactive Share Refresh / 动态 Resharing / 批量签名聚合校验

- `frost/refresh.mbt`：每个参与者生成零常数项 `t-1` 次多项式并承诺 `a_1..a_{t-1}`；Round 3 校验份额后把增量加到签名份额与验证份额，群公钥不变、旧验证份额失效；混合新旧 epoch 份额无法生成有效签名。
- `frost/reshare.mbt`：旧参与者作为 dealer，以 `lambda_i * f(i)` 为常数项生成新多项式，并强制校验 `C_0 == lambda_i * PK_i`；`reshare_part3` 新增旧 `PublicKeyPackage` 参数，强制 `round1_packages.length() >= old_min_signers`、每个 round1 identifier 属于旧 `verifying_shares`、派生群公钥等于旧群公钥；`reshare_part1` 深拷贝旧公钥包防数组别名；支持 2-of-3 → 3-of-5，新参与者 ID 固定为 `1..new_max_signers`。
- `frost/batch.mbt`：`SigningRound` / `SignatureVerificationItem` / `aggregate_batch` / `verify_signature` / `verify_signature_batch`（32 字节不可预测种子 + 全部待验项 transcript 哈希派生权重）/ `verify_signature_batch_all` / `aggregate_and_verify_batch`（空 rounds 返回 `InvalidParameters`）。
- 独立示例 `examples/frost_coordinator` 实测 5 阶段全部通过：DKG 2-of-3 → Proactive Refresh → Resharing 2-of-3→3-of-5 → 3 条消息批量聚合与批量校验 → 篡改份额触发 `CheaterDetected([3])`。

### 5.3 `#valtype` / `v128` SIMD 评估（结论：保留纯标量实现，不合入）

在独立临时模块中以 2-lane `i64x2` 原型实现 BLAKE2b 压缩函数与 Argon2id `P` 置换（使用 `moonbitlang/core/simd` 实验包），与现有纯标量实现逐位比对一致后，在 Windows AMD64 上以 `moon bench --release` 实测：

| 基准 | 标量 Wasm | SIMD Wasm | 标量 Native | SIMD Native |
| :--- | ---: | ---: | ---: | ---: |
| BLAKE2b 1KB | `66.82 µs ± 1.37 µs` | `94.60 µs ± 1.46 µs`（+41.6%） | `31.93 µs ± 0.65 µs` | `486.97 µs ± 23.05 µs`（+1425%） |
| Argon2id t=2 m=64 p=1 | `2.97 ms ± 48.33 µs` | `3.37 ms ± 49.82 µs`（+13.5%） | `1.53 ms ± 57.54 µs` | `11.22 ms ± 537.08 µs`（+633%） |
| SHA-512 1KB | `49.21 µs ± 1.75 µs` | 未实现（单流无 2-lane 映射） | `29.39 µs ± 0.55 µs` | 未实现 |

- **原因**：`i64x2` 仅 2 条 64-bit lane，BLAKE2b/Argon2id 每轮需跨 lane 重排（`i8x16_shuffle`）与消息重打包；`@simd` 缺少 64-bit rotate intrinsic，rotate 需 2 次移位 + 1 次 OR；Native 后端对 `V128` 的 lowering 开销远高于标量。SHA-512 单流每轮依赖不同字与不同旋转量，无法自然映射到 2-lane；只有批量并行两条独立消息才可能受益，但会改变公开 API 语义。
- **`#valtype`**：编译器明确拒绝含 `mut` 字段的 `#valtype` 结构（错误 `4173: Value type is not allowed for struct with mutable field`）；BLAKE2b/Argon2id/SHA-512 的热状态均为可变标量局部变量或 `FixedArray`，没有可安全改为不可变值类型的高频小结构，因此 `#valtype` 对这三者无直接收益。
- **结论**：保留现有纯标量参考实现；不向根模块引入实验性 `moonbitlang/core/simd` 依赖，避免破坏三端零警告与零外部依赖约束。若未来 `@simd` 提供 64-bit rotate 且 Native lowering 改善，可重新评估。

### 5.4 2026-12-25 红队审计修复（v0.5.0）

- **P1-1 rogue resharing**：`reshare_part3` 绑定旧 `PublicKeyPackage`/旧门限/旧参与者集合，并强制派生群公钥等于旧群公钥；`reshare_part1` 深拷贝旧公钥包；新增 rogue resharing 与数组别名回归测试。
- **P2-1 可预测 DRBG 批量绕过**：`verify_signature_batch` / `aggregate_and_verify_batch` 改为接收 32 字节种子，权重由 `H2(domain || seed || transcript || index || counter)` 派生并绑定全部待验项；新增报告伪造构造回归测试。
- **P2-2/P2-3 私钥封装与 Debug 泄露**：`RsaPrivateKey`、`BlindRsaIssuer` 改为抽象类型；`BlindRsaClientState`、`ClientRequestState`、`BlindState`、`KeyPair`、`ServerSetup`、`RegistrationRecord`、`LoginResult`、`KeyPackage`、`RefreshRound2Package`、`ReshareRound2Package`、`DkgRound2Package` 的 Debug 输出脱敏为 `<redacted>`。
- **P2-4/P3-1 非字节对齐模数**：`rsabssa_verify` 在 `I2OSP` 前检查 `m < 2^emBits`；Privacy Pass 层强制精确 2048-bit 模数。
- **P2-5/P3-4 DER/PEM/SPKI 严格化**：`der_read_tlv` 使用 checked 长度边界；拒绝非最小长度、重复/未知参数、错误 `trailerField`、尾部数据、PEM 标签不匹配/非 4 倍数 base64/中间 padding。
- **P2-6 盐长**：Privacy Pass Type `0x0002` 仅接受 48 字节盐，拒绝 PSSZERO 令牌；RFC 9474 A.4 低层向量仍通过。
- **P2-7 跨类型 challenge**：Type `0x0001` 的 `Client::create_request` 与 `Issuer::verify_and_redeem` 显式校验 `challenge.token_type == 0x0001`。
- **P3 其他**：`prime_order_verify` 拒绝 identity 公钥/R；CRT 私钥拒绝 `p=1`/不平衡素数；`limbs_cmp` 改为全 limb 无早退、`limbs_mod_inv` 结果无分支选择并清零关键中间秘密；`BlindRsaClient::finalize_batch` 增加 `>65535` 上限；`examples/frost_coordinator` 增加 verifying share 变化断言与 CI 任务；RSA 未实现随机化 blinding 的残余风险已记录于 `docs/CONSTANT_TIME.md` §5-D。
- **P2-3 说明**：`KeyPair.sk`、`BlindState.blind/input`、`KeyPackage.signing_share` 与 DKG/Refresh/Reshare Round 2 包的 `secret_share` 为调用方持有的秘密字段，本轮仅脱敏 `Debug` 输出，未改为私有字段（避免破坏既有 API 与大量调用点）；已在 README 安全说明中明确。
- **第二轮红队复审修复（2026-12-27）**：`limbs_half_mod` 进位选择改为无分支掩码；`Token` 增加脱敏 `Debug`；`examples/consumer` 与 `examples/async_auth_server` 的 pin 同步为 `@0.5.0`；`privacypass/rfc9578_a2_vectors_test.mbt` 原始控制字节改为转义；`THIRD_PARTY_NOTICES.md` 补充 RFC 9474 与 RFC 9578 A.2 归属；`examples/frost_coordinator` 通过 `moon fmt --check`；`docs/CONSTANT_TIME.md` 收窄清零声明并修正 `#valtype` 前瞻表述。

### 5.5 v0.6.0 安全加固与基准重采（2026-12-28）

- **RSA blinding**：`rsa_private_op_blinded` 实现 RFC 9474 §7.1 随机化 RSA blinding；`rsabssa_blind_sign` 与 `BlindRsaIssuer::issue`/`issue_batch` 新增 `@kdf.Drbg` 参数；新增不同 DRBG 下盲签结果一致性的回归测试。
- **秘密字段封装**：`KeyPair.sk`、`BlindState.blind/input`、`KeyPackage.signing_share`、`DkgRound2Package.secret_share`、`RefreshRound2Package.secret_share`、`ReshareRound2Package.secret_share` 改为 `priv` 字段；新增显式访问器与 `BlindState::new`/`DkgRound2Package::new`/`RefreshRound2Package::new`/`ReshareRound2Package::new` 构造器。
- **基准重采**：23 项基准在 RC3 下重跑 3 轮（Wasm / Native 各 3 次），更新 `docs/CONSTANT_TIME.md` §4 与 README。
- **回归验证**：三端 **225/225 PASS**；RFC 9578 A.2 5/5、RFC 9474 A.3/A.4 10/10、FROST 54/54；`cmd/main` Release `.wasm` `196,807 B`、`opaque/js_api` `999,467 B`。
---

### 5.6 v0.6.1 审计准备与残余边界控制（2026-12-29）

- **模糊/畸形输入回归**：新增 `crypto/rsa/rsa_fuzz_test.mbt`（2,000 组随机 DER/PEM/SPKI、1,000 组随机签名/收尾输入、低接受率模数拒绝采样路径）与 `privacypass/pp_fuzz_test.mbt`（1,500 组随机缓冲 × 6 个公开解码器，共 9,000 次调用）；三端测试 **229/229 PASS**（原 225 + 4）。
- **RSA 私钥路径实际时序测量**：新增 `scripts/rsa_timing_ttest.py`，在 Windows 11 x64（Intel i9-13900HX，Native MSVC，RC3）上以 RFC 9578 A.2 的 2048-bit 密钥对 `rsabssa_blind_sign` 做 3 轮 × 600 样本（低/高汉明重量两类 256 字节盲消息按确定性伪随机顺序交错），Welch `t` 分别为 `-0.136`、`-0.399`、`+0.872`（`max |t| = 0.872`，阈值 4.0），均值差 ≤ 0.47%；未观察到输入类别相关时序差异。该测量是宿主/工具链相关的回归冒烟，不是形式化证明。
- **文档与流程控制**：新增 `SECURITY.md`、`docs/AUDIT_READINESS.md`、`docs/DEPLOYMENT_HARDENING.md`；`docs/CONSTANT_TIME.md` §5-D 增补实际时序数据、拒绝采样概率界与 `rsabssa_blind_with_randomness` 控制选项；`docs/SECURITY_AUDIT.md` §3.3 记录本轮变更。
- **版本与示例**：`moon.mod` 与 `examples/{consumer,async_auth_server,frost_coordinator}` pin 更新为 `0.6.1`；发布产物体积保持 `cmd/main` **196,807 B**、`opaque/js_api` **999,467 B**（未改动库源码）。
