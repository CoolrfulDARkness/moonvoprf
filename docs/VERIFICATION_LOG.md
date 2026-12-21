# MoonVOPRF 工程验证日志与三端实测实录

> 覆盖统一协议栈 **RFC 9497 VOPRF + RFC 9578 Privacy Pass + RFC 9807 OPAQUE-3DH + RFC 9591 FROST** 的六层验证闭环、各子包精确测试明细与零重复架构核验实录。

---

## 1. 六层验证闭环体系

```mermaid
flowchart LR
    L1["Layer 1\nIETF & FIPS 官方向量全覆盖\nRFC 9497 (24组)\nRFC 9578 A.1 (5组 P-384)\nRFC 9807 (9组) · RFC 9591 (E.3+E.4)\nRFC 9380/9496/7748/9106/7914"]
    L2["Layer 2\n跨语言工业级双向对拍\nOpenSSL 3.5.6 (10/10) · Python RFC (11/11)\nGo Cloudflare CIRCL (20/20, CI)\nRust Zcash FROST (8/8, CI)"]
    L3["Layer 3\n90+ 项协议安全对抗测试\nVOPRF (24) / Privacy Pass (10)\nOPAQUE (27) / FROST (34)"]
    L4["Layer 4\n三端零警告回归\nWasm / JS / Native MSVC\n194/194 PASS · 0 Warnings"]
    L5["Layer 5\nWeb / HTTP / Native Async 冒烟\nWeb Lab (31/31) · Node HTTP (9/9)\nNative Async (3/3) · Consumer (4/4)"]
    L6["Layer 6\n23 项跨协议性能基准\nVOPRF / X25519 / OPAQUE / FROST\nbench/bench_wbtest.mbt"]

    L1 --> L2 --> L3 --> L4 --> L5 --> L6
```

---

## 2. 最新全量三端实测结果（Windows AMD64, MoonBit `v0.10.22`, MSVC 2022, `v0.4.1`）

| 验证门禁 | 命令 | 实测结果 | 警告 / 失败 |
| :--- | :--- | :--- | :---: |
| 接口与格式检查 | `moon info && moon fmt --check && moon check -d` | 全 17 包通过（0 `.mbti` 意外变更） | **0 / 0** |
| **Wasm 全量测试** | `moon test --target wasm -d` | **194 / 194 PASSED** | **0 / 0** |
| **JS 全量测试** | `moon test --target js -d` | **194 / 194 PASSED** | **0 / 0** |
| **Native (MSVC) 全量测试** | `vcvars64.bat && moon test --target native -d` | **194 / 194 PASSED** | **0 / 0** |
| **OpenSSL 3.5.6 双向互验** | `python harness/interop_openssl.py` | **10 / 10 PASSED**（SHA-256/384/512 + P-256/P-384，Wasm & JS） | **0 / 0** |
| **纯 Python RFC Wire 预言机** | `python harness/interop_rfc_suite.py` | **11 / 11 PASSED**（含 P384-SHA384 POPRF/PrivacyPass DLEQ） | **0 / 0** |
| **Go Cloudflare CIRCL 双向互验（Linux CI）** | `harness/external_interop/circl_interop` (`circl v1.6.1`) | **20 / 20**（RFC 9497 3 套件 × 3 模式双方向 + RFC 9578 P-384） | **0 / 0** |
| **Rust Zcash FROST 双向互验（Linux CI）** | `harness/external_interop/frost_interop` (`v2.2.0`) | **8 / 8**（`frost-ristretto255` & `frost-p256` 双方向 + 篡改拦截） | **0 / 0** |
| **7 阶段统一 CLI 演示** | `moon run --target wasm cmd/main` | **7 / 7 阶段全部 PASS**（覆盖 R255/P256/P384） | **0 / 0** |
| **四协议 JS ESM 浏览器冒烟** | `moon build opaque/js_api --target js --release && node examples/web-demo/smoke.mjs` | **31 / 31 PASSED**（含 P384-SHA384 Privacy Pass） | **0 / 0** |
| **零依赖 Node HTTP 网关冒烟** | `node examples/http-auth-demo/smoke_http.mjs` | **9 / 9 PASSED**（默认 P384-SHA384 Privacy Pass） | **0 / 0** |
| **原生 MoonBit Async HTTP 网关** | `cd examples/async_auth_server && moon test --target native -d` | **3 / 3 PASSED**（含 R255 OPAQUE + P-384 Privacy Pass） | **0 / 0** |
| **外部消费端包验证** | `cd examples/consumer && moon test --target wasm -d && moon test --target js -d` | **4 / 4 PASSED**（Wasm & JS，覆盖 R255/P256/P384） | **0 / 0** |
| **23 项跨协议性能基准 & 产物体积** | `moon bench --target wasm/native bench` & `cmd/main` `.wasm` | **23 / 23 PASS** · Release `.wasm` **`220.0 KB`**（`225,228 B`，详见 [`CONSTANT_TIME.md`](CONSTANT_TIME.md) §4） | **0 / 0** |

### 2.1 各子包测试分布明细（合计 194 项）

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
| `voprf` | 33 | IETF RFC 9497 `allVectors.json` **24/24 官方向量**（三套件 × 三模式，含单条与批量 DLEQ；A.4 P384-SHA384 8 组见 `rfc9497_p384_vectors_test.mbt`）+ 24 项安全对抗回归 |
| `privacypass` | 15 | RFC 9578 Type `0x0001` **标准 VOPRF(P-384, SHA-384) 套件**：**Appendix A.1 全部 5 组官方向量端到端逐字节校验**（`rfc9578_vectors_test.mbt`）+ 10 项单次/批量签发与核销、双花阻断、伪造证明与跨上下文拦截 |
| `opaque` | 39 | **RFC 9807 Appendix C 全部 9 组官方向量**（Real 1–6 + Fake 1–3，覆盖 Ristretto255 / Curve25519 / P-256）+ **27 项对抗安全测试**（错口令、Fake `KE2` 抗枚举、Envelope/MAC 1-bit 翻转、重放、跨上下文/身份绑定、Argon2id/scrypt/PBKDF2 KSF） |
| `opaque/js_api` | 12 | 3 套件 OPAQUE + 全三套件 Privacy Pass（含 `p384` 52B/96B/48B）+ FROST 演示 + 状态化 Privacy Pass 网关句柄 + 单次句柄防重放 + UTF-8（中/日/Emoji）+ 非法输入边界 |
| `frost` | 44 | **RFC 9591 Appendix E.3 & E.4 逐字节官方向量** + 2-of-3 / 3-of-5 Pedersen DKG + Feldman VSS + **34 项安全对抗测试**（Identifiable Abort 单/多作弊者归因、Nonce 复用拦截、未排序/重复/缺席承诺拒绝、DKG PoK 伪造与 Split-View 替换拦截、单位元注入、非规范点/标量拒绝） |
| `bench` | 1 | 基准套件健全性测试（另有 23 项 `@bench.T` 基准供 `moon bench bench` 运行） |
| `harness` | 3 | OpenSSL 3.5.6 实时动态生成的 SHA-256/384/512、NIST P-256（33B）与 NIST P-384（49B）密钥对/ECDH 反向互验快照 |
| **总计** | **194** | **全量通过（0 警告，0 失败）** |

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

# 2. Wasm / JS / Native MSVC 三端全量回归 (194/194)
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
