# moonvoprf

**纯 MoonBit、项目源码零 C/FFI 绑定、算法级恒定时间的 IETF 现代隐私认证与门限密码协议栈（RFC 9497 VOPRF + RFC 9578 Privacy Pass + RFC 9807 OPAQUE-3DH + RFC 9591 FROST）**

> 在单一**零重复底层密码底座**之上完整构建 **RFC 9497（OPRF / VOPRF / POPRF）+ RFC 9578（Privacy Pass 匿名配额）+ RFC 9807（OPAQUE-3DH 增强口令认证密钥交换）+ RFC 9591（FROST 门限 Schnorr 签名 + Pedersen DKG + Feldman VSS）** 四大 IETF 现代隐私与门限密码标准。全仓 0 份重复 SHA-2、0 份重复 Ristretto255、0 份重复 P-256、0 份重复 OPRF 实现，一套纯 MoonBit 代码零修改运行于 **WebAssembly (Wasm) / JavaScript (JS / ESM) / Native (MSVC / Clang)** 三端。

- **在线交互式四协议浏览器实验室（GitHub Pages）**：<https://coolrfuldarkness.github.io/moonvoprf/>

---

## 安装（mooncakes.io）

```bash
moon add CoolrfulDARkness/moonvoprf
```

---

## 核心协议栈与零重复共享架构

- **单一共享密码底座（`crypto/*`，彻底消除 32 个文件 / 9,613 行重复原语）**：
  - `crypto/ct`：无分支恒定时间比较、条件选择与防死代码消除内存清零（`zeroize` / `zeroize_u32` / `zeroize_u64`）。
  - `crypto/sha2`：FIPS 180-4 SHA-256 / SHA-384 / SHA-512 + **RFC 9380 `expand_message_xmd`**（含 >255B 超长 DST 自动折叠）。
  - `crypto/kdf`：直接复用 `crypto/sha2` 的流式 `clone()` 构建 **RFC 2104 HMAC-SHA256/512**、**RFC 5869 HKDF-SHA256/512**、**RFC 8018 PBKDF2**、**RFC 7693 BLAKE2b**、**RFC 9106 Argon2id**、**RFC 7914 scrypt**（均在返回前清零工作缓冲）与带 DJB 快速密钥擦除棘轮的 **ChaCha20 DRBG**。
  - `crypto/ristretto255`：**RFC 9496 Ristretto255** 恒定时间 4-bit 固定窗口标量乘、无分支域/标量算术（含 `raw_sub8`）、严格规范 32B 编解码与 Elligator-2 `from_uniform_bytes`。
  - `crypto/p256`：**NIST P-256 (`secp256r1`)** CIOS Montgomery 恒定时间算术、完备无分支 Jacobian 点加、无分支 SEC1 33B 压缩编解码与 **RFC 9380 Simplified SWU (`Z = -10`)**。
  - `crypto/p384`：**NIST P-384 (`secp384r1`)** 12×32-bit limb CIOS Montgomery 恒定时间算术、完备无分支 Jacobian 点加、无分支 SEC1 49B 压缩编解码与 **RFC 9380 Simplified SWU (`Z = -12`, §8.7)**。
  - `crypto/x25519`：**RFC 7748 X25519** 恒定时间 Montgomery Ladder 与全 12 类小阶点拒收（`x25519_checked`）。
- **RFC 9497 OPRF / VOPRF / POPRF + 批量 DLEQ 零知识证明（`voprf`）**：
  - 支持 `ristretto255-SHA512`、`P256-SHA256` 与 `P384-SHA384` 三套件 × 全部 3 种模式（`Mode::Oprf` / `Mode::Voprf` / `Mode::Poprf`）；
  - 逐字节 100% 通过官方 IETF `allVectors.json` **24/24 官方向量**（A.1/A.3/A.4 三套件全量）+ 24 项安全对抗测试。
- **RFC 9578 Privacy Pass AI API 匿名配额令牌（`privacypass`）**：
  - Type `0x0001` = **VOPRF(P-384, SHA-384) 标准套件**（RFC 9578 §5/§8.2.1 指定，52 字节 `TokenRequest` / 145 字节 `TokenResponse` / 146 字节 `Token`）：盲签发与匿名核销（`Issuer` / `Client` / `NonceRegistry`），防双花重放且防止伪造令牌污染正常 Nonce；
  - 逐字节 100% 通过 **RFC 9578 Appendix A.1 全部 5 组 VOPRF(P-384, SHA-384) 官方向量**（Client Blind → TokenRequest、Issuer 评估 → TokenResponse、Finalize → Token、§5.4 核销验证端到端逐字节一致）。
- **RFC 9807 OPAQUE-3DH 增强口令认证（`opaque` + `opaque/js_api` + `examples/web-demo` + `examples/http-auth-demo`）**：
  - **直接复用 `voprf` 包执行 RFC 9497 Base OPRF（Mode `0x00`）**，支持 `OPAQUE-Ristretto255-SHA512`、`OPAQUE-Ristretto255-Curve25519-SHA512`（X25519 AKE）与 `OPAQUE-P256-SHA256` 全部 3 套密码套件，内置 Argon2id / scrypt / PBKDF2 KSF 与抗用户枚举 Fake `KE2`；
  - 逐字节 100% 通过 **RFC 9807 Appendix C 全部 9 组官方向量** + **27 项对抗安全测试**，附带交互式四协议 Web Lab（默认 P384-SHA384，Node.js 冒烟 **31/31 全绿**）以及基于真实 HTTP `fetch()` 的 OPAQUE-3DH 与 Privacy Pass 匿名配额网关演示（`examples/http-auth-demo`，默认 P384-SHA384，**9/9 全绿**）。
- **RFC 9591 FROST 门限 Schnorr 签名 + Pedersen DKG + Feldman VSS（`frost`）**：
  - 基于泛型 `SuiteOps[S, E]` **直接实例化于共享 `crypto/ristretto255` 与 `crypto/p256`**，提供可信分发者（Trusted Dealer）、去中心化 3 轮 Pedersen DKG（带 Schnorr PoK 与跨轮 Transcript 绑定）、一次性 Nonce 强制清零消费与 **Identifiable Abort 作弊者精准归因**；
  - 逐字节 100% 通过 **RFC 9591 Appendix E.3 & E.4 全部官方向量** + **34 项安全对抗测试**。

---

## 快速体验（一键运行）

### 1. 运行 7 阶段端到端统一 CLI 演示
```bash
moon run --target wasm cmd/main
```

### 2. 运行全量三端零警告回归测试（193/193 PASS）
```bash
moon info && moon fmt --check && moon check -d
moon test --target wasm -d
moon test --target js -d
moon test --target native -d   # Windows 下需先加载 VS MSVC vcvars64.bat
```

### 3. 运行跨语言实时互操作对拍（OpenSSL 10/10 + 纯 Python RFC 预言机 11/11 PASS）
```bash
python harness/interop_openssl.py
python harness/interop_rfc_suite.py
```

> 默认运行不产生脏工作树：实时向量写入未跟踪且已加入 `.gitignore` 的 `harness/openssl_vectors_live_test.mbt`（全部通过后自动删除，失败保留作证据，`--keep-vectors` 可保留），因此连续运行后 `git status --porcelain` 为空；跟踪的 `harness/openssl_vectors_generated_test.mbt` 是冻结快照，仅在显式传入 `--update-snapshot` 时刷新。默认使用固定种子（`--seed N` / `--random` 可调），OpenSSL 侧密钥材料每次运行都是全新的。

### 4. 构建并运行四协议 JS ESM 演示、Node HTTP 网关与原生 MoonBit Async HTTP 服务端
```bash
moon build opaque/js_api --target js --release
node examples/web-demo/smoke.mjs            # 31/31 PASS
node examples/http-auth-demo/smoke_http.mjs # 9/9 PASS
# 独立子模块原生 MoonBit Async HTTP/TCP 认证与 Privacy Pass 核销服务（3/3 Native E2E PASS，含 P384-SHA384）：
cd examples/async_auth_server && moon test --target native -d
```

### 5. 外部消费端包验证（`examples/consumer`，`moonvoprf@0.3.6`，4/4 PASS）
```bash
cd examples/consumer
moon update && moon check -d
moon test --target wasm -d
moon test --target js -d
```

> 自 `0.3.1` 起，发布包内随附的 `examples/consumer/moon.mod` 与 `examples/async_auth_server/moon.mod` 与包自身版本保持同一 pin（`0.3.6` 包内为 `@0.3.6`）；此前 `0.3.0` 包内记录 `0.2.0` 属该版本的既成快照，已修正（详见 [`README.md`](./README.md) 第 5 节）。

### 6. 代码调用示例（统一协议栈）
```moonbit nocheck
// 1. RFC 9497 VOPRF 可验证盲求值
let suite = @voprf.CipherSuite::Ristretto255Sha512
let kp = @moonvoprf.derive_key_pair_for_mode(suite, @voprf.Mode::Voprf, seed32, b"issuer")
let st = @moonvoprf.voprf_blind(suite, b"secret-token", b"blind-seed")
let (evals, proof) = @moonvoprf.voprf_blind_evaluate(suite, kp.sk, kp.pk, [st.blinded_element], b"r")
let out = @moonvoprf.voprf_finalize(st, kp.pk, evals[0], proof)

// 2. RFC 9807 OPAQUE-3DH（底层直接委托给同一份 voprf Base OPRF）
let cfg = @opaque.Config::recommended_ristretto255_argon2id(context=b"app-v1")
let setup = @opaque.ServerSetup::from_seed(cfg.suite(), seed32).unwrap()

// 3. RFC 9591 FROST 2-of-3 门限签名（直接运行在共享 crypto/ristretto255 与 crypto/p256 之上）
let ops = @frost.ristretto255_sha512()
let drbg = @frost.drbg_from_seed(b"dkg-seed")
let (r1_sec, r1_pkg) = @frost.dkg_part1(ops, 1, 3, 2, drbg).unwrap()
```

---

## 威胁模型与非目标（Threat Model & Non-Goals）

- **算法级恒定时间 vs. 宿主运行时侧信道与内存硬 KDF 规范边界**：源码层实现了无分支恒定时间比较、4-bit 固定窗口标量乘、完备无分支 P-256 / P-384 Jacobian 加法与 SEC1 前缀选择、无分支 Ristretto255 域/标量算术（含 `raw_sub8`）与防死代码消除内存清零（含 `argon2id`/`scrypt` 工作缓冲）；同时明确披露 RFC 9106 Argon2id 后半段与 RFC 7914 scrypt `ROMix` 的数据相关内存寻址为 RFC 规范强制定义的抗 ASIC 特性。JS JIT、Wasm 运行时及 GC 托管堆优化不在本库控制范围内，不承诺硬件周期级防微架构侧信道或物理内存零残留。
- **外部 CSPRNG 责任**：为保持源码层零 C/FFI 绑定与 Wasm/JS/Native 三端零依赖，生产调用方必须通过宿主安全随机源（如 `crypto.getRandomValues` / `node:crypto.randomBytes` / OS CSPRNG）注入全部随机种子与 Nonce。
- **防双花持久化责任**：`privacypass::NonceRegistry` 仅作单实例内存参考，多副本生产网关须接入外部原子持久化防重放存储。
- **第三方审计状态**：已通过全部 IETF 官方向量、OpenSSL 3.5.6 实时互验与内部红队安全审计，尚未经过外部商业密码机构正式认证。

---

## 仓库架构与文档导航

- 详细分层架构、零重复去重审计与 RFC 9497/9578/9807/9591 逐条款覆盖矩阵：见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。
- 内部红队 P0/P1 安全审计修复实录与威胁模型：见 [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)。
- 三端零警告实测结果、OpenSSL 3.5.6 对拍与 JS ESM 冒烟日志：见 [`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md)。
- 评审答辩白板 Q&A 速查表：见 [`docs/DEFENSE_QA.md`](docs/DEFENSE_QA.md)。
- 未来版本演进路线图：见 [`docs/ROADMAP.md`](docs/ROADMAP.md)。
- IETF / FIPS 官方向量与跨语言对拍基准声明：见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
- AI 辅助使用说明、作者 / 维护者、工具链版本锚定与完整许可披露：见 [`README.md`](./README.md) 同名章节。

---

## 开源协议

本项目采用 [Apache-2.0](LICENSE) 开源协议。

> 许可与第三方署名（License & Third-Party Notices）：本仓库以 Apache-2.0 发布；Pages 编译产物内嵌 `moonbitlang/core`（Apache-2.0 · © IDEA），其 NOTICE 署名依 Apache-2.0 §4(d) 保留于根目录 `NOTICE`、Pages 随包 `NOTICE.txt` / `LICENSE.txt` 与产物头部横幅。详见 [`README.md`](./README.md) 同名章节。
