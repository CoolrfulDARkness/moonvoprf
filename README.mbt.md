# moonvoprf

**纯 MoonBit、项目源码零 C/FFI 绑定、算法级恒定时间的 IETF 现代隐私认证与门限密码协议栈（RFC 9497 VOPRF + RFC 9578 Privacy Pass + RFC 9807 OPAQUE-3DH + RFC 9591 FROST）**

> 在单一**零重复底层密码底座**之上完整构建 **RFC 9497（OPRF / VOPRF / POPRF）+ RFC 9578（Privacy Pass 匿名配额）+ RFC 9807（OPAQUE-3DH 增强口令认证密钥交换）+ RFC 9591（FROST 门限 Schnorr 签名 + Pedersen DKG + Feldman VSS）** 四大 IETF 现代隐私与门限密码标准。全仓 0 份重复 SHA-2、0 份重复 Ristretto255、0 份重复 P-256、0 份重复 OPRF 实现，零外部依赖（`moon.mod` 0 deps），一套纯 MoonBit 代码零修改运行于 **WebAssembly (Wasm) / JavaScript (JS / ESM) / Native (MSVC / Clang)** 三端。

- **在线交互式四协议浏览器实验室（GitHub Pages）**：<https://coolrfuldarkness.github.io/moonvoprf/>  
  无需安装即可在浏览器中实时体验纯 MoonBit 编译的 JS ESM 密码实验室：
  1. **RFC 9807 OPAQUE-3DH**：零知识注册、3DH 双向登录、抗用户枚举 Fake `KE2`、错口令与 MITM 1-bit MAC 篡改阻断；
  2. **RFC 9497 VOPRF + RFC 9578 Privacy Pass**：AI API 匿名配额签发、DLEQ 1-bit 篡改拦截（`InvalidProof`）与双花重放阻断（`DuplicateToken`）；
  3. **RFC 9591 FROST 2-of-3**：3 轮去中心化 Pedersen DKG + Feldman VSS + 2 轮门限签名 + 作弊者 `#2` 精准归因（`CheaterDetected([2])`）。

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
  - `crypto/rsa`：**RFC 9474 RSASSA-PSS Blind RSA** 纯 MoonBit 实现（32-bit limb CIOS Montgomery 大整数、常量时间模幂/模逆、CRT 私钥运算、PKCS#8 PEM 与 PKCS#8/PKCS#1 DER 严格解析、EMSA-PSS 与 MGF1-SHA384），逐字节通过 RFC 9474 Appendix A.3/A.4 官方向量；`RsaPrivateKey` 为抽象类型（私钥分量不可被下游读取），DER/PEM/SPKI 解析拒绝长度溢出、非最小编码、重复/未知参数与尾部数据。
- **RFC 9497 OPRF / VOPRF / POPRF + 批量 DLEQ 零知识证明（`voprf`）**：
  - 支持 `ristretto255-SHA512`、`P256-SHA256` 与 `P384-SHA384` 三套件 × 全部 3 种模式（`Mode::Oprf` / `Mode::Voprf` / `Mode::Poprf`），采用绑定输入与 `info` 的 Hedged DLEQ Nonce 防私钥恢复；
  - 逐字节 100% 通过官方 IETF `allVectors.json` **24/24 官方向量**（A.1/A.3/A.4 三套件全量）+ 24 项安全对抗测试。
- **RFC 9578 Privacy Pass AI API 匿名配额令牌（`privacypass`）**：
  - Type `0x0001` = **VOPRF(P-384, SHA-384) 标准套件**（RFC 9578 §5/§8.2.1 指定）：`SetupVOPRFClient/Server("P384-SHA384")`、§5.5 `token_key_id = SHA256(SerializeElement(pkI))`、**52 字节 `TokenRequest`** / **145 字节 `TokenResponse`**（含 96 字节 DLEQ 证明）/ **146 字节 `Token`** 线格式，盲签发与匿名核销（`Issuer` / `Client` / `NonceRegistry`），先恒定时间验签后标记 Nonce，防双花重放且防止伪造令牌污染正常 Nonce；
  - 逐字节 100% 通过 **RFC 9578 Appendix A.1 全部 5 组 VOPRF(P-384, SHA-384) 官方向量**（Client Blind → TokenRequest、Issuer 评估 → TokenResponse、Finalize → Token、§5.4 核销验证端到端逐字节一致）。
  - Type `0x0002` = **Blind RSA (2048-bit) 公开可验证令牌**（RFC 9578 §6 + RFC 9474 `RSABSSA-SHA384-PSS-Deterministic`）：`token_key_id = SHA256(RSASSA-PSS SPKI DER)`、**259 字节 `TokenRequest`** / **256 字节 `TokenResponse`** / **354 字节 `Token`** 线格式，支持单次/批量签发、核销与 `verify_blind_rsa_token` 独立验证；严格按 RFC 9578 §6.4/§6.5 要求 2048-bit 模数与 48 字节盐（`crypto/rsa` 底层仍保留 RFC 9474 A.4 PSSZERO 向量支持，但 Privacy Pass 层拒绝 0 字节盐）；逐字节 100% 通过 **RFC 9578 Appendix A.2 全部 5 组官方向量**。
- **RFC 9807 OPAQUE-3DH 增强口令认证（`opaque` + `opaque/js_api` + `examples/web-demo` + `examples/http-auth-demo`）**：
  - **直接复用 `voprf` 包执行 RFC 9497 Base OPRF（Mode `0x00`）**，支持 `OPAQUE-Ristretto255-SHA512`、`OPAQUE-Ristretto255-Curve25519-SHA512`（X25519 AKE）与 `OPAQUE-P256-SHA256` 全部 3 套密码套件，内置 Argon2id / scrypt / PBKDF2 KSF 与抗用户枚举 Fake `KE2`；
  - 逐字节 100% 通过 **RFC 9807 Appendix C 全部 9 组官方向量** + **27 项对抗安全测试**；`opaque/js_api` 编译为零依赖 JS ESM，提供四协议交互式实验室（默认 P384-SHA384 Privacy Pass，Node.js 冒烟 **31/31 全绿**）与状态化 Privacy Pass 网关辅助接口，驱动真实零依赖 HTTP 认证与匿名配额网关演示（`examples/http-auth-demo`，默认 P384-SHA384 Privacy Pass，**9/9 HTTP 端到端全绿**）。
- **RFC 9591 FROST 门限 Schnorr 签名 + Pedersen DKG + Feldman VSS（`frost`）**：
  - 基于泛型 `SuiteOps[S, E]` **直接实例化于共享 `crypto/ristretto255` 与 `crypto/p256`**，提供可信分发者（Trusted Dealer）、去中心化 3 轮 Pedersen DKG（带 Schnorr PoK 与跨轮 Transcript 绑定）、一次性 Nonce 强制清零消费与 **Identifiable Abort 作弊者精准归因**；
  - 逐字节 100% 通过 **RFC 9591 Appendix E.3 & E.4 全部官方向量** + **34 项安全对抗测试**；
  - 新增 **Proactive Share Refresh**（零常数项多项式刷新，群公钥不变、旧验证份额失效）、**动态 Resharing**（2-of-3 → 3-of-5，`reshare_part3` 绑定旧 `PublicKeyPackage` 与旧门限并强制派生群公钥等于旧群公钥，`reshare_part1` 深拷贝旧公钥包）与 **批量签名聚合/随机化批量校验接口**（`aggregate_batch` / `verify_signature_batch` / `verify_signature_batch_all` / `aggregate_and_verify_batch`；批量校验要求 32 字节不可预测种子，权重由种子与全部待验项 transcript 哈希派生，空 `aggregate_and_verify_batch` 返回 `InvalidParameters`），并提供独立多节点协调示例 `examples/frost_coordinator`。

---

## 快速体验（一键运行）

### 1. 运行 7 阶段端到端统一 CLI 演示
```bash
moon run --target wasm cmd/main
```
演示依次实时运行：
1. 共享底层原语自检（RFC 9380 XMD + Ristretto255 + P-256 SSWU + X25519 + Argon2id + scrypt）；
2. RFC 9497 全部 3 种模式（Base OPRF / VOPRF / POPRF）× 三套件（Ristretto255 / P-256 / P-384）校验；
3. VOPRF & POPRF 4 元素批量 DLEQ 零知识证明（全三套件）；
4. RFC 9578 Privacy Pass Type `0x0001`（标准 P384-SHA384）AI API 匿名配额签发、核销与双花重放阻断；
5. RFC 9807 OPAQUE-3DH 三大套件注册 + 3 消息登录（含 Argon2id/scrypt 与抗枚举 Fake `KE2`）；
6. RFC 9591 FROST 2-of-3 Pedersen DKG + 门限签名 + Identifiable Abort 捕获作弊节点 `[3]` + Nonce 复用拦截；
7. 综合对抗安全演练（伪造 DLEQ / 非规范 Ristretto255 / POPRF `info` 替换）。

### 2. 运行全量三端零警告回归测试（229/229 PASS）
```bash
moon info && moon fmt --check && moon check -d
moon test --target wasm -d
moon test --target js -d
moon test --target native -d   # Windows 下需先加载 VS MSVC vcvars64.bat
```

### 3. 运行跨语言实时互操作对拍（OpenSSL 10/10 + 纯 Python RFC 11/11 + Go Cloudflare CIRCL 20/20 + Rust Zcash FROST 8/8）
```bash
# OpenSSL 3.5.6 ⇄ MoonVOPRF 双向实时跨语言对拍（SHA-256/384/512 + RFC 9380 XMD + NIST P-256 & P-384 公钥/ECDH）：
python harness/interop_openssl.py

# 零 pip 依赖纯 Python 独立 RFC 9380/9497/9578/9807/9591 Wire 互操作与差分预言机（全三套件 R255/P256/P384 VOPRF/POPRF DLEQ + OPAQUE 帧/Fake KE2 + FROST 2-of-3 Schnorr 独立验签）：
python harness/interop_rfc_suite.py

# 工业级上游参考实现双向实时互操作（Linux CI 自动运行；本机安装 Go 1.22+ / Rust 1.81+ 后可直接复现）：
moon build harness/interop_cli --target native --release
export MOONVOPRF_CLI="$(find _build/native/release/build/harness/interop_cli -maxdepth 1 -type f \( -name 'interop_cli' -o -name 'interop_cli.exe' \) | head -n1)"
(cd harness/external_interop/circl_interop && go mod tidy && go run .)   # Go Cloudflare CIRCL v1.6.1: 20/20 PASS
(cd harness/external_interop/frost_interop && cargo run --release)       # Rust ZcashFoundation FROST v2.2.0: 8/8 PASS
```

> **默认运行不产生脏工作树**：本次运行的实时向量写入未跟踪、且已加入 `.gitignore` 的 `harness/openssl_vectors_live_test.mbt`（全部校验通过后自动删除；失败时保留作证据，`--keep-vectors` 可强制保留），因此连续运行后 `git status --porcelain` 仍为空。仓库内跟踪的 `harness/openssl_vectors_generated_test.mbt` 是一次运行的**冻结快照**（离线回归测试），仅在显式传入 `--update-snapshot` 时刷新——该操作会故意弄脏工作树，请复核后提交。默认使用固定种子，向量可复现（`--seed N` 替换种子，`--random` 恢复 OS 熵行为）；OpenSSL 侧的密钥材料每次运行都是全新的，正是 Phase 2 的验证目的。

### 4. 构建并运行四协议 JS ESM 浏览器实验室、Node HTTP 网关与原生 MoonBit Async HTTP 服务端
```bash
moon build opaque/js_api --target js --release
node examples/web-demo/smoke.mjs           # 31/31 PASS (含 P384-SHA384 Privacy Pass)
node examples/http-auth-demo/smoke_http.mjs # 9/9 PASS (默认 P384-SHA384 Privacy Pass)
# 启动零 npm 依赖 Node HTTP OPAQUE-3DH + Privacy Pass 网关（默认 127.0.0.1:8787，默认 PP_SUITE=p384）：
node examples/http-auth-demo/server.mjs
# 运行独立子模块原生 MoonBit Async HTTP/TCP 认证与匿名配额网关（3/3 Native Loopback E2E PASS，含 P384-SHA384）：
cd examples/async_auth_server && moon test --target native -d
# 运行独立多节点 FROST 协调示例（DKG → Proactive Refresh → Resharing → 批量签名/校验 → 作弊归因）：
cd examples/frost_coordinator && moon run . --target wasm
# 本地交互式浏览器实验室（需 HTTP 服务）：
python -m http.server 8080
# 打开 http://localhost:8080/examples/web-demo/
```

### 5. 验证已发布 `mooncakes.io` 包外部消费端（`examples/consumer`，`moonvoprf@0.6.1`，4/4 PASS）
```bash
cd examples/consumer
moon update && moon check -d
moon test --target wasm -d
moon test --target js -d
```

> **发布包一致性说明**：自 `0.3.1` 起，发布包内随附的 `examples/consumer/moon.mod` 与 `examples/async_auth_server/moon.mod` 与包自身版本**保持同一 pin**（`0.6.1` 包内为 `@0.6.1`），不再出现「包内 pin 落后于包版本」的情况。历史说明：`0.3.0` 包内嵌的 `examples/consumer/moon.mod` 记录的是当时的 `0.2.0`，属该版本的既成快照，已在 `0.3.1` 修正。`examples/` 目录无法通过 `moon.mod` 字段排除（当前 MoonBit 工具链的清单解析器不接受 `include` / `exclude` 键，实测报 `Unexpected key` 错误），因此「发布包内嵌 `examples/`」是既成事实；保证包内 pin 与包版本一致，是可控范围内的正确做法。

### 6. 代码调用示例（统一协议栈）
```moonbit nocheck
// 1. RFC 9497 VOPRF 可验证盲求值
let suite = @voprf.CipherSuite::Ristretto255Sha512
let kp = @moonvoprf.derive_key_pair_for_mode(suite, @voprf.Mode::Voprf, seed32, b"issuer")
let st = @moonvoprf.voprf_blind(suite, b"secret-token", b"blind-seed")
let (evals, proof) = @moonvoprf.voprf_blind_evaluate(suite, kp.secret_key(), kp.pk, [st.blinded_element], b"r")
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

## 工具链版本记录（Toolchain Pin）

当前 `v0.6.1` 的 `moon fmt --check`、`moon info` 产出的 `.mbti`、`moon check -d` 与三端 `moon test -d` 均在 MoonBit 工具链 **`moon 0.1.20261218`（`moonc v1.0.0-rc3+59b6157b9`）** 上实测通过（三端各 **229/229** 项测试）。`.github/workflows/` 下的 `ci.yml`、`pages.yml`、`consumer-verify.yml` 在安装步骤之后都会执行 `moon version --all` 记录实际使用的版本，并与 CI 中记录的 `0.1.20261218` 比对；不一致时输出 `::warning::` 提示（不阻断构建）。README 文本不参与该 CI 检查。之所以不做硬性钉版：MoonBit 官方分发只提供 `latest` 通道，指定版本的下载地址返回 403，因此只能在安装后记录并提示漂移，无法在安装阶段固定版本。历史工具链记录（`0.1.20261119` / `0.1.20261126` / `0.1.20261207`）仅作为旧版本兼容性参考，不再代表当前分支基线。

---

## 实测性能与产物体积速览（`v0.6.1` 库源码与 `v0.6.0` 相同，沿用 `v0.6.0` RC3 3 轮实测；`v0.4.1` 历史基线保留对照）

> 完整 23 项 Wasm / Native MSVC 基准与 25 项逐访问点恒定时间核查台账（含 `crypto/rsa` 审计状态）见 [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md)。

- **Release 产物体积**：`v0.6.1`（RC3 实测，库源码未变）为 `cmd/main` **`196,807 B`**（`192.2 KB`）、`opaque/js_api` **`999,467 B`**（`976.0 KB`）；`v0.5.0`（`b235055`）为 `197,026 B` / `999,337 B`；`v0.4.1` 历史基线为 `220.0 KB`（`225,228 B`）/ `975.6 KB`（`999,026 B`）。
- **代表性基准（Windows AMD64, MoonBit `0.1.20261218` / RC3, VS 2022 MSVC, 3 轮均值 ± 标准差）**：

| 基准项 | Wasm (`mean ± σ`) | Native MSVC (`mean ± σ`) |
| :--- | ---: | ---: |
| SHA-256 / SHA-512 (1KB) | `12.10 µs ± 1.07 µs` / `9.65 µs ± 841.70 ns` | `8.30 µs ± 332.97 ns` / `6.88 µs ± 247.84 ns` |
| RFC 7748 X25519 标量乘 | `268.78 µs ± 26.82 µs` | `360.62 µs ± 2.64 µs` |
| Ristretto255 Base OPRF / VOPRF (DLEQ) | `9.02 ms ± 735.22 µs` / `40.35 ms ± 3.63 ms` | `8.89 ms ± 101.43 µs` / `40.21 ms ± 868.15 µs` |
| P-256 Base OPRF / VOPRF (DLEQ) | `14.45 ms ± 1.07 ms` / `58.66 ms ± 5.46 ms` | `12.82 ms ± 334.10 µs` / `53.84 ms ± 676.21 µs` |
| OPAQUE-Curve25519-SHA512 3DH 登录 | `14.57 ms ± 1.32 ms` | `14.06 ms ± 1.39 ms` |
| OPAQUE-Ristretto255 / P-256 3DH 登录 | `37.55 ms ± 3.31 ms` / `57.25 ms ± 2.54 ms` | `36.22 ms ± 2.13 ms` / `47.58 ms ± 4.51 ms` |
| FROST 3-of-5 门限签名+聚合+验签（R255 / P-256） | `66.46 ms ± 956.71 µs` / `96.32 ms ± 551.60 µs` | `62.08 ms ± 456.82 µs` / `78.28 ms ± 6.65 ms` |

---

## 威胁模型与非目标（Threat Model & Non-Goals）

本库致力于在纯 MoonBit 源码层实现严格的密码学规范与算法级恒定时间防护，但明确声明以下安全边界与非目标（详见 [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md) 与 [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)）：

- **「零 C/FFI」的准确口径**：**项目源码零 C/FFI 绑定**——根 `moon.mod` 外部依赖为 0，源码中不含 `extern` 声明、不含 C/C++ 源文件、不链接任何第三方原生库；**native 产物仅链接 MoonBit 工具链自带标准 runtime**（由 `moonc` 工具链随包提供，非本仓源码引入，其原生实现不在本仓的可审计与可修改范围内）。
- **算法级恒定时间 vs. 宿主运行时侧信道与内存硬 KDF 规范边界**：源码采用无分支 `crypto/ct`、4-bit 固定窗口标量乘、完备无分支 P-256 / P-384 Jacobian 加法与 SEC1 前缀选择、无分支 Ristretto255 域/标量算术（含 `raw_sub8`）以及防死代码消除内存清零（含 `argon2id`/`scrypt` 工作缓冲）；同时明确披露 RFC 9106 Argon2id 后半段与 RFC 7914 scrypt `ROMix` 的数据相关内存寻址为 RFC 规范强制定义的抗 ASIC 特性。编译运行于 JavaScript JIT、WebAssembly VM 或带 GC 的托管堆时，运行时优化与 GC 搬移不在本库控制范围内，**不承诺硬件 CPU 周期级防微架构/缓存侧信道或物理内存零残留**。
- **外部 CSPRNG 熵源责任**：为保持源码层零 C/FFI 绑定与 Wasm/JS/Native 三端零依赖，本库不内置操作系统熵源调用；生产环境**必须**由宿主密码学安全随机源（浏览器 `crypto.getRandomValues`、Node.js `node:crypto.randomBytes`、OS `getrandom`/`BCryptGenRandom`）提供所有随机种子与 Nonce。
- **防双花持久化责任**：`privacypass::NonceRegistry` 是内存参考实现；多副本生产网关须将已消费 Nonce 原子写入外部共享持久化存储（如 Redis `SET NX` 或唯一键数据库）。
- **RSA 侧信道防护与残余边界（诚实披露）**：`crypto/rsa` 的 Montgomery 模幂、二进制扩展 GCD 模逆与 `limbs_cmp` 采用无分支/固定循环实现，`limbs_mod_inv` 结果选择已改为无分支掩码，并在 `rsabssa_blind_sign`/`rsabssa_finalize` 中清零中间秘密；`v0.6.0` 已实现 **RFC 9474 §7.1 随机化 RSA blinding**：`rsa_private_op_blinded` 从调用方 `@kdf.Drbg` 采样与 `n` 互素的随机 `r`，计算 `(m·r^e)^d·r^-1 mod n`，`rsabssa_blind_sign` 与 `BlindRsaIssuer::issue`/`issue_batch` 现要求传入 `@kdf.Drbg`。`v0.6.1` 新增 Native 实际时序测量（3 轮 × 600 样本，`max |t| = 0.872`，详见 [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md) §5-D 与 `scripts/rsa_timing_ttest.py`）、RSA/Privacy Pass 模糊回归，以及部署控制指南 [`docs/DEPLOYMENT_HARDENING.md`](docs/DEPLOYMENT_HARDENING.md)。仍存在的边界：`rsabssa_blind` 的拒绝采样循环依赖客户端新鲜随机性（不涉及私钥，仅泄露极小概率的拒绝事件；可用 `rsabssa_blind_with_randomness` 自行提供均匀 blind），未做形式化验证，也未经过独立第三方审计；高价值签发密钥仍应部署在 HSM/隔离进程。
- **封装与调试脱敏**：`RsaPrivateKey`、`BlindRsaIssuer` 为抽象类型，外部包无法读取 `d/p/q/dp/dq/qinv/sk`；`BlindRsaClientState`、`ClientRequestState`、`BlindState`、`KeyPair`、`ServerSetup`、`RegistrationRecord`、`LoginResult`、`KeyPackage`、`RefreshRound2Package`、`ReshareRound2Package`、`DkgRound2Package`、`Token` 的 `Debug` 输出均脱敏为 `<redacted>`。`v0.6.0` 进一步把 `KeyPair.sk`、`BlindState.blind/input`、`KeyPackage.signing_share` 与 DKG/Refresh/Reshare Round 2 包的 `secret_share` 改为 `priv` 字段，外部包只能通过显式访问器（`secret_key()`、`blind()`、`input()`、`signing_share()`、`secret_share()`）读取；需要从线字段构造时使用 `BlindState::new` / `DkgRound2Package::new` / `RefreshRound2Package::new` / `ReshareRound2Package::new`。
- **第三方审计状态与审计准备**：全栈已通过全部 IETF 官方向量、OpenSSL 3.5.6 实时互验、内部红队审计、新增模糊/畸形输入回归与 RSA Native 时序测量（见 [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) 与 [`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md)），但**尚未经过独立第三方商业密码机构正式审计**。审计范围、证据矩阵与复现命令见 [`docs/AUDIT_READINESS.md`](docs/AUDIT_READINESS.md)，漏洞披露流程见 [`SECURITY.md`](SECURITY.md)。

---

## 仓库架构与文档导航

```text
moonvoprf/                          # 18 packages · Zero external deps · 229/229 tests (3 targets)
├── crypto/                         # 单一共享密码底座（ZERO duplicate SHA-2 / Ristretto255 / P-256 / P-384 / OPRF）
│   ├── ct/                         # 无分支恒定时间原语与防 DSE 内存清零
│   ├── sha2/                       # FIPS 180-4 SHA-256 / SHA-384 / SHA-512 + RFC 9380 expand_message_xmd
│   ├── kdf/                        # HMAC / HKDF / PBKDF2 / BLAKE2b / Argon2id / scrypt / ChaCha20 DRBG
│   ├── ristretto255/               # RFC 9496 Ristretto255 素数阶群 + Elligator-2 hash_to_group
│   ├── p256/                       # NIST P-256 + RFC 9380 Simplified SWU P256_XMD:SHA-256_SSWU_RO_
│   ├── p384/                       # NIST P-384 + RFC 9380 Simplified SWU P384_XMD:SHA-384_SSWU_RO_
│   ├── x25519/                     # RFC 7748 X25519 Montgomery Ladder + 小阶点拒收
│   └── rsa/                        # RFC 9474 Blind RSA 大整数 / PKCS#8 / EMSA-PSS / RSABSSA
├── voprf/                          # RFC 9497 Base OPRF / VOPRF / POPRF + 批量 DLEQ (24 官方向量 + 24 对抗测试)
├── privacypass/                    # RFC 9578 Type 0x0001 (P-384/SHA-384, A.1 5 组) + Type 0x0002 (Blind RSA, A.2 5 组) Privacy Pass 令牌
├── opaque/                         # RFC 9807 OPAQUE-3DH aPAKE（直接委托 voprf + 9 官方向量 + 27 对抗测试）
│   └── js_api/                     # 16 导出纯 String / JSON 协议桥接与状态化 Privacy Pass 网关辅助，编译为零依赖 JS ESM
├── frost/                          # RFC 9591 FROST 门限 Schnorr + DKG + VSS + Refresh + Resharing + 批量校验 (54 项测试)
├── examples/
│   ├── web-demo/                   # 浏览器四协议交互式实验室 (GitHub Pages，默认 P384-SHA384) + Node.js 31/31 冒烟脚本
│   ├── http-auth-demo/             # 零依赖 Node.js HTTP OPAQUE-3DH & Privacy Pass 匿名配额服务端 + 9/9 HTTP 冒烟
│   ├── async_auth_server/          # 独立原生 MoonBit Async HTTP/TCP 认证与 Privacy Pass 核销服务（3/3 Native E2E PASS，含 P-384）
│   ├── frost_coordinator/          # 独立多节点 FROST 协调示例（DKG → Refresh → Resharing → 批量签名/校验 → 作弊归因）
│   └── consumer/                   # 独立外部消费端模块（验证 mooncakes.io 已发布包的 4 协议调用，4/4 PASS + 定时 CI）
├── cmd/main/                       # 7 阶段一键可运行统一实景演示 CLI（覆盖 R255/P256/P384）
├── bench/                          # 23 项三端性能基准套件 (VOPRF + X25519 + OPAQUE + FROST)
├── harness/                        # OpenSSL 3.5.6 (10/10) + 纯 Python RFC (11/11) + Go Cloudflare CIRCL (20/20) + Rust Zcash FROST (8/8)
├── SECURITY.md                     # 漏洞披露流程、支持版本与安全边界入口
├── THIRD_PARTY_NOTICES.md          # IETF RFC / FIPS 官方向量与 OpenSSL / CIRCL / Zcash FROST 对拍来源声明
└── docs/
    ├── ARCHITECTURE.md             # 零重复分层架构、共享依赖拓扑、RFC 逐条款覆盖矩阵与去重审计
    ├── CONSTANT_TIME.md            # 25 项逐访问点恒定时间审计清单（含 RSA 审计状态）与 Wasm / Native MSVC 23 项实测基准
    ├── VERIFICATION_LOG.md         # 六层验证闭环、三端实测数据与研发防错实录
    ├── SECURITY_AUDIT.md           # P0/P1 安全审计修复实录、零重复收敛核验与残余威胁模型
    ├── AUDIT_READINESS.md          # 独立第三方审计准备：范围、证据矩阵、复现命令与待办清单
    ├── DEPLOYMENT_HARDENING.md     # JIT/GC/微架构与密钥管理的部署侧控制清单
    ├── DEFENSE_QA.md               # 密码学核心原理与评审答辩白板速查表
    └── ROADMAP.md                  # 纯前瞻未来版本演进路线图（v0.6.1 → v1.0.0+）
```

- 详细分层架构、零重复去重审计与 RFC 9497/9578/9807/9591 逐条款覆盖矩阵：见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。
- 逐访问点 25 项恒定时间审计清单（含 RSA 审计状态）与 23 项 Wasm/Native 基准实测：见 [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md)。
- 内部红队 P0/P1 安全审计修复实录与威胁模型：见 [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)。
- 独立第三方审计准备（范围、证据矩阵、复现命令）与漏洞披露流程：见 [`docs/AUDIT_READINESS.md`](docs/AUDIT_READINESS.md) 与 [`SECURITY.md`](SECURITY.md)。
- JIT/GC/微架构与密钥管理部署侧控制清单：见 [`docs/DEPLOYMENT_HARDENING.md`](docs/DEPLOYMENT_HARDENING.md)。
- 六层验证闭环、三端零警告实测结果与跨语言对拍实录：见 [`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md)。
- 评审答辩白板 Q&A 速查表：见 [`docs/DEFENSE_QA.md`](docs/DEFENSE_QA.md)。
- 未来版本演进路线图：见 [`docs/ROADMAP.md`](docs/ROADMAP.md)。
- IETF / FIPS 官方向量与跨语言对拍基准声明：见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

---

## AI 辅助使用说明

本仓库在开发过程中使用了**大语言模型（LLM）编程助手**（对话式代码生成／重构工具，运行于本机开发环境），参与范围与人工核验方式如下：

- **参与环节**：文档撰写与校对（`README.md`、`docs/*.md`、`THIRD_PARTY_NOTICES.md`）、CI 工作流与辅助脚本配置（`.github/workflows/`、`scripts/`、`harness/`）、零重复合并中的机械性重构与接口对齐、测试用例的组织与补充、代码评审意见的整理。
- **密码学结论由可执行证据判定，不由助手自述判定**：所有协议实现须逐字节通过 RFC 9497（`voprf/` 全部 24 组官方向量，覆盖 ristretto255-SHA512、P256-SHA256 与 P384-SHA384 三套件）、RFC 9807（`opaque/` 全部 9 组官方向量）、RFC 9591（`frost/` Appendix E.3 & E.4）与 RFC 9578（`privacypass/` Appendix A.1 全部 5 组 VOPRF(P-384, SHA-384) 端到端官方向量 + Wire 格式与核销语义）官方向量；并由 `harness/interop_rfc_suite.py` 这一**零 pip 依赖纯 Python 独立预言机**对同一批 Wire 帧做差分复核，`harness/interop_openssl.py` 另行与 OpenSSL 3.5.6 实时双向对拍。
- **门禁式人工核验**：每组改动须依次通过 `moon fmt --check`、`moon info` + `git diff --exit-code -- '*.mbti'`（确认公开 ABI 未被意外改动）、`moon check -d`（警告即失败）与 `moon test -d`（Wasm / JS / Native 三端，共 229 项）；任一环节不通过即视为未完成。
- **范围界定**：助手不产出任何「密码学安全性已获证明」的独立论断；威胁模型与残余风险由维护者确认（见 [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)），且本项目**尚未经过独立第三方商业密码审计**（见上节「威胁模型与非目标」）。

---

## 作者 / 维护者

- **GitHub**：[@CoolrfulDARkness](https://github.com/CoolrfulDARkness)
- **仓库**：<https://github.com/CoolrfulDARkness/moonvoprf>
- **在线实验室**：<https://coolrfuldarkness.github.io/moonvoprf/>
- **许可证**：Apache-2.0（全文见 [`LICENSE`](LICENSE)）
- **署名与合规**：第三方署名见 [`NOTICE`](NOTICE) 与 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)；贡献与问题反馈渠道见 [`CONTRIBUTING.md`](CONTRIBUTING.md)

---

## 开源协议

本项目采用 [Apache-2.0](LICENSE) 开源协议。

## 许可与第三方署名（License & Third-Party Notices）

- 本项目源代码以 **Apache-2.0** 许可证发布，许可证全文见 `LICENSE`；第三方署名汇总见根目录 `NOTICE`。
- 编译产物（GitHub Pages 部署的 `js_api.js`）为内嵌 MoonBit 标准库 **`moonbitlang/core`** 的 Object 形式衍生作品：`moonbitlang/core` 以 **Apache-2.0** 许可发布，版权归 **International Digital Economy Academy（IDEA）** 所有，源码见 <https://github.com/moonbitlang/core>。
- 依据 **Apache-2.0 §4(d)**，`moonbitlang/core` 的 NOTICE 署名以可读形式保留于以下位置：
  1. 仓库根目录 `NOTICE`（含 `moonbitlang/core` NOTICE 全文逐字副本）；
  2. Pages 产物随附的 `NOTICE.txt` 与 `LICENSE.txt`，由 `scripts/stamp-notices.mjs` 在 Pages 构建时自动复制并随包分发；
  3. 编译产物文件头部的署名横幅（由 `scripts/stamp-notices.mjs` 自动写入）；
  4. 演示页面页脚的 Apache-2.0 / `moonbitlang/core` / NOTICE 署名链接。
- **`opaque/` 与 `frost/` 子树的来源（自查披露）**：本仓库的 `opaque/`（RFC 9807）与 `frost/`（RFC 9591）子树由作者本人的前序独立项目 **`moonopaque`**（<https://github.com/CoolrfulDARkness/moonopaque>）与 **`moonfrost`**（<https://github.com/CoolrfulDARkness/moonfrost>）合并重写而来。二者的著作权均属作者本人，**属本仓第一方代码，非第三方代码，不涉及任何第三方许可、版权或署名义务**。合并时统一了 SHA-2、P-256、Ristretto255 与恒定时间（CT）核心，并删除了全部重复实现——去重审计数字见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)：累计删除 **32 个重复密码原语源码与测试文件（9,613 LOC）**。`moonopaque` 与 `moonfrost` 均未作为独立作品申报本次赛事。
- 本项目为对公开技术标准（RFC 9497、RFC 9578、RFC 9807、RFC 9591、RFC 9496、RFC 9380、RFC 7748、RFC 2104、RFC 5869、RFC 8018、RFC 7693、FIPS 180-4 等公开标准文本）的自主实现，未移植或改编任何第三方项目的源码；引用来源即上述公开标准文本。
