# moonvoprf

**纯 MoonBit、零 C/FFI 依赖、算法级恒定时间的 IETF 现代隐私认证与门限密码协议栈（RFC 9497 VOPRF + RFC 9578 Privacy Pass + RFC 9807 OPAQUE-3DH + RFC 9591 FROST）**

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
  - `crypto/sha2`：FIPS 180-4 SHA-256 / SHA-512 + **RFC 9380 `expand_message_xmd`**（含 >255B 超长 DST 自动折叠）。
  - `crypto/kdf`：直接复用 `crypto/sha2` 的流式 `clone()` 构建 **RFC 2104 HMAC-SHA256/512**、**RFC 5869 HKDF-SHA256/512**、**RFC 8018 PBKDF2**、**RFC 7693 BLAKE2b**、**RFC 9106 Argon2id**、**RFC 7914 scrypt** 与带 DJB 快速密钥擦除棘轮的 **ChaCha20 DRBG**。
  - `crypto/ristretto255`：**RFC 9496 Ristretto255** 恒定时间 4-bit 固定窗口标量乘、无分支标量算术、严格规范 32B 编解码与 Elligator-2 `from_uniform_bytes`。
  - `crypto/p256`：**NIST P-256 (`secp256r1`)** CIOS Montgomery 恒定时间算术、完备无分支 Jacobian 点加、严格 33B SEC1 压缩编解码与 **RFC 9380 Simplified SWU (`Z = -10`)**。
  - `crypto/x25519`：**RFC 7748 X25519** 恒定时间 Montgomery Ladder 与全 12 类小阶点拒收（`x25519_checked`）。
- **RFC 9497 OPRF / VOPRF / POPRF + 批量 DLEQ 零知识证明（`voprf`）**：
  - 支持 `ristretto255-SHA512` 与 `P256-SHA256` 双套件 × 全部 3 种模式（`Mode::Oprf` / `Mode::Voprf` / `Mode::Poprf`），采用绑定输入与 `info` 的 Hedged DLEQ Nonce 防私钥恢复；
  - 逐字节 100% 通过官方 IETF `allVectors.json` **16/16 官方向量** + 22+ 项安全对抗测试。
- **RFC 9578 Privacy Pass AI API 匿名配额令牌（`privacypass`）**：
  - Type `0x0001` 盲签发与匿名核销（`Issuer` / `Client` / `NonceRegistry`），先恒定时间验签后标记 Nonce，防双花重放且防止伪造令牌污染正常 Nonce。
- **RFC 9807 OPAQUE-3DH 增强口令认证（`opaque` + `opaque/js_api` + `examples/web-demo` + `examples/http-auth-demo`）**：
  - **直接复用 `voprf` 包执行 RFC 9497 Base OPRF（Mode `0x00`）**，支持 `OPAQUE-Ristretto255-SHA512`、`OPAQUE-Ristretto255-Curve25519-SHA512`（X25519 AKE）与 `OPAQUE-P256-SHA256` 全部 3 套密码套件，内置 Argon2id / scrypt / PBKDF2 KSF 与抗用户枚举 Fake `KE2`；
  - 逐字节 100% 通过 **RFC 9807 Appendix C 全部 9 组官方向量** + **27 项对抗安全测试**；`opaque/js_api` 编译为零依赖 JS ESM，提供四协议交互式实验室（Node.js 冒烟 **28/28 全绿**）与状态化 Privacy Pass 网关辅助接口，驱动真实零依赖 HTTP 认证与匿名配额网关演示（`examples/http-auth-demo`，**6/6 HTTP 端到端全绿**）。
- **RFC 9591 FROST 门限 Schnorr 签名 + Pedersen DKG + Feldman VSS（`frost`）**：
  - 基于泛型 `SuiteOps[S, E]` **直接实例化于共享 `crypto/ristretto255` 与 `crypto/p256`**，提供可信分发者（Trusted Dealer）、去中心化 3 轮 Pedersen DKG（带 Schnorr PoK 与跨轮 Transcript 绑定）、一次性 Nonce 强制清零消费与 **Identifiable Abort 作弊者精准归因**；
  - 逐字节 100% 通过 **RFC 9591 Appendix E.3 & E.4 全部官方向量** + **26 项安全对抗测试**。

---

## 快速体验（一键运行）

### 1. 运行 7 阶段端到端统一 CLI 演示
```bash
moon run --target wasm cmd/main
```
演示依次实时运行：
1. 共享底层原语自检（RFC 9380 XMD + Ristretto255 + P-256 SSWU + X25519 + Argon2id + scrypt）；
2. RFC 9497 全部 3 种模式（Base OPRF / VOPRF / POPRF）× 双套件校验；
3. VOPRF & POPRF 4 元素批量 DLEQ 零知识证明；
4. RFC 9578 Privacy Pass AI API 匿名配额签发、核销与双花重放阻断；
5. RFC 9807 OPAQUE-3DH 三大套件注册 + 3 消息登录（含 Argon2id/scrypt 与抗枚举 Fake `KE2`）；
6. RFC 9591 FROST 2-of-3 Pedersen DKG + 门限签名 + Identifiable Abort 捕获作弊节点 `[3]` + Nonce 复用拦截；
7. 综合对抗安全演练（伪造 DLEQ / 非规范 Ristretto255 / POPRF `info` 替换）。

### 2. 运行全量三端零警告回归测试（177/177 PASS）
```bash
moon info && moon fmt --check && moon check -d
moon test --target wasm -d
moon test --target js -d
moon test --target native -d   # Windows 下需先加载 VS MSVC vcvars64.bat
```

### 3. 运行跨语言实时互操作对拍（OpenSSL 7/7 + 纯 Python RFC 预言机 9/9 PASS）
```bash
# OpenSSL 3.5.6 ⇄ MoonVOPRF 双向实时跨语言对拍（P-256 / X25519 / SHA / HMAC / HKDF / PBKDF2 / scrypt）：
python harness/interop_openssl.py

# 零 pip 依赖纯 Python 独立 RFC 9380/9497/9578/9807/9591 Wire 互操作与差分预言机（VOPRF/POPRF DLEQ + OPAQUE 帧/Fake KE2 + FROST 2-of-3 Schnorr 独立验签）：
python harness/interop_rfc_suite.py
```

### 4. 构建并运行四协议 JS ESM 浏览器实验室、Node HTTP 网关与原生 MoonBit Async HTTP 服务端
```bash
moon build opaque/js_api --target js --release
node examples/web-demo/smoke.mjs           # 28/28 PASS
node examples/http-auth-demo/smoke_http.mjs # 6/6 PASS
# 启动零 npm 依赖 Node HTTP OPAQUE-3DH + Privacy Pass 网关（默认 127.0.0.1:8787）：
node examples/http-auth-demo/server.mjs
# 运行独立子模块原生 MoonBit Async HTTP/TCP 认证与匿名配额网关（2/2 Native Loopback E2E PASS）：
cd examples/async_auth_server && moon test --target native -d
# 本地交互式浏览器实验室（需 HTTP 服务）：
python -m http.server 8080
# 打开 http://localhost:8080/examples/web-demo/
```

### 5. 验证已发布 `mooncakes.io` 包外部消费端（`examples/consumer`，`moonvoprf@0.2.0`，4/4 PASS）
```bash
cd examples/consumer
moon update && moon check -d
moon test --target wasm -d
moon test --target js -d
```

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

本库致力于在纯 MoonBit 源码层实现严格的密码学规范与算法级恒定时间防护，但明确声明以下安全边界与非目标（详见 [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)）：

- **算法级恒定时间 vs. 宿主运行时侧信道**：源码采用无分支 `crypto/ct`、4-bit 固定窗口标量乘、完备无分支 P-256 Jacobian 加法、无分支 Ristretto255 标量规约以及防死代码消除内存清零；但编译运行于 JavaScript JIT、WebAssembly VM 或带 GC 的托管堆时，运行时优化与 GC 搬移不在本库控制范围内，**不承诺硬件 CPU 周期级防微架构/缓存侧信道或物理内存零残留**。
- **外部 CSPRNG 熵源责任**：为保持 100% Zero-FFI 与 Wasm/JS/Native 三端零依赖，本库不内置操作系统熵源调用；生产环境**必须**由宿主密码学安全随机源（浏览器 `crypto.getRandomValues`、Node.js `node:crypto.randomBytes`、OS `getrandom`/`BCryptGenRandom`）提供所有随机种子与 Nonce。
- **防双花持久化责任**：`privacypass::NonceRegistry` 是内存参考实现；多副本生产网关须将已消费 Nonce 原子写入外部共享持久化存储（如 Redis `SET NX` 或唯一键数据库）。
- **第三方审计状态**：全栈已通过全部 IETF 官方向量、OpenSSL 3.5.6 实时互验与内部红队审计（见 [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)），但**尚未经过独立第三方商业密码机构正式审计**。

---

## 仓库架构与文档导航

```text
moonvoprf/                          # 16 packages · Zero external deps · 177/177 tests (3 targets)
├── crypto/                         # 单一共享密码底座（ZERO duplicate SHA-2 / Ristretto255 / P-256 / OPRF）
│   ├── ct/                         # 无分支恒定时间原语与防 DSE 内存清零
│   ├── sha2/                       # FIPS 180-4 SHA-256 / SHA-512 + RFC 9380 expand_message_xmd
│   ├── kdf/                        # HMAC / HKDF / PBKDF2 / BLAKE2b / Argon2id / scrypt / ChaCha20 DRBG
│   ├── ristretto255/               # RFC 9496 Ristretto255 素数阶群 + Elligator-2 hash_to_group
│   ├── p256/                       # NIST P-256 + RFC 9380 Simplified SWU P256_XMD:SHA-256_SSWU_RO_
│   └── x25519/                     # RFC 7748 X25519 Montgomery Ladder + 小阶点拒收
├── voprf/                          # RFC 9497 Base OPRF / VOPRF / POPRF + 批量 DLEQ (16 官方向量 + 对抗测试)
├── privacypass/                    # RFC 9578 Type 0x0001 Privacy Pass / AI API 匿名配额令牌
├── opaque/                         # RFC 9807 OPAQUE-3DH aPAKE（直接委托 voprf + 9 官方向量 + 27 对抗测试）
│   └── js_api/                     # 纯 String / JSON 协议桥接与状态化 Privacy Pass 网关辅助，编译为零依赖 JS ESM
├── frost/                          # RFC 9591 FROST 门限 Schnorr + Pedersen DKG + Feldman VSS (44 项测试)
├── examples/
│   ├── web-demo/                   # 浏览器四协议交互式实验室 (GitHub Pages) + Node.js 28/28 冒烟脚本
│   ├── http-auth-demo/             # 零依赖 Node.js HTTP OPAQUE-3DH & Privacy Pass 匿名配额服务端 + 6/6 HTTP 冒烟
│   ├── async_auth_server/          # 独立原生 MoonBit Async HTTP/TCP 认证与 Privacy Pass 核销服务（2/2 Native E2E PASS）
│   └── consumer/                   # 独立外部消费端模块（验证 mooncakes.io 已发布包的 4 协议调用，4/4 PASS + 定时 CI）
├── cmd/main/                       # 7 阶段一键可运行统一实景演示 CLI
├── bench/                          # 23 项三端性能基准套件 (VOPRF + X25519 + OPAQUE + FROST)
├── harness/                        # OpenSSL 3.5.6 对拍 (7/7) + 零 pip 纯 Python 独立 RFC Wire 互操作预言机 (9/9)
├── THIRD_PARTY_NOTICES.md          # IETF RFC / FIPS 官方向量与 OpenSSL 对拍来源声明
└── docs/
    ├── ARCHITECTURE.md             # 零重复分层架构、共享依赖拓扑、RFC 逐条款覆盖矩阵与去重审计
    ├── VERIFICATION_LOG.md         # 六层验证闭环、三端实测数据与研发防错实录
    ├── SECURITY_AUDIT.md           # P0/P1 安全审计修复实录、零重复收敛核验与残余威胁模型
    ├── DEFENSE_QA.md               # 密码学核心原理与评审答辩白板速查表
    └── ROADMAP.md                  # 纯前瞻未来版本演进路线图（v0.4.0 → v1.0.0+）
```

- 详细分层架构、零重复去重审计与 RFC 9497/9578/9807/9591 逐条款覆盖矩阵：见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。
- 内部红队 P0/P1 安全审计修复实录与威胁模型：见 [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)。
- 六层验证闭环、三端零警告实测结果与 OpenSSL 3.5.6 对拍实录：见 [`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md)。
- 评审答辩白板 Q&A 速查表：见 [`docs/DEFENSE_QA.md`](docs/DEFENSE_QA.md)。
- 未来版本演进路线图：见 [`docs/ROADMAP.md`](docs/ROADMAP.md)。
- IETF / FIPS 官方向量与跨语言对拍基准声明：见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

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
- 本项目为对公开技术标准（RFC 9497、RFC 9578、RFC 9807、RFC 9591、RFC 9496、RFC 9380、RFC 7748、RFC 2104、RFC 5869、RFC 8018、RFC 7693、FIPS 180-4 等公开标准文本）的自主实现，未移植或改编任何第三方项目的源码；引用来源即上述公开标准文本。
