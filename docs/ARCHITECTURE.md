# MoonVOPRF 统一架构设计与零重复去重审计

> 模块名：`CoolrfulDARkness/moonvoprf`  
> 目标标准：IETF **RFC 9497**（OPRF / VOPRF / POPRF，含 `ristretto255-SHA512`、`P256-SHA256`、`P384-SHA384`）、**RFC 9578**（Privacy Pass Issuance Protocol Type `0x0001` 标准 P-384/SHA-384 与 Type `0x0002` Blind RSA 2048-bit）、**RFC 9474**（RSABSSA Blind RSA）、**RFC 9807**（OPAQUE-3DH aPAKE）、**RFC 9591**（FROST Threshold Schnorr Signatures + Pedersen DKG + Feldman VSS + Refresh / Resharing / Batch）、**RFC 9380**（Hash-to-Curve）、**RFC 9496**（Ristretto255）、**RFC 7748**（X25519）、**RFC 9106**（Argon2id）、**RFC 7914**（scrypt）、FIPS 180-4（SHA-256 / SHA-384 / SHA-512）  
> 核心定位：**纯 MoonBit、零外部依赖、零 FFI、恒定时间、零重复共享底座**的现代 IETF 隐私认证与门限密码协议栈，一套代码零修改编译运行于 `wasm` / `js` / `native` 三端。

---

## 1. 零重复分层架构与包依赖拓扑（DAG）

全仓共 18 个包，严格单向无环（DAG）。三大核心上层协议（`voprf` / `privacypass`、`opaque`、`frost`）**100% 复用同一套底层 `crypto/*` 素数阶群与哈希/KDF 原语**，且 `opaque` 直接调用 `voprf` 执行 RFC 9497 Base OPRF（Mode `0x00`），彻底杜绝任何重复的 SHA-2、Ristretto255、P-256、P-384 或 OPRF 实现。

```mermaid
flowchart TD
    subgraph App["应用 / 演示 / 基准 / 跨语言验证层"]
        ROOT["moonvoprf (root facade)"]
        CMD["cmd/main (7-Stage Unified CLI)"]
        BENCH["bench (23-Case moon bench)"]
        HARNESS["harness (OpenSSL 3.5.6 + Python RFC + Go CIRCL + Rust Zcash FROST)"]
        JSAPI["opaque/js_api (16-Export JS ESM Bridge + Web/HTTP Demo)"]
    end

    subgraph Protocols["IETF 高层隐私与门限密码协议层"]
        PP["privacypass\nRFC 9578 Type 0x0001 (P384-SHA384) + Type 0x0002 (Blind RSA)\nAI API 匿名配额 & 防双花"]
        OPAQUE["opaque\nRFC 9807 OPAQUE-3DH aPAKE\n3 Suites / Argon2id & scrypt / Fake KE2"]
        FROST["frost\nRFC 9591 FROST Threshold Schnorr\nDKG / VSS / Refresh / Resharing / Batch / Identifiable Abort"]
        VOPRF["voprf\nRFC 9497 OPRF / VOPRF / POPRF\n3 Suites (R255/P256/P384) + 单条与批量 DLEQ"]
    end

    subgraph SharedCore["单一零重复共享密码底座 (crypto/*, Zero-FFI)"]
        R255["crypto/ristretto255\nRFC 9496 编解码 / Elligator-2 / 4-bit CT 窗口"]
        P256["crypto/p256\nCIOS Montgomery / SEC1 33B / RFC 9380 SSWU"]
        P384["crypto/p384\n12x32 CIOS Montgomery / SEC1 49B / RFC 9380 SSWU"]
        X25519["crypto/x25519\nRFC 7748 Montgomery Ladder / 12 类小阶点拒收"]
        KDF["crypto/kdf\nHMAC / HKDF / PBKDF2 / BLAKE2b / Argon2id / scrypt / ChaCha20 DRBG"]
        SHA2["crypto/sha2\nSHA-256 / SHA-384 / SHA-512 / RFC 9380 expand_message_xmd"]
        CT["crypto/ct\n无分支恒定时间比较 / 选择 / 防 DSE 清零"]
        RSA["crypto/rsa\nRFC 9474 Blind RSA / 大整数 / DER-PEM-SPKI"]
    end

    ROOT --> VOPRF
    ROOT --> PP
    ROOT --> R255
    ROOT --> P256

    CMD --> ROOT
    CMD --> PP
    CMD --> VOPRF
    CMD --> OPAQUE
    CMD --> FROST
    CMD --> X25519
    CMD --> KDF

    JSAPI --> OPAQUE
    JSAPI --> FROST
    JSAPI --> PP
    JSAPI --> VOPRF
    JSAPI --> KDF
    JSAPI --> SHA2

    BENCH --> VOPRF
    BENCH --> OPAQUE
    BENCH --> FROST
    BENCH --> X25519
    BENCH --> R255
    BENCH --> P256
    BENCH --> SHA2
    BENCH --> KDF

    HARNESS --> SHA2
    HARNESS --> P256
    HARNESS --> P384

    PP --> VOPRF
    PP --> SHA2
    PP --> CT
    PP --> RSA

    RSA --> CT
    RSA --> SHA2
    RSA --> KDF

    OPAQUE --> VOPRF
    OPAQUE --> R255
    OPAQUE --> P256
    OPAQUE --> X25519
    OPAQUE --> KDF
    OPAQUE --> SHA2

    FROST --> R255
    FROST --> P256
    FROST --> KDF
    FROST --> SHA2

    VOPRF --> R255
    VOPRF --> P256
    VOPRF --> P384
    VOPRF --> SHA2
    VOPRF --> CT

    KDF --> SHA2
    KDF --> CT
    R255 --> SHA2
    R255 --> CT
    P256 --> SHA2
    P256 --> CT
    P384 --> SHA2
    P384 --> CT
```

---

## 2. 零重复去重审计报告（Merge B 实证）

在将 `moonopaque`（RFC 9807）与 `moonfrost`（RFC 9591）合入 `CoolrfulDARkness/moonvoprf` 时，全仓严格执行共享原语复用，**累计彻底删除 32 个重复密码/OPRF 源码与测试文件（9,613 LOC）**：

| 密码组件 | 合并前重复份数 | 合并后唯一规范实现 | 消除的冗余来源与规模 |
| :--- | :---: | :--- | :--- |
| **SHA-256 / SHA-512 / RFC 9380 XMD** | 3 份 | `crypto/sha2` | 删除 `moonopaque/hash/{sha256,sha512,xmd}.mbt` 与 `moonfrost/crypto/{sha256,sha512,xmd}.mbt`；`crypto/kdf/hmac.mbt` 与 `drbg.mbt` 直接调用 `@sha2` |
| **恒定时间与内存清零原语** | 3 份 | `crypto/ct` | 删除 `moonfrost/crypto/ct.mbt` 与重复实现；`crypto/kdf::ct_equal` 直接委托 `@ct.ct_eq` |
| **RFC 9496 Ristretto255** | 3 份 | `crypto/ristretto255` | 删除 `moonopaque/ristretto255/*`（5 文件）与 `moonfrost/ristretto255/*`（7 文件）；仅为 `Scalar` 增量补齐 `from_u32` 与 `compare` 两个恒定时间方法 |
| **NIST P-256 (`secp256r1`)** | 3 份 | `crypto/p256` | 删除 `moonopaque/p256/*`（5 文件）与 `moonfrost/p256/*`（5 文件）；仅为 `Scalar` 增量补齐 `from_u32` 与 `compare` 两个恒定时间方法 |
| **RFC 9497 Base OPRF (Mode 0x00)** | 2 份 | `voprf` | 删除 `moonopaque/oprf/*`（2 文件）；`opaque/{opaque,registration,ake}.mbt` 直接委托 `@voprf.{oprf_blind,oprf_blind_with_scalar,oprf_blind_evaluate,oprf_finalize,derive_key_pair_for_mode,validate_public_key}` |
| **合计消除重复** | — | **1 套单一真相源** | **32 个文件，9,613 LOC**（其中 `moonopaque` 消除 15 文件 / 4,591 LOC，`moonfrost` 消除 17 文件 / 5,022 LOC） |

同时，原有 `moonvoprf` 公共契约 100% 向后兼容：`pkg.generated.mbti`、`voprf/pkg.generated.mbti`、`privacypass/pkg.generated.mbti`、`crypto/sha2/pkg.generated.mbti` **0 字节变更**；`crypto/ct`、`crypto/ristretto255`、`crypto/p256` 仅做纯增量方法扩展。

---

## 3. 各包职责与 `.mbti` 公共接口边界

| 包路径 | 内部依赖 | 核心公开能力（核对自 `pkg.generated.mbti`） | 封装与安全边界 |
| :--- | :--- | :--- | :--- |
| `crypto/ct` | 无 | `ct_eq` / `ct_eq_view` / `ct_eq_fixed_bytes` / `ct_is_zero_u32` / `ct_is_zero_u64` / `ct_eq_u32` / `ct_select_*` / `zeroize` / `zeroize_u32` / `zeroize_u64` | 零依赖，带防死代码消除 sink 的内存清零 |
| `crypto/sha2` | 无 | `Sha256` / `Sha384` / `Sha512`（含 `clone()`）/ `sha256[_parts]` / `sha384[_parts]` / `sha512[_parts]` / `expand_message_xmd_sha256` / `expand_message_xmd_sha384` / `expand_message_xmd_sha512` | 流式摘要克隆支撑预计算 HMAC 状态，XMD 严格校验长度与超长 DST 折叠 |
| `crypto/kdf` | `crypto/ct`, `crypto/sha2` | `hmac_sha256/512`、`hkdf_extract/expand_sha256/512`、`pbkdf2_hmac_sha256/512`、`blake2b`、`argon2id[_full][_checked]`、`scrypt[_checked]`、`Drbg`、`ct_equal`、`i2osp`、`xor_bytes`、`concat_bytes`、`hex_*`、`ascii_bytes` | HMAC/HKDF/PBKDF2/DRBG 零拷贝委托共享 `@sha2`；`argon2id_checked` 与 `scrypt_checked` 使用 64-bit 溢出检查防 DoS，返回前清零中间工作缓冲；`Drbg` 实现 DJB 快速密钥擦除棘轮 |
| `crypto/ristretto255` | `crypto/ct`, `crypto/sha2` | `Point`（群算术、4-bit 固定窗口 CT 标量乘、严格 32B 编解码、Elligator-2 `from_uniform_bytes`、`hash_to_group`）、`Scalar`（含 `from_u32`、`compare`） | 内部坐标与标量字全部 `priv`，无分支 `raw_sub8` 与标量规约，严格拒绝非规范编码与 cofactor-8 攻击 |
| `crypto/p256` | `crypto/ct`, `crypto/sha2` | `Point`（完备无分支 Jacobian 算术、4-bit CT 标量乘、33B SEC1 压缩编解码、RFC 9380 Simplified SWU `hash_to_group`）、`Scalar`（含 `from_u32`、`compare`） | 严格仅接受 33B SEC1 压缩点（`0x02`/`0x03`），无分支前缀选择，拒绝无穷远点、未压缩点与离线点 |
| `crypto/p384` | `crypto/ct`, `crypto/sha2` | `Point`（12×32-bit limb CIOS Montgomery、完备无分支 Jacobian 算术、4-bit CT 标量乘、49B SEC1 压缩编解码、RFC 9380 §8.7 `P384_XMD:SHA-384_SSWU_RO_`）、`Scalar`（含 `from_u32`、`compare`） | 严格仅接受 49B SEC1 压缩点（`0x02`/`0x03`），无分支前缀选择，拒绝无穷远点、未压缩点与离线点 |
| `crypto/x25519` | 无 | `clamp_scalar`、`x25519`、`x25519_checked`、`x25519_base`、`derive_keypair` | 恒定时间 10-limb 25.5-bit 域算术与 Montgomery Ladder；`x25519_checked` 恒定时间拒绝全部 12 类小阶点 |
| `crypto/rsa` | `crypto/{ct,kdf,sha2}` | RFC 9474 `RSABSSA-SHA384-PSS-Deterministic` / `PSSZERO-Deterministic`、`RsaPublicKey` / 抽象 `RsaPrivateKey`、PKCS#8 PEM 与 PKCS#8/PKCS#1 DER、RSASSA-PSS SPKI、EMSA-PSS / MGF1-SHA384 | 私钥分量隐藏于抽象类型；严格 DER/PEM/SPKI 解析（长度溢出/非最小编码/重复参数/尾部数据拒绝）；CRT 素数平衡校验；常量时间模幂/模逆/比较；**已实现 RFC 9474 §7.1 随机化 RSA blinding（`rsa_private_op_blinded`，`rsabssa_blind_sign` 接收 `@kdf.Drbg`）** |
| `voprf` | `crypto/{ct,sha2,ristretto255,p256,p384}` | RFC 9497 Mode `0x00`/`0x01`/`0x02`（OPRF/VOPRF/POPRF，支持 Ristretto255 / P-256 / P-384）、单条与批量 DLEQ 证明、`derive_key_pair_for_mode`、`validate_public_key` | 强制拒绝群单位元与零标量，批量前置 `<= 65535` 限制，Hedged DLEQ Nonce 防私钥恢复；`KeyPair.sk` 与 `BlindState.blind/input` 为 `priv` 字段，经显式访问器读取 |
| `privacypass` | `voprf`, `crypto/{sha2,ct,rsa,kdf}` | RFC 9578 Type `0x0001`（标准 `P384-SHA384`）与 Type `0x0002`（Blind RSA 2048-bit）`Issuer` / `Client` / `BlindRsaIssuer` / `BlindRsaClient` / `NonceRegistry` / 令牌与挑战编解码 | 先恒定时间验 `authenticator` 后登记 `nonce`，阻断双花重放与 Nonce 污染；Type `0x0001`/`0x0002` 严格校验 challenge 类型；Blind RSA 强制 2048-bit 模数与 48 字节盐；`BlindRsaIssuer` 抽象、`BlindRsaClientState` Debug 脱敏 |
| `opaque` | `voprf`, `crypto/{kdf,sha2,ristretto255,p256,x25519}` | RFC 9807 3 套件（Ristretto255 / Curve25519 X25519 / P-256）、`ServerSetup`、注册 3 步、登录 `KE1/KE2/KE3/ServerFinish`、抗枚举 `generate_ke2_fake` / `generate_ke2_for_unknown_user`、5 种 KSF | 所有 OPRF 调用直接委托 `voprf`；客户端强制验服务端公钥与恒定时间比对 `Envelope.auth_tag` / `server_mac` / `client_mac` |
| `opaque/js_api` | `opaque`, `frost`, `privacypass`, `voprf`, `crypto/{kdf,sha2}`, `encoding/utf8` | 16 个纯 `String`/JSON 签名 JS ESM 导出函数（9 个 OPAQUE-3DH + 5 个状态化 Privacy Pass 网关辅助 + 2 个四协议统一演示入口）与一次性会话句柄状态机 | `pkgtype(kind: "foreign_library")`；句柄消费即删除防重放；支持 UTF-8 口令与身份；零 JS 胶水代码 |
| `frost` | `crypto/{kdf,sha2,ristretto255,p256}` | 泛型 `SuiteOps[S, E]`、`ristretto255_sha512()`、`p256_sha256()`、Trusted Dealer、3 轮 Pedersen DKG、Feldman VSS、`commit`/`sign`/`verify_signature_share`/`aggregate`（Identifiable Abort）、单方 Schnorr 签名/验签、Proactive Refresh、动态 Resharing、批量聚合/校验 | `SigningNonces` 严格一次性消费并立即清零防私钥恢复；DKG Part 2 立即清零多项式并在 Part 3 绑定 Round 1 Transcript 防 Split-View / Rogue-Key 攻击；`reshare_part3` 绑定旧 `PublicKeyPackage`/旧门限并强制群公钥不变；批量校验要求 32 字节不可预测种子且权重绑定全部待验项 transcript；机密 round2 包 Debug 脱敏；`KeyPackage.signing_share` 与 Round 2 `secret_share` 为 `priv` 字段，经显式访问器读取 |
| `moonvoprf`（根门面） | `voprf`, `privacypass`, `crypto/{ristretto255,p256}` | 保持原有 100% 向后兼容的顶层便捷入口 | 零破坏性变更 |
| `harness` / `harness/interop_cli` | `voprf`, `privacypass`, `frost`, `crypto/{sha2,p256,p384}`, `env` | OpenSSL 3.5.6 双向 SHA-256/384/512 + P-256/P-384 互操作夹具、离线回归快照及 Go Cloudflare CIRCL (`20/20`) / Rust Zcash FROST (`8/8`) 统一 CLI 桥接 | 默认运行零工作树残留；外部 Go/Rust 夹具物理隔离于 `harness/external_interop/` |

---

## 4. IETF 标准逐条款覆盖矩阵

| 标准与条款 | 规范特性 | 本项目实现位置 |
| :--- | :--- | :--- |
| **RFC 9380 §5.3.1 / §6.6.2 / §8.2 / §8.7** | `expand_message_xmd`（SHA-256/384/512，含超长 DST）+ `P256_XMD:SHA-256_SSWU_RO_` + `P384_XMD:SHA-384_SSWU_RO_` | `crypto/sha2/xmd.mbt`, `crypto/p256/curve.mbt`, `crypto/p384/curve.mbt` |
| **RFC 9496 §4.3** | Ristretto255 严格编解码、恒定时间等价判断、Elligator-2 `from_uniform_bytes` | `crypto/ristretto255/ristretto255.mbt` |
| **RFC 7748 §5–6** | X25519 标量钳位、Montgomery Ladder 与小阶点全零检测 | `crypto/x25519/x25519.mbt` |
| **RFC 9106 / RFC 7914 / RFC 5869 / RFC 8018** | Argon2id (v0x13)、scrypt、HKDF、PBKDF2、HMAC、BLAKE2b | `crypto/kdf/{argon2id,scrypt,hkdf,pbkdf2,hmac,blake2b}.mbt` |
| **RFC 9497 §2–§4 & App. A.1/A.3/A.4** | `ristretto255-SHA512`、`P256-SHA256` & `P384-SHA384` 全三模式（OPRF / VOPRF / POPRF）+ 单条/批量 DLEQ | `voprf/{types,dleq,protocol}.mbt` |
| **RFC 9578 §5 & App. A.1** | Privacy Pass Type `0x0001`（标准 VOPRF(P-384, SHA-384)）盲签发、匿名核销与一次性防双花注册表 | `privacypass/privacypass.mbt` |
| **RFC 9578 §6 & App. A.2 / RFC 9474** | Privacy Pass Type `0x0002` Blind RSA (2048-bit) 签发/核销/批量、`token_key_id = SHA256(SPKI)`、48 字节盐、RFC 9474 A.3/A.4 向量 | `privacypass/blind_rsa.mbt`, `crypto/rsa/{rsabssa,bigint,der}.mbt` |
| **RFC 9807 §3–§7 & Appendix C** | OPAQUE-3DH 注册与 3 消息登录（Ristretto255 / Curve25519 / P-256）、Envelope、`DeriveKeys`、抗枚举 Fake `KE2` | `opaque/{types,opaque,registration,envelope,ake}.mbt` |
| **RFC 9591 §3–§6 & Appendix A–E** | FROST(`ristretto255, SHA-512`) & FROST(`P-256, SHA-256`) 两轮门限签名、Hedged Nonce、Identifiable Abort、Feldman VSS、Pedersen DKG、Proactive Refresh、动态 Resharing、批量聚合/校验 | `frost/{suite_ops,suites,poly,vss,nonce,signing,dkg,refresh,reshare,batch,errors}.mbt` |
