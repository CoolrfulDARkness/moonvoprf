# moonvoprf

**纯 MoonBit、零 C/FFI 依赖、恒定时间防侧信道的 IETF RFC 9497（OPRF / VOPRF / POPRF）+ RFC 9380（Hash-to-Curve）+ RFC 9496（Ristretto255）+ RFC 9578 Privacy Pass 匿名凭证协议栈**

> MoonBit 生态首个完整覆盖 **Ristretto255（RFC 9496）+ NIST P-256 & Simplified SWU（RFC 9380）+ Base OPRF / VOPRF / POPRF 全模式与批量 DLEQ 零知识证明（RFC 9497）+ Privacy Pass 匿名配额令牌（RFC 9578 Type `0x0001`）** 的纯 MoonBit 密码协议库。一套核心代码原生运行于 **WebAssembly (Wasm) / JavaScript (JS) / Native** 三端，直接服务于 Privacy Pass、匿名防刷限流、**AI API 隐私配额凭证**与 OPAQUE 口令认证。

---

## 核心特性

- **零外部依赖、零 FFI、零 `unsafe`**：所有素域算术、曲线群、哈希映射与零知识证明 100% 纯 MoonBit 实现。
- **双标准素数阶密码群 + RFC 9380 Hash-to-Curve**：
  - `crypto/ct`：恒定时间比较、选择与零化原语。
  - `crypto/sha2`：FIPS 180-4 SHA-256 / SHA-512 + **RFC 9380 §5.3.1 / §5.3.3 `expand_message_xmd`**（含超长 DST 自动压缩）。
  - `crypto/ristretto255`：**RFC 9496 Ristretto255** 完整实现——$\mathbb{F}_{2^{255}-19}$ 恒定时间约简、4-bit 固定窗口恒定时间标量乘、严格规范 32B 编解码与 Elligator-2 `from_uniform_bytes`。
  - `crypto/p256`：**NIST P-256 (`secp256r1`)** CIOS Montgomery 恒定时间算术、完备无分支 Jacobian 点加、严格 33B SEC1 压缩编解码，以及完整 **RFC 9380 `P256_XMD:SHA-256_SSWU_RO_` Simplified SWU (`Z = -10`)**。
- **完整 RFC 9497 三模式 + 批量 DLEQ 零知识证明（`voprf`）**：
  - 支持 **`ristretto255-SHA512`** 与 **`P256-SHA256`** 两大标准套件；
  - 覆盖 **Base OPRF (`Mode::Oprf`, 0x00)**、**VOPRF (`Mode::Voprf`, 0x01)**、**POPRF (`Mode::Poprf`, 0x02)** 全部 3 种模式；
  - 支持单条与批量（Batch）`ComputeComposites` / `GenerateProof` / 恒定时间 `VerifyProof`，**逐字节 100% 通过官方 IETF `allVectors.json` 全部 16 组测试向量**！
- **AI API 匿名配额 / Privacy Pass 应用层（`privacypass`）**：
  - 完整实现 RFC 9578 Type `0x0001` 盲签发与匿名核销（`TokenChallenge` / `TokenRequest` / `TokenResponse` / `Token` / `Issuer` / `Client` / `NonceRegistry`）；
  - 核销路径严格“先恒定时间验 `authenticator`、后登记 `nonce`”，既彻底阻断双花重放，又防止伪造令牌烧毁正常用户的 Nonce。

---

## 快速体验（一键运行）

### 1. 运行 5 阶段端到端 CLI 演示
```bash
moon run cmd/main
```
演示依次执行：
1. RFC 9380 XMD + Ristretto255 (RFC 9496) + P-256 Simplified SWU 官方向量自检；
2. RFC 9497 全部 3 种模式（Base OPRF / VOPRF / POPRF）× 双套件实测与 `Finalize == FullEvaluate` 校验；
3. VOPRF & POPRF 4 元素批量 DLEQ 零知识证明生成与验证；
4. AI API 匿名配额 Privacy Pass（RFC 9578）全流程：批量盲签 3 枚令牌 → 校验 DLEQ → 匿名核销 → 二次双花重放被 `NonceRegistry` 实时阻断；
5. 安全对抗演练：伪造 DLEQ 证明、非规范 Ristretto255 点、POPRF 替换公开 `info` 实时拦截。

### 2. 运行全量三端测试（0 警告）
```bash
moon test --target wasm -d
moon test --target js -d
moon test --target native -d   # Windows 下需先加载 VS MSVC vcvars64.bat
```

### 3. 运行 OpenSSL 3.5.6 ⇄ MoonVOPRF 实时双向跨语言对拍
```bash
python harness/interop_openssl.py
```
使用本地真实 **OpenSSL 3.5.6** 与 Python `hashlib` 完成 **7/7 双向字节级验证**：交叉校验 SHA-256、SHA-512、RFC 9380 `expand_message_xmd`、NIST P-256 33B SEC1 压缩公钥推导（`openssl ec -pubout -conv_form compressed`）及 ECDH 标量乘（`openssl pkeyutl -derive`），并在 Wasm & JS 双端实测通过。

### 4. 代码调用示例（VOPRF 可验证盲求值）
```moonbit nocheck
let suite = @voprf.CipherSuite::Ristretto255Sha512
let kp = @moonvoprf.derive_key_pair_for_mode(
  suite,
  @voprf.Mode::Voprf,
  b"0123456789abcdef0123456789abcdef",
  b"ai-api-quota-issuer",
)
let st = @moonvoprf.voprf_blind(suite, b"user-secret-token-input", b"client-blind-seed")
let (evals, proof) = @moonvoprf.voprf_blind_evaluate(
  suite,
  kp.sk,
  kp.pk,
  [st.blinded_element],
  b"server-proof-seed",
)
let out = @moonvoprf.voprf_finalize(st, kp.pk, evals[0], proof)
let expected = @moonvoprf.voprf_full_evaluate(suite, kp.sk, b"user-secret-token-input")
assert_eq(out, expected)
```

---

## 三端实测性能基准（`moon bench`）

以下为本机（Windows AMD64，MoonBit `v0.10.22`，MSVC `14.44`）14 项基准实测结果（可通过 `moon bench bench` 复现）：

| # | 基准项 | Wasm (`mean ± σ`) | JS (`mean ± σ`) | Native MSVC (`mean ± σ`) |
| :---: | :--- | ---: | ---: | ---: |
| 1 | SHA-256 (1KB) | 8.86 µs (~115.6 MB/s) | 11.13 µs (~92.0 MB/s) | **6.40 µs (~160.0 MB/s)** |
| 2 | SHA-512 (1KB) | 6.78 µs (~151.0 MB/s) | 333.04 µs ± 9.16 µs | **4.93 µs (~207.7 MB/s)** |
| 3 | RFC 9380 XMD SHA-256 (96B) | 6.97 µs ± 198 ns | 9.81 µs ± 412 ns | **5.04 µs ± 141 ns** |
| 4 | Ristretto255 `hash_to_group` | **191.14 µs ± 1.30 µs** | 2.82 ms ± 148 µs | 209.42 µs ± 3.98 µs |
| 5 | Ristretto255 `mul` | **1.83 ms ± 18.20 µs** | 16.36 ms ± 887 µs | 1.89 ms ± 53.18 µs |
| 6 | P-256 Simplified SWU `hash_to_curve` | 1.15 ms ± 6.60 µs | 38.53 ms ± 12.27 ms | **1.11 ms ± 42.43 µs** |
| 7 | P-256 `mul` | 2.55 ms ± 32.54 µs | 50.86 ms ± 3.52 ms | **2.45 ms ± 72.95 µs** |
| 8 | Ristretto255 Base OPRF 单次全流程 | **6.11 ms ± 32.69 µs** | 65.37 ms ± 5.97 ms | 6.44 ms ± 65.62 µs |
| 9 | Ristretto255 VOPRF 单次全流程 | **27.56 ms ± 147 µs** | 234.82 ms ± 5.73 ms | 27.59 ms ± 1.19 ms |
| 10 | Ristretto255 POPRF 单次全流程 | 31.46 ms ± 671 µs | 278.74 ms ± 41.48 ms | **30.10 ms ± 918 µs** |
| 11 | P-256 Base OPRF 单次全流程 | 10.02 ms ± 209 µs | 118.68 ms ± 4.67 ms | **8.83 ms ± 356 µs** |
| 12 | P-256 VOPRF 单次全流程 | 52.46 ms ± 2.52 ms | 1.31 s (min 439 ms) | **36.12 ms ± 1.65 ms** |
| 13 | P-256 POPRF 单次全流程 | 97.27 ms (min 57.9 ms) | 1.43 s (min 425 ms) | **39.53 ms ± 681 µs** |
| 14 | Ristretto255 VOPRF Batch-4 求值+证明验证 | 105.11 ms (min 79.0 ms) | 1.32 s (min 393 ms) | **52.71 ms (~13.2 ms/token)** |

---

## 仓库架构与文档导航

```text
moonvoprf/
├── crypto/
│   ├── ct/             # 恒定时间防侧信道原语
│   ├── sha2/           # FIPS 180-4 SHA-256 / SHA-512 + RFC 9380 expand_message_xmd
│   ├── ristretto255/   # RFC 9496 Ristretto255 素数阶群 + Elligator-2 hash_to_group
│   └── p256/           # NIST P-256 + RFC 9380 Simplified SWU P256_XMD:SHA-256_SSWU_RO_
├── voprf/              # RFC 9497 Base OPRF / VOPRF / POPRF + 批量 DLEQ + 16 组官方向量 + 22 项对抗测试
├── privacypass/        # RFC 9578 Type 0x0001 Privacy Pass / AI API 匿名配额令牌（含防双花注册表）
├── cmd/main/           # 5 阶段一键可运行实景演示 CLI
├── bench/              # 14 项三端性能基准套件 (moon bench)
├── harness/            # OpenSSL 3.5.6 ⇄ MoonVOPRF 双向实时跨语言对拍 Harness
└── docs/
    ├── ARCHITECTURE.md      # 分层架构、RFC 9497/9380/9496/9578 逐条款覆盖矩阵与范围边界
    └── VERIFICATION_LOG.md  # 五层验证闭环与研发期真实核验/防错实录
```

- 详细架构设计、RFC 逐条款覆盖矩阵与非目标边界说明：见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。
- 五层验证闭环、IETF 16 组官方向量与 OpenSSL 3.5.6 双向互验日志：见 [`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md)。

---

## 开源协议

本项目采用 [Apache-2.0](LICENSE) 开源协议。
