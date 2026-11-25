# MoonVOPRF 工程验证日志与真实核验实录

> 对应 2026 MoonBit 黑客松评分维度 **04（开发与验证能力）**：记录 `CoolrfulDARkness/moonvoprf` 的五层闭环验证体系、可复现命令，以及研发与跨语言对拍过程中**真实发生的核验与防错实录**。

---

## 1. 五层验证闭环体系

本项目建立“IETF 官方测试向量 + OpenSSL 3.5.6 跨语言实时对拍 + 协议对抗与防双花测试 + 三端零警告 CI 门禁 + 跨后端性能基准”五层验证闭环：

```mermaid
flowchart LR
    L1["Layer 1\nIETF 官方向量全覆盖\nRFC 9497 (16 组全量)\nRFC 9496 / RFC 9380"]
    L2["Layer 2\nOpenSSL 3.5.6 实时对拍\nharness/interop_openssl.py\n7/7 双向字节级互通"]
    L3["Layer 3\n22+ VOPRF 安全对抗\n& Privacy Pass 防双花\n不可链接 / 篡改拦截"]
    L4["Layer 4\n三端零警告回归与 CI\nWasm / JS / Native MSVC\nmoon fmt & .mbti 门禁"]
    L5["Layer 5\n14 项三端性能基准\nbench/bench_wbtest.mbt\nmoon bench 实测"]

    L1 --> L2 --> L3 --> L4 --> L5
```

### 1.1 各层验证覆盖明细

| 验证层级 | 测试文件 / 工具路径 | 覆盖明细 |
| :--- | :--- | :--- |
| **Layer 1：IETF & FIPS 官方向量** | `crypto/sha2/sha2_test.mbt`、`crypto/ristretto255/ristretto255_test.mbt`、`crypto/p256/p256_test.mbt`、`voprf/rfc9497_vectors_test.mbt` | FIPS 180-4 SHA-256 / SHA-512；RFC 9380 Appendix K.1（`expand_message_xmd`）与 Appendix J.1.1（`P256_XMD:SHA-256_SSWU_RO_`）；RFC 9496 Ristretto255 规范编解码、非规范编码拒绝与 Elligator-2 `from_uniform_bytes`；**IETF RFC 9497 `allVectors.json` 全部 16 组官方向量**（`ristretto255-SHA512` Mode 0/1/2 共 8 组 + `P256-SHA256` Mode 0/1/2 共 8 组，逐字节核验 `DeriveKeyPair`、`skSm`、`pkSm`、`BlindedElement`、`EvaluationElement`、单条与批量 `Proof` 及最终 `Output`） |
| **Layer 2：OpenSSL 3.5.6 实时双向对拍** | `harness/interop_openssl.py`、`harness/interop_cli/`、`harness/openssl_vectors_generated_test.mbt` | **7/7 PASS**：① Phase 1（MoonVOPRF Wasm → OpenSSL 3.5.6 + Python `hashlib`）：逐字节验证 SHA-256、SHA-512、RFC 9380 XMD（SHA-256 96B & SHA-512 64B）、两组 NIST P-256 33B SEC1 压缩公钥（`openssl ec -pubout -conv_form compressed`）及 ECDH 共享 X 坐标（`openssl pkeyutl -derive`）；② Phase 2（OpenSSL 3.5.6 实时生成随机 P-256 密钥对/ECDH/随机 SHA-2 向量 → MoonVOPRF）：自动生成测试并在 Wasm & JS 双端 `moon test -d harness` 全绿通过 |
| **Layer 3：安全对抗与 Privacy Pass 防双花** | `voprf/adversarial_test.mbt`、`privacypass/privacypass_test.mbt` | **24+ 项独立 VOPRF 对抗测试**（非规范 Ristretto255 点、非法 P-256 压缩/未压缩/离线点、单位元拒绝、零/越界标量拒绝、`sk == 0` 拒绝、VOPRF/POPRF DLEQ `c`/`s` 单比特翻转、批量单元素篡改、POPRF `info` 替换、错误 `pk` 与 `(sk, pk)` 错配、跨 Mode/Suite 混用、空批量、长度不匹配、POPRF `sk + m == 0` `InverseError` 防护、复用 `seed` 产生独立 DLEQ 证明防私钥恢复、空 `seed` 拒绝、盲化不可链接性与 `Finalize == FullEvaluate` 恒等性）+ **Privacy Pass 10 项测试**（单次/批量签发核销、双花重放阻断、伪造证明、篡改 Token/跨上下文挪用、`Client::new` 非法 `issuer_pk` 拒绝与 `finalize_batch` 错配状态拦截） |
| **Layer 4：三端零警告回归与 CI 门禁** | `.github/workflows/ci.yml`（Linux + Windows MSVC） | 自动强制执行 `moon fmt --check`、`moon info && git diff --exit-code -- '*.mbti'`、`moon check -d`、`moon test --target wasm/js/native -d`（0 警告）及 `harness/interop_openssl.py` 跨语言对拍 |
| **Layer 5：14 项跨后端性能基准** | `bench/bench_wbtest.mbt` | 覆盖 SHA-256/512 (1KB)、RFC 9380 XMD (96B)、Ristretto255 `hash_to_group`/`mul`、P-256 SSWU `hash_to_curve`/`mul`、双套件全部 3 模式完整端到端流程以及 Ristretto255 VOPRF Batch-4 批量求值+证明验证 |

---

## 2. 真实工程核验与防错实录

以下 5 条记录均为本项目开发、向量对拍、三端构建与对抗式深度安全审计过程中的真实工程事件：

### 实录 1：RFC 9380 `expand_message_xmd` 初始手工向量经 Python `hashlib` 实时核验校正

- **现象**：在实现 `crypto/sha2/xmd.mbt` 并对照 RFC 9380 Appendix K.1 编写首批单元测试时，个别手工录入的十六进制期望串与实现输出存在字节差异。
- **核验与处置**：立即使用独立 Python `hashlib` 按 RFC 9380 §5.3.1 算法公式编写参考实现，对 `SHA-256`（96B）与 `SHA-512`（64B）及超长 DST（>255B 自动折叠 `H2C-OVERSIZE-DST-`）执行逐字节对拍，迅速确认 MoonBit `xmd.mbt` 实现完全符合 RFC 9380 规范并校正了手工转录向量；随后将该 Python 独立参考核验固化进 `harness/interop_openssl.py` Phase 1 作为持续回归门禁。

### 实录 2：IETF RFC 9497 `allVectors.json` 16 组官方单条与批量向量直接驱动开发

- **现象**：VOPRF / POPRF 涉及多处精细域分离标签（`"Seed-"`、`"Composite"`、`"Challenge"`、`"Info"`、`"Finalize"`、`I2OSP(len, 2)` 长度前缀），以及 POPRF 中 `t = sk + m` 与 DLEQ 基点对顺序交换（`A = G, B = tweakedKey` vs `C = evaluated, D = blinded`），任一字节错位都会导致静默互操作失败。
- **核验与处置**：直接引入 IETF RFC 9497 官方 `allVectors.json` 全部 **16 组向量**（覆盖 `ristretto255-SHA512` 与 `P256-SHA256` 在 Mode `0x00`/`0x01`/`0x02` 下的单元素与多元素批量求值），在 `voprf/rfc9497_vectors_test.mbt` 中对中间状态 `skSm`、`pkSm`、`BlindedElement`、`EvaluationElement`、批量 `Proof` 及 `Output` 做全链路逐字节断言，一次性锁死 100% 标准互操作性。

### 实录 3：OpenSSL 3.5.6 双向实时对拍验证 NIST P-256 Montgomery 域与群运算

- **现象**：纯手写 8×32-bit CIOS Montgomery 模乘、完备 Jacobian 点加与 SEC1 压缩解码仅靠自写往返测试难以排除成对抵消的系统性实现错误。
- **核验与处置**：在 `harness/interop_openssl.py` 中构建双向真机对拍——**正向**仅将 MoonVOPRF 的原始 32B 私钥封装为 SEC1 DER 交由 `openssl ec -pubout -conv_form compressed` 独立推导 33B 压缩公钥，并用 `openssl pkeyutl -derive` 核对 `d1 * (d2 * G)` 共享坐标；**反向**每次运行均调用 `openssl ecparam -name prime256v1 -genkey` 生成全新随机密钥对交由 MoonVOPRF Wasm/JS 双端验算。双向 7/7 全部逐字节一致，零硬编码个人路径。

### 实录 4：MoonBit `v0.10.22` 同名 `bench` 包黑盒测试 ICE 规避

- **现象**：在 `bench/` 目录下创建黑盒测试 `bench_test.mbt` 并使用 `@bench.T` 时，`moonc` 会将同目录包名 `bench` 与标准库 `@bench` 产生别名冲突并触发内部编译器异常（ICE）。
- **处置与回归**：统一采用白盒测试文件 `bench/bench_wbtest.mbt` 直接引用标准库 `@bench.T`，在 `wasm`、`js`、`native`（MSVC）三端稳定跑通全部 14 项性能基准与 `moon test -d bench` 零警告校验。

### 实录 5：全仓对抗式深度安全审计与 3 项 P0 密码/封装漏洞加固

- **现象**：在首版全量测试与 OpenSSL 对拍通过后，团队对 `crypto/`、`voprf/`、`privacypass/` 与文档开展逐行对抗式安全审计，检出 3 项高危 P0 漏洞与 3 项 P1 纵深加固点：
  1. **P0 — DLEQ 随机数复用私钥恢复风险**：`voprf/protocol.mbt` 原 `derive_proof_r` 仅哈希 `(seed, sk)` 未绑定 `blinded_elements` 与 `info`，若调用方误复用同一 `seed` 对不同输入生成两次 DLEQ 证明，攻击者可直接由 $k = (s_1 - s_2)/(c_2 - c_1) \pmod q$ 恢复永久私钥；同时原实现允许空 `seed = b""`；
  2. **P0 — MoonBit 结构体字段默认公开导致的私钥泄露与防双花绕过**：`privacypass` 中 `Issuer.key_pair`、`NonceRegistry.spent`、`Client.*` 及 `crypto/p256` 中 `Point`/`Scalar` 未加 `priv`，外部可直接读取 `issuer.key_pair.sk` 或调用 `registry.spent.clear()` 清空防双花表；
  3. **P0 — 批量接口缺少前置 `<= 65535` 校验**：传入超长批量会在完成 65,536 次标量乘后才在 `i2osp2(idx)` 失败，存在 CPU DoS 放大；
  4. **P1 — 群点校验与无分支恒定时间补齐**：`privacypass.Client::new` 未校验 `issuer_pk` 为合法非单位元群点、`finalize_batch` 未核对 `states[i]` 归属；`crypto/ristretto255/scalar.mbt` L141/L194 标量约简存在短路 `if` 条件分支。
- **修复与回归**：
  - 将 `derive_proof_r` 升级为绑定全部 `blinded_elements`（带长度前缀）与 POPRF `info` 的 **hedged nonce** 派生，且 `derive_blind_scalar` / `derive_proof_r` 显式拒绝空 `seed`；
  - `voprf` 新增导出 `validate_public_key` 供 `privacypass.Client::new` 强制验点；`Issuer`、`NonceRegistry`、`Client` 与 `p256::Point`/`Scalar` 全面补齐 `priv` 封装；`finalize_batch` 严格校验 `suite`/`token_type`/`token_key_id`；
  - 全部 `voprf` / `privacypass` 批量入口前置 `len <= 65535` Fail-Fast 拦截；
  - `crypto/ristretto255/scalar.mbt` 消除短路 `if` 改为纯位运算 `carry | (1U - borrow)` 与 `(1U - @ct.ct_is_zero_u64(t[8]).to_uint()) | (1U - borrow)`；
  - 在 `voprf/adversarial_test.mbt` 与 `privacypass/privacypass_test.mbt` 补齐对应安全回归测试，全部三端 0 警告通过。

---

## 3. 14 项三端实测性能基准摘要（`moon bench`）

以下为本机（Windows AMD64，MoonBit `v0.10.22`，MSVC `14.44`）在 `wasm` / `js` / `native` 三端实测的 14 项基准数据（完整基准源码见 `bench/bench_wbtest.mbt`，与 `README.mbt.md` 一致）：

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

## 4. 可复现验证命令清单

### Linux / macOS

```bash
# 1. 格式与 .mbti 接口契约检查
moon fmt --check
moon info && git diff --exit-code -- '*.mbti'

# 2. 全库零警告类型检查与三端测试
moon check -d
moon test --target wasm -d
moon test --target js -d
moon test --target native -d

# 3. OpenSSL 3.5.6 <-> MoonVOPRF 双向实时对拍
python3 harness/interop_openssl.py

# 4. 5 阶段一键 CLI 实景演示
moon run cmd/main

# 5. 14 项跨后端性能基准测试
moon bench --target wasm bench
moon bench --target js bench
moon bench --target native bench
```

### Windows (PowerShell + MSVC Build Tools)

```powershell
$env:PATH = "$env:USERPROFILE\.moon\bin;$env:PATH"

# 1. 格式与接口检查
moon fmt --check
moon info; git diff --exit-code -- '*.mbti'

# 2. Wasm / JS 零警告全量回归
moon check -d
moon test --target wasm -d
moon test --target js -d

# 3. Native (MSVC) 零警告全量回归
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && moon test --target native -d'

# 4. OpenSSL 3.5.6 双向实时对拍 & CLI 演示
python harness/interop_openssl.py
moon run cmd/main
```
