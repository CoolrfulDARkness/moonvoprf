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
| **Layer 3：安全对抗与 Privacy Pass 防双花** | `voprf/adversarial_test.mbt`、`privacypass/` | **22 项独立 VOPRF 对抗测试**（非规范 Ristretto255 点、非法 P-256 压缩/未压缩/离线点、单位元拒绝、零/越界标量拒绝、`sk == 0` 拒绝、VOPRF/POPRF DLEQ `c`/`s` 单比特翻转、批量单元素篡改、POPRF `info` 替换、错误 `pk` 与 `(sk, pk)` 错配、跨 Mode/Suite 混用、空批量、长度不匹配、POPRF `sk + m == 0` `InverseError` 防护、盲化不可链接性与 `Finalize == FullEvaluate` 恒等性）+ Privacy Pass 单次/批量签发核销、双花重放阻断、伪造证明与篡改 Token/跨上下文挪用拦截 |
| **Layer 4：三端零警告回归与 CI 门禁** | `.github/workflows/ci.yml`（Linux + Windows MSVC） | 自动强制执行 `moon fmt --check`、`moon info && git diff --exit-code -- '*.mbti'`、`moon check -d`、`moon test --target wasm/js/native -d`（0 警告）及 `harness/interop_openssl.py` 跨语言对拍 |
| **Layer 5：14 项跨后端性能基准** | `bench/bench_wbtest.mbt` | 覆盖 SHA-256/512 (1KB)、RFC 9380 XMD (96B)、Ristretto255 `hash_to_group`/`mul`、P-256 SSWU `hash_to_curve`/`mul`、双套件全部 3 模式完整端到端流程以及 Ristretto255 VOPRF Batch-4 批量求值+证明验证 |

---

## 2. 真实工程核验与防错实录

以下 4 条记录均为本项目开发、向量对拍与三端构建过程中的真实工程事件：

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

---

## 3. 可复现验证命令清单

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
