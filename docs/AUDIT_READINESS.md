# Audit Readiness Pack（独立第三方审计准备材料）

> **状态声明**：本仓库**尚未经过独立第三方商业密码审计**。本文件用于把仓库已有的可执行证据、威胁模型与复现命令集中成一份审计师可直接使用的入口，缩小“外部审计前缺少自证材料”的边界；它不替代独立审计结论，也不构成“已通过审计”的声明。

---

## 1. 审计范围与资产清单

- **代码范围**：18 个 MoonBit 包，根 `moon.mod` **0 外部依赖**，项目源码 **0 C/FFI 绑定**（Native 仅链接 MoonBit 工具链自带 runtime）。
- **协议与规范**：RFC 9497（OPRF/VOPRF/POPRF）、RFC 9578（Privacy Pass Type `0x0001` / `0x0002`）、RFC 9474（RSABSSA，A.3/A.4）、RFC 9807（OPAQUE-3DH）、RFC 9591（FROST + Pedersen DKG + Refresh/Resharing）、RFC 9380、RFC 9496、RFC 7748、RFC 9106、RFC 7914、FIPS 180-4、RFC 2104/5869/8018/7693。
- **重点资产**：私钥与秘密份额、RSA CRT 分量、OPRF/OPAQUE 盲化状态、FROST nonce 与签名份额、Privacy Pass nonce、DRBG 状态、线格式解析器与错误出口。
- **威胁模型**：见 [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) §4 与 [`CONSTANT_TIME.md`](CONSTANT_TIME.md) §5；部署侧控制见 [`DEPLOYMENT_HARDENING.md`](DEPLOYMENT_HARDENING.md)。

---

## 2. 证据矩阵（可直接复核）

| 证据类别 | 当前结果 | 复现入口 |
| :--- | :--- | :--- |
| 官方 IETF/FIPS 向量 | RFC 9497 24/24；RFC 9578 A.1 5/5 + A.2 5/5；RFC 9474 A.3/A.4；RFC 9807 9/9；RFC 9591 E.3/E.4；RFC 9380/9496/7748/9106/7914 | `moon test --target wasm -d` 等三端测试 |
| 三端回归 | **229/229 PASS**（Wasm / JS / Native MSVC，0 warning） | `moon test --target wasm -d`、`--target js -d`、`--target native -d` |
| 安全对抗测试 | 95+ 项 VOPRF / Privacy Pass / OPAQUE / FROST 对抗回归 | 各包 `*_test.mbt` |
| 模糊/畸形输入回归（`v0.6.1` 新增） | RSA：2,000 组随机 DER/PEM/SPKI、1,000 组随机签名/收尾输入、低接受率模数拒绝采样路径；Privacy Pass：1,500 组随机缓冲 × 6 个公开解码器（共 9,000 次调用） | `moon test -p crypto/rsa -d`、`moon test -p privacypass -d` |
| 恒定时间核查台账 | 25 项逐访问点核查（`crypto/ct`、曲线、RSA、KDF、MAC/Tag 校验） | [`CONSTANT_TIME.md`](CONSTANT_TIME.md) §1–§3 |
| RSA 私钥路径实际时序测量（`v0.6.1` 新增） | Native 3 轮 × 600 样本（低/高汉明重量两类 2048-bit 盲消息交错），`max |t| = 0.872`（阈值 4.0），均值差 ≤ 0.47% | `python scripts/rsa_timing_ttest.py --rounds 3 --samples 600`（见 §3 与 [`CONSTANT_TIME.md`](CONSTANT_TIME.md) §5-D） |
| 跨语言互操作 | OpenSSL 3.5.6 10/10；纯 Python RFC 预言机 11/11；Go CIRCL v1.6.1 20/20（CI）；Rust Zcash FROST v2.2.0 8/8（CI） | `python harness/interop_openssl.py`、`python harness/interop_rfc_suite.py`、CI |
| 构建与接口卫生 | `moon fmt --check`、`moon info` 无 `.mbti` 漂移、`moon check -d` 0 warning | CI `ci.yml` |
| 发布产物 | `cmd/main` Release `.wasm` **196,807 B**；`opaque/js_api` Release ESM **999,467 B** | `moon build cmd/main --target wasm --release` 等 |
| 供应链/归属 | 根 `moon.mod` 0 deps；`THIRD_PARTY_NOTICES.md` 记录 RFC 向量与互操作来源；`NOTICE` 逐字复现 `moonbitlang/core` NOTICE | `NOTICE`、`THIRD_PARTY_NOTICES.md`、CI |
| 漏洞披露流程 | `SECURITY.md`（私密报告、支持版本、范围与协调披露） | [`SECURITY.md`](../SECURITY.md) |

> 时序测量是**宿主/工具链相关**的初步回归控制，不是形式化证明，也未覆盖 Wasm/JS/ARM/macOS/共享物理核等场景；详见 §4。

---

## 3. 一键复现命令

```bash
# 工具链（记录实际版本）
moon version --all

# 格式、接口与零警告检查
moon fmt --check
moon info && git diff --exit-code -- '*.mbti'
moon check -d

# 三端全量测试
moon test --target wasm -d
moon test --target js -d
moon test --target native -d

# 新增模糊/畸形输入回归
moon test -p crypto/rsa --target native -d
moon test -p privacypass --target native -d

# RSA 私钥路径 Native 时序 t-test（需要已发布版本；本地开发可显式传 --version）
python scripts/rsa_timing_ttest.py --version 0.6.1 --rounds 3 --samples 600

# 跨语言互操作（需要 openssl / python3）
python harness/interop_openssl.py
python harness/interop_rfc_suite.py
```

> 说明：`scripts/rsa_timing_ttest.py` 会创建临时消费模块并依赖 `mooncakes.io` 上指定版本；发布前可用 `--version 0.6.0` 验证既有发布包。脚本默认 `--max-t 4.0`，超过阈值返回非零退出码。

---

## 4. 仍待外部完成的事项（诚实清单）

1. **独立人工代码审计**：需要外部密码学审计机构/审计师对实现、协议状态机与侧信道设计做独立评审；本仓库无法自证完成。
2. **形式化验证**：`moon prove` / 模型检查尚未覆盖关键长度边界与状态机不变量（见 [`ROADMAP.md`](ROADMAP.md)）。
3. **平台覆盖**：RSA 时序测量目前仅覆盖当前 Windows x86-64 Native MSVC 环境；Wasm/JS JIT、Linux/macOS、ARM 与共享物理核环境仍需单独测量与评估。
4. **硬件/部署侧**：HSM/KMS/隔离进程、密钥轮换与多节点 nonce 持久化由宿主负责；库内零 FFI 不提供这些能力。
5. **第三方渗透测试/供应链审计**：CI 依赖与 GitHub Actions 权限需由使用方按自身策略复核。

---

## 5. 已知残余边界

- 源码级算法恒定时间不免疫 JS JIT、Wasm VM、GC 搬移与 Flush+Reload/Spectre 等运行时/微架构侧信道；见 [`DEPLOYMENT_HARDENING.md`](DEPLOYMENT_HARDENING.md)。
- RFC 9474 §7.1 客户端 `rsabssa_blind` 的拒绝采样依赖客户端新鲜随机性（不涉及私钥）；库内保留标准拒绝循环，调用方可用 `rsabssa_blind_with_randomness` 自行提供均匀 blind。
- RFC 9106 Argon2id 后半程与 RFC 7914 scrypt `ROMix` 的数据相关内存寻址为规范强制设计。
- 独立第三方商业审计尚未完成。
