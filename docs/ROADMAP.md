# MoonVOPRF 前瞻路线图（Roadmap: v0.6.1 → v1.0.0+）

本路线图仅规划尚未启动的未来演进里程碑。所有版本持续遵守核心模块零外部依赖（根 `moon.mod` 0 deps）、零重复密码原语、Sans-I/O 核心与异步网络适配层物理隔离，以及公开 `.mbti` ABI 语义化稳定性守则。

## `v0.6.1`：审计准备、模糊回归与时序测量（2026-12-29）

- [x] 新增 RSA 模糊/畸形输入回归（2,000 组 DER/PEM/SPKI、1,000 组随机签名/收尾输入、低接受率拒绝采样路径）与 Privacy Pass 模糊解码回归（1,500 组随机缓冲 × 6 解码器），三端 229/229 PASS；
- [x] 新增 `scripts/rsa_timing_ttest.py`，在 Native 上完成 `rsabssa_blind_sign` 3 轮 × 600 样本 Welch t 测量（`max |t| = 0.872`）；
- [x] 新增 `SECURITY.md`、`docs/AUDIT_READINESS.md`、`docs/DEPLOYMENT_HARDENING.md`，并在 `CONSTANT_TIME.md` / `SECURITY_AUDIT.md` / `VERIFICATION_LOG.md` 同步实际数据与残余边界；
- [x] 发布 `0.6.1`（库源码与 0.6.0 相同；发布产物 196,807 B / 999,467 B 保持不变）。

## `v0.6.0`：RSA 随机化盲化、秘密字段封装与基准重采（2026-12-28）

- [x] 实现 RFC 9474 §7.1 随机化 RSA blinding（`rsa_private_op_blinded`），`rsabssa_blind_sign` / `BlindRsaIssuer::issue` / `issue_batch` 接收 `@kdf.Drbg`；
- [x] `KeyPair.sk`、`BlindState.blind/input`、`KeyPackage.signing_share`、Round 2 `secret_share` 改为 `priv` 字段并提供显式访问器/构造器；
- [x] 23 项基准在 RC3 下重跑 3 轮并更新 `docs/CONSTANT_TIME.md` 与 README；
- [x] 三端 225/225 PASS，发布 `0.6.0`。

## `v0.5.0`：MoonBit 1.0 稳定版适配、`#valtype` / `v128` SIMD 加速与扩展协议能力

- [x] 跟进 MoonBit `1.0` 正式版编译器与标准库变更，在 Linux / Windows 双平台保持 Wasm / JS / Native 三端 `-d` 零警告（已迁移至 `moon 0.1.20261218` / `moonc 1.0.0-rc3`）；
- [ ] 双周滚动工具链巡检 CI（待后续补充）；
- [ ] 评估以 MoonBit 1.0 `#valtype` 值类型优化 `crypto/ristretto255`、`crypto/p256`、`crypto/p384` 与 `crypto/x25519` 域元素布局，减少高频曲线算术中的堆分配开销；
- [x] 探索基于 `v128` SIMD 的 Argon2id / BLAKE2b / SHA-512 加速路径（已用 2-lane `i64x2` 原型实测：Wasm 下 BLAKE2b `66.82 µs → 94.60 µs`、Argon2id `2.97 ms → 3.37 ms`，Native 下回退更明显；`#valtype` 不支持可变状态字段。结论：保留纯标量参考实现，不合入 SIMD 路径，详见 `docs/VERIFICATION_LOG.md` §5）；
- [x] 评估并扩展 RFC 9578 Privacy Pass Type `0x0002`（公开可验证令牌）：已实现 Blind RSA (2048-bit) 签发/核销/批量接口，逐字节通过 RFC 9578 Appendix A.2 全部 5 组官方向量；
- [x] 为 `frost/` 扩展密钥主动刷新（Proactive Share Refresh）、动态重分片（Resharing）与批量签名聚合校验接口，并在独立示例 `examples/frost_coordinator` 中演示多节点门限签名协调（传输无关消息路由，可替换为 HTTP/WebSocket）；
- [ ] 审慎探索以 `moon prove` 形式化验证关键解码长度边界与状态机安全不变量（隔离验证确认不影响 `mooncakes.io` 消费与三端零警告后再合入）。

## `v1.0.0`：核心 ABI 冻结、WASI 0.2 组件化与 `core/async` 迁移

- [ ] 正式冻结全部核心包公开 `.mbti` ABI 与错误码语义，确保 `priv` 敏感状态字段永不外泄；
- [ ] 待 `moonbitlang/core/async` 转正后，将独立子模块 `examples/async_auth_server` 从外部 `moonbitlang/async` 平滑迁移至标准库 `moonbitlang/core/async` + `defer`/`errdefer` 结构化取消；
- [ ] 发布符合 WebAssembly Component Model（WIT / WASI 0.2）的跨语言隐私凭证与门限签名组件，支持 Rust / Python / Go / Node.js 零 FFI 宿主直调；
- [ ] 开放无状态只读线格式解析辅助面，支撑下游生态工具（如浏览器多协议抓包解剖工作台）通过 `moon add CoolrfulDARkness/moonvoprf` 零耦合集成；
- [x] 整理面向独立第三方商业密码审计的规范映射与算法级恒定时间核验材料（`SECURITY.md`、`docs/AUDIT_READINESS.md`、`docs/DEPLOYMENT_HARDENING.md`、`scripts/rsa_timing_ttest.py`；`v0.6.1` 已提供入口），发布 `v1.0.0` 稳定版前仍需外部独立审计与形式化验证。

## `v1.0.0+`：后量子与下一代多方隐私协议探索

- [ ] 持续跟踪 IETF CFRG 后量子盲签名、抗量子门限签名与混合 PAKE 标准化进展，以独立可选扩展包形式原型验证，不破坏核心协议栈的零外部依赖与精简体积。
