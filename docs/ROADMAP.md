# MoonVOPRF 未来路线图（Roadmap: v0.3.0 → v1.0.0+）

本路线图仅规划尚未启动的后续演进里程碑。所有版本持续遵守核心模块零外部依赖（`moon.mod` 零外链）、零重复密码原语与公开 `.mbti` 接口语义化稳定性守则。

## `v0.3.0`：跨语言参考实现实时 Wire 互操作与性能基准体系

- [ ] 在 `harness/` 中接入外部参考实现的双向 Wire 级实时对拍测试：
  - 对接 Cloudflare CIRCL（Go）验证 RFC 9497 VOPRF/OPRF/POPRF 与 RFC 9578 Privacy Pass 消息序列化与 DLEQ 证明互认；
  - 对接 Zcash `frost-ristretto255` / `frost-p256`（Rust）验证 RFC 9591 FROST 门限签名、Pedersen DKG 承诺与签名聚合互认；
  - 对接外部 RFC 9807 参考实现验证 OPAQUE-3DH `KE1`/`KE2`/`KE3` 与 `RegistrationRecord` 跨端互通。
- [ ] 补齐 `OPAQUE-3DH` 与 `FROST` 在 Wasm / JS / Native 三端的端到端吞吐、延迟与内存分配基准报告，并在 CI 中引入基准回归基线。

## `v0.4.0`：隐私凭证协议扩展与密码原语加速

- [ ] 评估并扩展 RFC 9578 Privacy Pass 公开可验证令牌（Type `0x0002`）及批量配额 / 元数据扩展能力；
- [ ] 探索基于 Wasm `v128` SIMD 的 Argon2id / BLAKE2b / SHA-512 加速路径（保留纯标量参考实现并通过逐位一致回归测试校验）；
- [ ] 为 `frost/` 扩展密钥主动刷新（Proactive Share Refresh）、参与者动态重分片（Resharing）与签名聚合批验证接口。

## `v1.0.0`：MoonBit 1.0 稳定版适配与公开 ABI 冻结

- [ ] 完整适配 MoonBit `1.0` 稳定版编译器与标准库变更，确保 Wasm / JS / Native 三端 `-d` 零警告；
- [ ] 冻结全部核心包的公开 `.mbti` ABI 与错误码语义，完善中英双语 API 文档与安全集成指南；
- [ ] 整理独立第三方密码学审计所需的规范映射与常量时间核验材料，发布 `v1.0.0` 稳定版。

## `v1.0.0+`：后量子与多方隐私协议探索

- [ ] 跟踪 IETF CFRG 后量子盲签名、抗量子门限签名与混合 PAKE 标准化进展，以可选扩展子包形式原型验证，不破坏核心协议栈的零外部依赖与精简体积。
