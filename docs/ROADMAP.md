# MoonVOPRF 前瞻路线图（Roadmap: v0.4.0 → v1.0.0+）

本路线图仅规划尚未启动的未来演进里程碑。所有版本持续遵守核心模块零外部依赖（根 `moon.mod` 0 deps）、零重复密码原语、Sans-I/O 核心与异步网络适配层物理隔离，以及公开 `.mbti` ABI 语义化稳定性守则。

## `v0.4.0`：MoonBit 1.0 稳定版适配与异构实网互操作增强

- [ ] 跟进 MoonBit `1.0` 正式版编译器与标准库变更，在 Linux / Windows 双平台保持 Wasm / JS / Native 三端 `-d` 零警告，并引入双周滚动工具链定时巡检 CI；
- [ ] 在独立 CI 作业中接入外部参考实现（如 Go Cloudflare CIRCL 与 Rust `frost-ristretto255` / `frost-p256`）的实时双向 Wire 对拍，补充至现有纯 Python 独立预言机与 OpenSSL 互操作体系之外；
- [ ] 评估并扩展 RFC 9578 Privacy Pass Type `0x0002`（公开可验证令牌）及批量配额 / 元数据扩展接口；
- [ ] 为 `frost/` 扩展密钥主动刷新（Proactive Share Refresh）、动态重分片（Resharing）与批量签名聚合校验接口，并在独立异步示例中演示多节点 WebSocket/HTTP 门限签名协调；
- [ ] 下次发布时同步 `examples/consumer/moon.mod` 与 `examples/async_auth_server/moon.mod` 的 `moonvoprf` pin，并核对已发布包内嵌的 `examples/` 快照与仓库 HEAD 一致（已发布的 `0.3.0` 包内嵌 `examples/consumer/moon.mod` 仍记录 `0.2.0` pin，属发布时快照；当前工具链的 `moon.mod` 解析器不接受 `include` / `exclude` 键，无法从发布包中排除 `examples/`）。

## `v0.5.0`：`#valtype` / `v128` SIMD 热点加速与形式化验证探索

- [ ] 评估以 MoonBit 1.0 `#valtype` 值类型优化 `crypto/ristretto255`、`crypto/p256` 与 `crypto/x25519` 域元素布局，减少高频曲线算术中的堆分配开销；
- [ ] 探索基于 `v128` SIMD 的 Argon2id / BLAKE2b / SHA-512 加速路径（保留纯标量参考实现，强制通过全未对齐长度 `0..257` 与十万次随机向量逐位差分门禁，严禁引入秘密相关查表或恒定时间回退）；
- [ ] 产出 `OPAQUE-3DH`、`VOPRF/POPRF` 与 `FROST` 在 Wasm / Wasm-GC / JS / Native 端的完整吞吐、延迟与 `.wasm` KB 级产物体积对比报告，接入 CI 基准回归监控；
- [ ] 审慎探索以 `moon prove` 形式化验证关键解码长度边界与状态机安全不变量（隔离验证确认不影响 `mooncakes.io` 消费与三端零警告后再合入）。

## `v1.0.0`：核心 ABI 冻结、WASI 0.2 组件化与 `core/async` 迁移

- [ ] 正式冻结全部核心包公开 `.mbti` ABI 与错误码语义，确保 `priv` 敏感状态字段永不外泄；
- [ ] 待 `moonbitlang/core/async` 转正后，将独立子模块 `examples/async_auth_server` 从外部 `moonbitlang/async` 平滑迁移至标准库 `moonbitlang/core/async` + `defer`/`errdefer` 结构化取消；
- [ ] 发布符合 WebAssembly Component Model（WIT / WASI 0.2）的跨语言隐私凭证与门限签名组件，支持 Rust / Python / Go / Node.js 零 FFI 宿主直调；
- [ ] 开放无状态只读线格式解析辅助面，支撑下游生态工具（如浏览器多协议抓包解剖工作台）通过 `moon add CoolrfulDARkness/moonvoprf` 零耦合集成；
- [ ] 整理面向独立第三方商业密码审计的规范映射与算法级恒定时间核验材料，发布 `v1.0.0` 稳定版。

## `v1.0.0+`：后量子与下一代多方隐私协议探索

- [ ] 持续跟踪 IETF CFRG 后量子盲签名、抗量子门限签名与混合 PAKE 标准化进展，以独立可选扩展包形式原型验证，不破坏核心协议栈的零外部依赖与精简体积。
