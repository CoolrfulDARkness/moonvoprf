# MoonVOPRF 开发路线图（Roadmap）

本路线图面向后续接续开发者与新 AI 工程会话，所有里程碑严格遵守核心包零外部依赖、零重复原语与 `.mbti` 语义化版本稳定性守则。

## 已完成基线：`v0.1.0`
- 统一零重复密码学底座：`crypto/{ct,sha2,kdf,ristretto255,p256,x25519}`（累计消除 32 个文件 / 9,613 LOC 重复实现）；
- 四大前沿 IETF 协议全栈：RFC 9497 VOPRF/OPRF/POPRF（16/16 官方向量）、RFC 9578 Privacy Pass Type `0x0001`、RFC 9807 OPAQUE-3DH（9/9 官方向量，直接复用 `voprf/`）、RFC 9591 FROST 门限签名 + Pedersen DKG + Feldman VSS + Identifiable Abort（Appendix E.3/E.4 向量）；
- 三端 176/176 `-d` 零警告测试、OpenSSL 3.5.6 7/7 双向互操作、GitHub Pages 四协议交互式 Web 实验室（28/28 冒烟通过）与双平台 CI。

## `v0.2.0`：外部消费端验证与真实 HTTP 演示
- [ ] 新增独立 `examples/consumer` 验证已发布的 `mooncakes.io` 包（`moon add CoolrfulDARkness/moonvoprf`）零报错跑通，并接入双周定时 CI；
- [ ] 在独立 `examples/auth_server/` 中提供真实 HTTP Privacy Pass & OPAQUE 端到端认证服务示例（浏览器客户端 Wasm/JS ↔ 服务端）。

## `v0.3.0`：外部参考实现跨语言 Wire 互操作
- [ ] 在 `harness/` 中新增对接 Cloudflare CIRCL（Go）或 Zcash `frost-ristretto255`（Rust）的实时跨语言双向交叉测试；
- [ ] 补齐 `OPAQUE` 与 `FROST` 在 JS/Wasm-GC/Native 三端的完整内存/延迟基准报告。

## `v0.4.0 → v1.0.0`：MoonBit 1.0 稳定版与 ABI 冻结
- [ ] 适配 MoonBit `1.0.0-rc1` / `1.0` 稳定版，三端 `-d` 零警告；
- [ ] 评估 `v128` SIMD 加速 Argon2id / BLAKE2b / SHA-512（保留标量参考实现与位级一致测试）；
- [ ] 冻结公开 `.mbti` ABI 并发布 `v1.0.0`。
