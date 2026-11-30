# Contributing to MoonVOPRF

感谢你参与 `CoolrfulDARkness/moonvoprf` 的持续演进！为保证零重复架构与密码学安全红线不回退，请遵循以下规范：

## 1. 冷启动必读顺序
1. `AGENTS.md`（块风格 `///|` 与工具链规范）
2. `moon.mod` 与各包 `pkg.generated.mbti`（冻结的公开 ABI）
3. `docs/ARCHITECTURE.md`（零重复分层依赖 DAG）
4. `docs/SECURITY_AUDIT.md`（历史 P0/P1 安全禁区）
5. `docs/ROADMAP.md` 与 GitHub Open Issues

## 2. 不可妥协的架构与安全红线
- 严禁在 `opaque/`、`frost/`、`privacypass/` 中重新复制 SHA-2、Ristretto255、P-256 或 OPRF 实现；所有协议层必须复用 `crypto/*` 与 `voprf/`；
- 严禁放宽 DLEQ Hedged Nonce 绑定、批量请求 `len <= 65535` 上限、`Issuer`/`NonceRegistry`/`Client` 的 `priv` 封装、FROST 单次 Nonce 防复用与 §5.4 Identifiable Abort；
- 核心包永久保持零 FFI、零 `unsafe`、零外部依赖，任何 HTTP/Socket 服务示例必须置于 `examples/`。

## 3. 提交 PR 前必跑门禁（全部 0 警告通过）
```bash
moon fmt --check
moon info && git diff --exit-code -- '*.mbti'   # 若有意增量导出请在 PR 说明
moon check -d
moon test --target wasm -d
moon test --target js -d
moon test --target native -d
python harness/interop_openssl.py
moon build opaque/js_api --target js --release && node examples/web-demo/smoke.mjs
```

> `python harness/interop_openssl.py` 默认不产生脏工作树：实时向量写入未跟踪的 `harness/openssl_vectors_live_test.mbt` 并在全部通过后删除（失败时保留作证据）。需要刷新 `harness/openssl_vectors_generated_test.mbt` 这一冻结快照时，显式传入 `--update-snapshot`，并在 PR 中说明。
