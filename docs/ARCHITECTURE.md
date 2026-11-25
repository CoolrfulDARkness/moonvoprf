# MoonVOPRF 架构设计与侧信道防御规范

> 模块名：`CoolrfulDARkness/moonvoprf`  
> 目标标准：IETF **RFC 9497**（OPRF / VOPRF / POPRF）、**RFC 9380**（Hashing to Elliptic Curves）、**RFC 9496**（Ristretto255）、**RFC 9578**（Privacy Pass Issuance Protocol Type `0x0001`）、FIPS 180-4（SHA-256 / SHA-512）  
> 核心定位：**纯 MoonBit、零外部依赖、零 FFI、恒定时间、跨端一致**的盲可验证伪随机函数与匿名令牌协议栈，同一套代码零修改编译运行于 `wasm` / `js` / `native` 三端。

---

## 1. 分层架构与包依赖拓扑

`moonvoprf` 采用严格单向无环（DAG）分层架构：底层密码原语与素数阶群完全独立、零操作系统 I/O 与 FFI 依赖；协议层通过统一的 `GroupElem` / `GroupScalar` 素数阶群抽象复用同一套 RFC 9497 DLEQ 与三模式状态逻辑；应用层提供 RFC 9578 Privacy Pass 匿名配额签发与核销引擎。

```mermaid
flowchart TD
    subgraph App["应用 / 演示 / 验证与基准层"]
        ROOT["moonvoprf (root facade)"]
        CMD["cmd/main (5-Stage CLI Demo)"]
        BENCH["bench (14-Case moon bench)"]
        HARNESS["harness (OpenSSL 3.5.6 Interop)"]
    end

    subgraph Token["匿名令牌应用层"]
        PP["privacypass\nRFC 9578 Type 0x0001\nIssuer / Client / NonceRegistry"]
    end

    subgraph Proto["RFC 9497 核心协议层"]
        VOPRF["voprf\nMode 0x00 OPRF / 0x01 VOPRF / 0x02 POPRF\n单条与批量 DLEQ 零知识证明"]
    end

    subgraph Groups["素数阶群与 Hash-to-Curve 层 (Zero-FFI)"]
        R255["crypto/ristretto255\nRFC 9496 编解码 / Elligator-2 / 4-bit 固定窗口"]
        P256["crypto/p256\nCIOS Montgomery / SEC1 压缩 / RFC 9380 SSWU"]
        SHA2["crypto/sha2\nSHA-256 / SHA-512 / RFC 9380 expand_message_xmd"]
        CT["crypto/ct\n无分支恒定时间比较 / 选择 / 清零"]
    end

    ROOT --> VOPRF
    ROOT --> PP
    ROOT --> R255
    ROOT --> P256
    CMD --> ROOT
    CMD --> PP
    CMD --> VOPRF

    BENCH --> SHA2
    BENCH --> R255
    BENCH --> P256
    BENCH --> VOPRF

    HARNESS --> SHA2
    HARNESS --> P256

    PP --> VOPRF
    PP --> SHA2
    PP --> CT

    VOPRF --> R255
    VOPRF --> P256
    VOPRF --> SHA2
    VOPRF --> CT

    R255 --> SHA2
    R255 --> CT
    P256 --> SHA2
    P256 --> CT
```

### 1.1 包职责与 `.mbti` 公共接口边界

全仓子包均通过 `moon info` 生成 `pkg.generated.mbti` 固化对外 API 契约，并在 CI 中由 `git diff --exit-code -- '*.mbti'` 守卫接口零漂移：

| 包路径 | 内部依赖 | 核心公开类型与函数（核对自各包 `pkg.generated.mbti`） | 封装边界 |
| :--- | :--- | :--- | :--- |
| `crypto/ct` | 无 | `ct_eq`、`ct_eq_view`、`ct_is_zero_u32`、`ct_is_zero_u64`、`ct_eq_u32`、`ct_select_u32`、`ct_select_u64`、`ct_select_byte`、`zeroize` | 零依赖，为全库提供 32/64-bit 及字节级无分支恒定时间原语 |
| `crypto/sha2` | 无 | `Sha256`、`Sha512`、`sha256`/`sha256_parts`、`sha512`/`sha512_parts`、`expand_message_xmd_sha256`、`expand_message_xmd_sha512`、`XmdError` | 流式 `clone()` 支撑不破坏状态的摘要快照；XMD 严格校验输出长度与 DST 超长折叠 |
| `crypto/ristretto255` | `crypto/ct`, `crypto/sha2` | `Point`（`identity`/`generator`/`is_identity`/`equals`/`add`/`sub`/`neg`/`mul`/`mul_base`/`encode`/`decode`/`from_uniform_bytes`/`hash_to_group`）、`Scalar`（`zero`/`one`/`is_zero`/`add`/`sub`/`mul`/`neg`/`invert`/`from_bytes_canonical`/`from_bytes_mod_order_wide`/`hash_to_scalar`/`to_bytes`）、`RistrettoError` | `Point` 与 `Scalar` 内部扩展扭曲爱德华坐标与标量字完全私有（`// private fields`），所有外部构造入口强制规范解码 |
| `crypto/p256` | `crypto/ct`, `crypto/sha2` | `Point`（`identity`/`generator`/`is_identity`/`equals`/`add`/`sub`/`neg`/`mul`/`mul_base`/`encode_compressed`/`decode_compressed`/`hash_to_group`）、`Scalar`（`zero`/`one`/`is_zero`/`add`/`sub`/`mul`/`neg`/`invert`/`from_bytes_canonical`/`from_bytes_mod_order_wide`/`hash_to_scalar`/`to_bytes`）、`P256Error` | `Point`（`x`/`y`/`z`）与 `Scalar`（`v`）内部字段均以 `priv` 严格封装；严格只接受 33B SEC1 压缩点并拒绝无穷远点与非曲线点 |
| `voprf` | `crypto/ct`, `crypto/sha2`, `crypto/ristretto255`, `crypto/p256` | `CipherSuite`（`Ristretto255Sha512`/`P256Sha256`）、`Mode`（`Oprf`/`Voprf`/`Poprf`）、`VoprfError`、`KeyPair`、`BlindState`、`Proof`（`to_bytes`/`from_bytes`）、`derive_key_pair`/`derive_key_pair_for_mode`/`public_key_from_sk`/`validate_public_key`、`oprf_*`、`voprf_*`（单条与批量）、`poprf_*`（单条与批量） | 内部通过私有 `GroupElem`/`GroupScalar` 统一双套件派发；`deserialize_element` 强制拒绝群单位元与非规范编码，批量入口前置 `<= 65535` 校验 |
| `privacypass` | `voprf`, `crypto/sha2`, `crypto/ct` | `TOKEN_TYPE_VOPRF`、`PrivacyPassError`、`TokenChallenge`、`TokenRequest`、`TokenResponse`、`Token`、`Issuer`（`new`/`from_seed`/`issue`/`issue_batch`/`verify_and_redeem`）、`Client`（`new`/`create_request`/`finalize_token`/`finalize_batch`）、`ClientRequestState`、`NonceRegistry`（`new`/`is_spent`/`mark_spent`/`count`） | `Issuer`（`priv key_pair`/`key_id`）、`NonceRegistry`（`priv spent`）与 `Client` 内部字段全部 `priv` 封装，阻断外部直读 `sk` 或 `.clear()` 绕过防双花；`Client::new` 强制 `validate_public_key` |
| `moonvoprf`（根门面） | `voprf`, `privacypass`, `crypto/*` | 顶层便捷入口函数（`derive_key_pair`/`derive_key_pair_for_mode`/`public_key_from_sk`、`oprf_*`/`voprf_*`/`poprf_*`、`hash_to_group_ristretto255`、`hash_to_curve_p256`、`new_issuer`、`new_client`、`new_nonce_registry`） | 面向 `mooncakes.io` 用户的低门槛统一导入面 |

---

## 2. IETF 标准逐条款覆盖矩阵

### 2.1 已实现规范条款明细

| 标准与条款 | 规范特性 | 本项目实现位置 | 关键规范约束 |
| :--- | :--- | :--- | :--- |
| **RFC 9380 §5.3.1** | `expand_message_xmd`（SHA-256 / SHA-512） | `crypto/sha2/xmd.mbt` | 完整实现 `Z_pad`、`l_i_b_str`、`DST_prime`（含 `len(DST) > 255` 时自动折叠 `H("H2C-OVERSIZE-DST-" \|\| DST)`）、迭代 XOR 扩展及 `len_in_bytes > 255 * Nh` / `> 65535` 拒绝 |
| **RFC 9380 §6.6.2 & §8.2** | `P256_XMD:SHA-256_SSWU_RO_` | `crypto/p256/curve.mbt` | 扩展 96 字节均匀输出切分两段 48B 模 $p$ 映射为 $(u_0, u_1)$，经 Simplified SWU（$Z = -10$）映射到曲线并输出 $Q_0 + Q_1$ |
| **RFC 9496 §4.3.1 / §4.3.2** | Ristretto255 严格规范解码与编码 | `crypto/ristretto255/ristretto255.mbt` | 解码严格拒绝长度 $\ne 32$、非规范域元素（$\ge p$）、负（奇）数、非二次剩余、$t < 0$ 及 $y = 0$；编码恒定时间输出唯一 32B 规范表示 |
| **RFC 9496 §4.3.4** | Elligator-2 `from_uniform_bytes` | `crypto/ristretto255/ristretto255.mbt` | 64 字节均匀输入拆分两段 32B 执行 `MAP(b[0..32]) + MAP(b[32..64])`，支撑 `ristretto255-SHA512` `HashToGroup` |
| **RFC 9497 §3.1 & §4.1 / §4.3** | 双密码套件与域分离上下文 | `voprf/types.mbt` | 精确构造 `"OPRFV1-" \|\| I2OSP(mode, 1) \|\| "-" \|\| identifier`，覆盖 `ristretto255-SHA512`（`Ne=32, Ns=32, Nh=64`）与 `P256-SHA256`（`Ne=33, Ns=32, Nh=32`） |
| **RFC 9497 §3.2.1** | `DeriveKeyPair(seed, info)` | `voprf/protocol.mbt`, `voprf/types.mbt` | 域分离 `DeriveKeyPair` DST，`counter = 0..255` 迭代直至生成非零规范标量，耗尽则抛 `DeriveKeyPairError` |
| **RFC 9497 §2.2.1 / §2.2.2** | 单条与批量 DLEQ 零知识证明 | `voprf/dleq.mbt` | 完整实现 `ComputeCompositesFast`（服务端）、`ComputeComposites`（客户端）、`GenerateProof` 与 `VerifyProof`；单条与批量统一生成 64B 紧凑证明 `(c, s)` |
| **RFC 9497 §3.3.1** | Base OPRF（Mode `0x00`） | `voprf/protocol.mbt` | `oprf_blind` / `oprf_blind_with_scalar`、`oprf_blind_evaluate`、`oprf_finalize`、`oprf_full_evaluate` |
| **RFC 9497 §3.3.2** | Verifiable OPRF（Mode `0x01`） | `voprf/protocol.mbt` | `voprf_blind`、单条与批量 `voprf_blind_evaluate`（含 `with_r` 确定性测试入口）、`voprf_finalize` / `voprf_finalize_batch`、`voprf_full_evaluate` |
| **RFC 9497 §3.3.3** | Partially Oblivious PRF（Mode `0x02`） | `voprf/protocol.mbt` | 绑定公开元数据 `info`，派生 `m = HashToScalar(framedInfo)` 与 `t = sk + m`，严格防护 `t == 0`（`InverseError`）与 `tweakedKey == Identity`，按规范交换 DLEQ 基点顺序完成单条与批量证明验证 |
| **RFC 9578 §5** | Privacy Pass 私密可验证匿名令牌（Privately Verifiable, Type `0x0001`） | `privacypass/` | 基于 VOPRF 实现客户端盲令牌请求、Issuer 盲签发与 DLEQ 验证、令牌核销及 `NonceRegistry` 一次性防双花重放机制 |

### 2.2 明确不在本期范围内的非目标边界（Scope Boundaries）

为保证核心库精炼、零外部依赖且在 Wasm/JS/Native 三端行为 100% 一致，以下扩展项**明确不在本期范围内**：

1. **其余 3 个 RFC 9497 可选密码套件**：`decaf448-SHAKE256`、`P384-SHA384`、`P521-SHA512` 未纳入首期；首期聚焦现网与 RFC 9578 Privacy Pass / OPAQUE 最广泛部署的 `ristretto255-SHA512` 与 `P256-SHA256`。
2. **HTTP / TLS 传输层头部解析与网络绑定**：不实现 `WWW-Authenticate: PrivateToken` / `Authorization: PrivateToken` HTTP 头部编解码或网络 Socket 客户端/服务端，上层 Web/Edge 服务可零成本包裹本库纯字节接口。
3. **操作系统 CSPRNG 直接 FFI 调用**：盲化标量 `blind`、DLEQ 随机数 `r` 与密钥种子 `seed` 均采用显式参数注入（确保三端确定性测试与零 FFI）；生产环境调用方须传入来自 OS CSPRNG（如 `getrandom`/`BCryptGenRandom`/`crypto.getRandomValues`）的足额随机熵。

---

## 3. 恒定时间与侧信道防御设计

### 3.1 无分支底层原语（`crypto/ct/ct.mbt`）

全库禁止对密钥标量、域元素符号、DLEQ 挑战值等敏感数据使用短路 `==` 或秘密相关 `if` 分支，统一通过 `crypto/ct` 执行位运算无分支操作：
- `ct_is_zero_u32` / `ct_is_zero_u64` / `ct_eq_u32`：纯位掩码计算规范 `0`/`1` 布尔值；
- `ct_select_u32` / `ct_select_u64` / `ct_select_byte`：通过全 1 / 全 0 掩码实现恒定时间条件选择；
- `ct_eq` / `ct_eq_view`：全长度累积 XOR 比较，无早退短路；
- `zeroize`：显式清零敏感临时字节数组。

### 3.2 Ristretto255 恒定时间群与规范编解码（`crypto/ristretto255`）

- **4-bit 固定窗口标量乘（`ristretto255.mbt` `Point::mul`）**：预计算 16 项点表 `table[0..15]`，主循环固定执行 64 轮 4-bit nibble 处理；每轮无条件执行 4 次倍点，随后**全量线性扫描 16 个表项**，以 `@ct.ct_eq_u32` + `point_ct_select` 恒定时间选出目标倍点并执行完备扩展扭曲爱德华点加，彻底杜绝标量比特/查表索引泄露到分支与缓存侧信道。
- **恒定时间编解码与 Elligator-2**：`Point::encode`、`Point::decode` 与 `elligator_map` 全部基于恒定时间 `fe_sqrt_ratio_m1`、`fe_is_negative_ct`、`fe_is_zero_ct` 与 `fe_ct_select` 实现，不引入秘密相关的条件分支；且 `Point::decode` 强制拒绝一切非规范编码，消除 Ed25519 余因子（cofactor-8）与延展性攻击面。

### 3.3 NIST P-256 CIOS Montgomery 与恒定时间 Simplified SWU（`crypto/p256`）

- **CIOS Montgomery 有限域与标量域算术（`crypto/p256/field.mbt`）**：使用 8×32-bit 小端 limbs 实现定长循环的 CIOS Montgomery 乘法、无分支条件加减约简，以及基于费马小定理（`p - 2`）的恒定时间模逆 `fp_inv`（对 0 输入自然返回 0，精确满足 RFC 9380 `inv0` 语义）。
- **完备无分支 Jacobian 点加与 4-bit 固定窗口标量乘（`crypto/p256/curve.mbt`）**：`Point::add` 同时计算普通点加与倍点并通过 `point_ct_select` 在恒定时间内处理 $P = Q$、$P = \mathcal{O}$、$Q = \mathcal{O}$ 及 $P = -Q$ 边界；`Point::mul` 同样采用 4-bit 固定窗口 + 全 16 项线性扫描 `point_ct_select`，实现与 Ristretto255 同等级别的抗计时与抗缓存侧信道保障。
- **恒定时间 Simplified SWU（`map_to_curve_sswu`）**：全路径无秘密分支——用 `fp_inv`（`inv0`）+ `fp_is_zero` + `fp_ct_select` 处理除零特例 $Z^2 u^4 + Z u^2 = 0$；同时计算 $g(x_1)$ 与 $g(x_2)$ 平方根并用 `fp_ct_select` 选择合法曲线点；最后以 `fp_sgn0(u) ^ fp_sgn0(y_raw)` 驱动 `fp_ct_select` 恒定时间对齐 $y$ 符号。

### 3.4 协议层输入校验、Hedged Nonce 与 DLEQ 恒定时间验证（`voprf/`）

- **严格拒绝单位元与非规范输入**：`voprf/types.mbt` 的 `deserialize_element` 在底层群解码通过后额外显式拒绝群单位元（`is_identity() == true`）；`deserialize_nonzero_scalar` 强制拒绝零标量与 $\ge \ell / n$ 的非规范标量；`Proof::from_bytes` 强制校验 `c` 与 `s` 均为合法规范标量；批量入口前置校验长度 `1..=65535` 防止 RFC 9497 `I2OSP(i, 2)` 溢出与 CPU DoS。
- **Hedged DLEQ Nonce 防私钥恢复（`voprf/protocol.mbt`）**：`derive_proof_r` 除 `seed` 与 `sk` 外，将全部 `blinded_elements`（逐项带长度前缀）与 POPRF `info` 一并域分离哈希派生随机数 `r`，并显式拒绝空 `seed`，确保即使调用方误复用同一 `seed` 也不会在两次不同求值中产生相同 `r`，彻底消除 Chaum-Pedersen 证明 $k = (s_1 - s_2)/(c_2 - c_1)$ 私钥恢复风险。
- **DLEQ 恒定时间比对（`voprf/dleq.mbt`）**：`verify_proof` 统一校验单条与批量复合承诺，最终使用 `@ct.ct_eq(serialize_scalar(expected_c), serialize_scalar(c))` 进行恒定时间挑战值比对，并对外捕获一切解析异常统一返回 `false` / `InvalidProof`。
- **POPRF 零逆元防护**：当公开 `info` 映射出的 `m` 恰好满足 `sk + m == 0` 时，立即通过 `InverseError` / `InvalidElement` Fail-Closed 中止，杜绝除零与弱密钥退化。
