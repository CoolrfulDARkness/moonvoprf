# MoonVOPRF 安全审计与对抗加固报告（Security Audit Log）

> 审计范围：`CoolrfulDARkness/moonvoprf` 全协议栈（`crypto/*`、`voprf`、`privacypass`、`opaque`、`opaque/js_api`、`frost`）  
> 核心目标：逐项记录内部红队与对抗代码审计期间发现的真实 P0 / P1 安全隐患、根因分析、修复提交、回归测试与零重复架构收敛核验结果。

---

## 1. 安全审计发现与修复总览

| 编号 | 严重级 | 涉及模块与符号 | 问题根因 | 修复措施与提交 | 回归验证 |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **AUD-01** | **P0** | `voprf/protocol.mbt::derive_proof_r` | 确定性 DLEQ Nonce 若仅依赖 `H(seed \|\| sk)` 而未绑定当次求值的 `blinded_elements` 与 `info`，当上层调用方不慎复用 `seed` 对不同输入求值时，会导致 Chaum-Pedersen 相同 Nonce `r` 签出两组不同挑战 $(c_1, s_1), (c_2, s_2)$，攻击者可直接代数解出服务端长期私钥 $sk = (s_1 - s_2)(c_1 - c_2)^{-1} \bmod q$。 | 升级为 **Hedged DLEQ Nonce**（`HedgedProofRandom-` 域分隔，提交 `8face6d`）：按明确定长前缀依次哈希 `len4(seed) \|\| seed \|\| len2(sk) \|\| sk \|\| len2(info) \|\| info \|\| len2(n) \|\| {len2(b_i) \|\| b_i}`，同时拒绝空 `seed`（`InvalidInput`）。 | `voprf/adversarial_test.mbt`（同 seed 不同输入 / 不同 info 产生独立证明挑战与响应） |
| **AUD-02** | **P0** | `privacypass/privacypass.mbt` (`Issuer`, `NonceRegistry`, `Client`, `ClientRequestState`) & `crypto/p256/{field,curve}.mbt` (`Point`, `Scalar`, `Fe`, `U256`) | 上述核心类型字段此前缺少 `priv` 访问修饰符，外部包可直接读取 `Issuer.key_pair.sk`、篡改 `NonceRegistry.spent` 绕过双花检查，或绕过曲线/模数校验直接构造非法 `p256::Point` / 未规约 `Scalar`。 | 为 `Issuer`、`NonceRegistry`、`Client`、`ClientRequestState` 与 `p256::Point`/`Scalar` 全部内部字段加上 `priv`，将 `U256`、`Fe` 改为 `priv struct`（提交 `8face6d`），强制所有构造与访问经由受检方法完成。 | `privacypass/pkg.generated.mbti` 与 `crypto/p256/pkg.generated.mbti`（外部可见字段清零，仅暴露受检方法） |
| **AUD-03** | **P1** | `voprf/protocol.mbt` & `privacypass/privacypass.mbt` | RFC 9497 使用 `I2OSP(len, 2)` 编码批量大小及元素下标（上限 `65535`）。若未在入口拦截 `len > 65535`，超长批量不仅可能导致 16 位下标截断碰撞，还会触发无上限内存分配与 CPU DoS。 | 在 `derive_proof_r`、`voprf_blind_evaluate_with_r`、`voprf_finalize_batch`、`poprf_blind_evaluate_with_r`、`poprf_finalize_batch`、`Issuer::issue_batch`、`Client::finalize_batch` 全入口前置 `MAX_BATCH_SIZE = 65535` 强边界校验（提交 `8face6d`）。 | `voprf/adversarial_test.mbt` & `privacypass/privacypass_test.mbt` |
| **AUD-04** | **P1** | `crypto/ristretto255/scalar.mbt` (`Scalar::add`, `sc_mont_mul`) | 标量模加与 Montgomery 乘法在判定是否减去群阶 $\ell$ 时曾存在数据相关分支 `if carry != 0U \|\| borrow == 0U` 与 `if t[8] != 0UL \|\| borrow == 0U`，对秘密标量（盲化因子、私钥份额、Nonce）存在分支预测/时序侧信道风险。 | 替换为完全无分支位掩码表达式 `carry \| (1U - borrow)` 与 `(1U - @ct.ct_is_zero_u64(t[8]).to_uint()) \| (1U - borrow)` 并送入 `sc_ct_select`（提交 `8face6d`）。 | `crypto/ristretto255` 全量标量算术与 RFC 9497/9807/9591 向量回归 |
| **AUD-05** | **P1** | `privacypass/privacypass.mbt::Client::new` & `voprf/protocol.mbt::validate_public_key` | `Client::new` 此前仅校验 `issuer_pk.length() == suite.element_size()`，未立即验证公钥是否为合法的规范非单位元群元素，导致恶意或损坏的发行方公钥可延迟至 `finalize_token` 才被发现。 | 新增 `voprf::validate_public_key` 并在 `Client::new` 构造时强制执行严格规范解码与非单位元验证，立刻拒绝单位元、离线点与非规范编码（提交 `8face6d`）。 | `privacypass/privacypass_test.mbt`（零点、非规范 Ristretto255、离线 P-256 构造即拒） |
| **AUD-06** | **P1** | `crypto/ristretto255/field.mbt::raw_sub8`, `crypto/{p256,p384}/curve.mbt::encode_compressed`, `crypto/kdf/{argon2id,scrypt}.mbt` | 深度恒定时间红队审计检出三处细节缺陷：(1) `raw_sub8` 存在数据相关借位分支 `if ai >= bi`（被 `Scalar::sub` / `sc_mont_mul` 与 `Fe` 减法调用）；(2) `p256`/`p384` 压缩编码前缀字节使用 `if fp_sgn0(y_aff) == 1U` 条件分支；(3) `argon2id` 与 `scrypt` 内部工作缓冲（含口令派生状态与大内存矩阵）在函数返回前未显式 `zeroize`。 | `raw_sub8` 改写为 64-bit 无符号无分支借位传播 `borrow = (d >> 63) & 1UL`；`p256`/`p384` 压缩前缀改为 `@ct.ct_select_byte(fp_sgn0(y_aff), b'\x03', b'\x02')`；`argon2id`/`scrypt` 在输出拷贝后统一调用 `@ct.zeroize*` 清零全部中间缓冲（`v0.3.6`）。 | 全量 225/225 三端回归 + RFC 9496/9497/9578/9807/9591 向量 + OpenSSL 10/10 与纯 Python RFC 11/11 互操作验证 |

---

## 2. 跨协议纵深防御机制核查（OPAQUE & FROST & 底层原语）

除上述专门提交修复的 6 项高危/中危缺陷外，全栈在合入与重构审计中同时落实以下协议级安全防线：

1. **Privacy Pass Nonce 污染防护（`privacypass/privacypass.mbt::Issuer::verify_and_redeem`）**：
   - 严格先以 `@ct.ct_eq` 验证 `token_key_id`、`challenge_digest` 与重算的 VOPRF `authenticator`，**仅在全部认证通过后**才调用 `spent_nonces.mark_spent(token.nonce)`，防止攻击者携带随机伪造令牌预先抢注并销毁合法用户的未用 Nonce。
2. **OPAQUE-3DH 抗用户枚举与恒定时间 MAC（`opaque/ake.mbt`, `opaque/envelope.mbt`）**：
   - `generate_ke2_for_unknown_user` 由当次 `random_bytes` 派生 `masking_nonce`/`server_nonce`/`server_keyshare_seed`/`fake_masking_key`，搭配预置常量有效假公钥 `dummy_client_public_key` 与全零 `Envelope`（RFC 9807 §6.3.2.2），与已知用户 `generate_ke2` 执行**完全相同的 6 次椭圆曲线标量乘**并产出字节长度完全一致（Ristretto255/Curve25519 均 `320 B`、P-256 均 `259 B`）的 Fake `KE2`，未知用户与错口令在客户端均统一以 `InvalidEnvelopeTag` 终止；
   - `Envelope.auth_tag`、`KE2.server_mac`、`KE3.client_mac` 全部走恒定时间比对，1-bit 篡改即刻阻断。
3. **FROST 一次性 Nonce 强制清零与 DKG Split-View 防御（`frost/nonce.mbt`, `frost/dkg.mbt`, `frost/signing.mbt`）**：
   - `SigningNonces` 所有秘密字段均为 `priv`，首次 `sign()` 通过 `consume()` 立刻将 `hiding` / `binding` 覆写为 `scalar_zero` 并置位 `used = true`，任何二次复用尝试必返 `Err(NonceAlreadyUsed)`，杜绝 Schnorr Nonce 复用私钥泄漏；
   - DKG Round 2 结束立即清零本地多项式系数，Round 3 将全部 Round 1 承诺与 Schnorr PoK 纳入校验，阻断 Rogue-Key 与 Split-View 攻击；
   - 聚合阶段 `aggregate()` 执行 RFC 9591 §5.4 逐份额验证，精确定位所有作弊参与者 ID 并返回 `Err(CheaterDetected(ids))`。
4. **底层原语抗 DoS 与小阶点防护（`crypto/kdf`, `crypto/x25519`）**：
   - `argon2id_checked` 与 `scrypt_checked` 采用 64 位溢出检查拦截恶意 KSF 参数导致的内存溢出 DoS；
   - `crypto/x25519::x25519_checked` 恒定时间检查输出是否为全零，拒绝全部 12 类小阶点与非规范编码。

---

## 3. 零重复架构收敛审计（Commit `7342711`）

在多协议合并中，重复密码实现是安全补丁遗漏（"修了一处漏了两处"）的最大工程风险。提交 `7342711` 执行了彻底的单一真相源收敛：

- **累计删除 32 个重复源码与测试文件、净消减 9,613 LOC**（其中原 `moonopaque` 消除 15 文件 / 4,591 LOC，原 `moonfrost` 消除 17 文件 / 5,022 LOC）；
- **0 份重复 SHA-2**：`crypto/sha2` 唯一实现 SHA-256 / SHA-512 / RFC 9380 XMD，`crypto/kdf` 通过流式 `clone()` 直接复用；
- **0 份重复 Ristretto255 / P-256**：`voprf`、`opaque`、`frost` 三大协议 100% 共享 `crypto/ristretto255` 与 `crypto/p256`（上述 AUD-02、AUD-04 的加固自动惠及全部四个标准）；
- **0 份重复 OPRF**：`opaque` 直接委托 `voprf` 执行 RFC 9497 Mode `0x00` Base OPRF；
- **向后兼容零破坏**：根包 `moonvoprf`、`voprf`、`privacypass`、`crypto/sha2` 既有 `.mbti` 公共契约 0 破坏性变更。

---

## 3.1 v0.5.0 红队审计修复（2026-12-25）

- **P1-1 rogue resharing**：`reshare_part3` 绑定旧 `PublicKeyPackage`/旧门限/旧参与者集合，并强制派生群公钥等于旧群公钥；`reshare_part1` 深拷贝旧公钥包。
- **P2-1 可预测 DRBG 批量绕过**：`verify_signature_batch` / `aggregate_and_verify_batch` 改为接收 32 字节种子，权重由 `H2(domain || seed || transcript || index || counter)` 派生并绑定全部待验项。
- **P2-2/P2-3 私钥封装与 Debug 泄露**：`RsaPrivateKey`、`BlindRsaIssuer` 改为抽象类型；`BlindRsaClientState`、`ClientRequestState`、`BlindState`、`KeyPair`、`ServerSetup`、`RegistrationRecord`、`LoginResult`、`KeyPackage`、`RefreshRound2Package`、`ReshareRound2Package`、`DkgRound2Package`、`Token` 的 Debug 输出脱敏为 `<redacted>`。`KeyPair.sk`、`BlindState.blind/input`、`KeyPackage.signing_share` 与 Round 2 `secret_share` 在 `v0.5.0` 中仍为调用方持有的公开字段（仅 Debug 脱敏）；`v0.6.0` 已改为 `priv` 字段并提供显式访问器（见 §3.2）。
- **P2-4/P3-1 非字节对齐模数**：`rsabssa_verify` 在 `I2OSP` 前检查 `m < 2^emBits`；Privacy Pass 层强制精确 2048-bit 模数。
- **P2-5/P3-4 DER/PEM/SPKI 严格化**：`der_read_tlv` 使用 checked 长度边界；拒绝非最小长度、重复/未知参数、错误 `trailerField`、尾部数据、PEM 标签不匹配/非 4 倍数 base64/中间 padding。
- **P2-6 盐长**：Privacy Pass Type `0x0002` 仅接受 48 字节盐，拒绝 PSSZERO 令牌。
- **P2-7 跨类型 challenge**：Type `0x0001` 的 `Client::create_request` 与 `Issuer::verify_and_redeem` 显式校验 `challenge.token_type == 0x0001`。
- **第二轮红队复审（2026-12-27）**：`limbs_half_mod` 进位选择改为无分支掩码；`Token` 增加脱敏 `Debug`；`examples/consumer` 与 `examples/async_auth_server` pin 同步为 `@0.5.0`；`privacypass/rfc9578_a2_vectors_test.mbt` 原始控制字节改为转义；`THIRD_PARTY_NOTICES.md` 补充 RFC 9474 与 RFC 9578 A.2 归属；`examples/frost_coordinator` 通过 `moon fmt --check`；`docs/CONSTANT_TIME.md` 收窄清零声明并修正 `#valtype` 前瞻表述。
- **回归验证**：三端 **225/225 PASS**；RFC 9578 A.2 5/5、RFC 9474 A.3/A.4 10/10、FROST 54/54、OpenSSL 10/10、Python RFC 11/11、Web smoke 31/31、HTTP smoke 9/9、Native Async 3/3。

## 3.2 v0.6.0 安全加固（2026-12-28）

- **RFC 9474 §7.1 随机化 RSA blinding**：`rsa_private_op_blinded` 从调用方 `@kdf.Drbg` 采样与 `n` 互素的随机 `r`，计算 `(m·r^e)^d·r^-1 mod n`，并在返回前清零 `r`/`r^-1`/`r^e`/`m_blind`/`s_blind`；`rsabssa_blind_sign` 与 `BlindRsaIssuer::issue`/`issue_batch` 新增 `@kdf.Drbg` 参数；新增不同 DRBG 下盲签结果一致性的回归测试。
- **秘密字段封装**：`KeyPair.sk`、`BlindState.blind/input`、`KeyPackage.signing_share`、`DkgRound2Package.secret_share`、`RefreshRound2Package.secret_share`、`ReshareRound2Package.secret_share` 改为 `priv` 字段；新增 `secret_key()`/`blind()`/`input()`/`signing_share()`/`secret_share()` 访问器与 `BlindState::new`/`DkgRound2Package::new`/`RefreshRound2Package::new`/`ReshareRound2Package::new` 构造器。
- **基准重采**：23 项基准在 RC3 下重跑 3 轮，更新 `docs/CONSTANT_TIME.md` 与 README。
- **回归验证**：三端 **225/225 PASS**；RFC 9578 A.2 5/5、RFC 9474 A.3/A.4 10/10、FROST 54/54。

## 3.3 v0.6.1 审计准备与残余边界控制（2026-12-29）

- **模糊/畸形输入回归**：新增 `crypto/rsa/rsa_fuzz_test.mbt`（2,000 组随机 DER/PEM/SPKI、1,000 组随机签名/收尾输入、低接受率模数拒绝采样路径）与 `privacypass/pp_fuzz_test.mbt`（1,500 组随机缓冲 × 6 个公开解码器，共 9,000 次调用），全部要求类型化拒绝且不触发 panic/abort。
- **RSA 私钥路径实际时序测量**：新增 `scripts/rsa_timing_ttest.py`；Windows 11 x64 Native MSVC / RC3 上 3 轮 × 600 样本（低/高汉明重量盲消息交错）`max |t| = 0.872`，均值差 ≤ 0.47%，详见 `docs/CONSTANT_TIME.md` §5-D。
- **审计准备与部署控制文档**：新增 `SECURITY.md`、`docs/AUDIT_READINESS.md`、`docs/DEPLOYMENT_HARDENING.md`，把证据矩阵、复现命令、披露流程与 JIT/GC/微架构/HSM 控制清单集中化。
- **回归验证**：三端 **229/229 PASS**（Wasm / JS / Native，0 warning）；发布产物体积保持 `cmd/main` 196,807 B、`opaque/js_api` 999,467 B。

---

## 4. 残余风险边界、威胁模型与非目标（Threat Model & Non-Goals）

> 逐访问点 25 项完整恒定时间核查台账与 Wasm / Native MSVC 实测性能基线见 [`docs/CONSTANT_TIME.md`](CONSTANT_TIME.md)。

本库坚持诚实透明的安全工程边界声明：

1. **算法级恒定时间 vs. 运行时微架构侧信道与内存硬 KDF 规范边界**：
   - 源码层已实现无分支 `crypto/ct`、4-bit 固定窗口标量乘、完备无分支 P-256 / P-384 Jacobian 点加与 SEC1 前缀选择、无分支 Ristretto255 域/标量算术（含 `raw_sub8` 与 `Scalar::add`/`sc_mont_mul`）以及带防死代码消除 sink 的 `zeroize`（含 `argon2id`/`scrypt` 工作缓冲清零）。
   - **内存硬 KDF 规范限定说明（Argon2id / scrypt）**：RFC 9106 **Argon2id** 的后半程（第 1 轮后半段及后续轮次）与 RFC 7914 **scrypt** 的 `ROMix` 步骤均按**标准规范强制定义**以数据相关的块索引访问大内存矩阵（用于抵抗 ASIC/GPU 硬件暴力破解，而非隐藏缓存访问模式）；Argon2id 前半段严格执行数据无关寻址（Argon2i）以缓解同机缓存计时攻击，这是 RFC 9106 / RFC 7914 规范本身的预期行为。
   - **非目标 / 限制**：在 JavaScript V8/SpiderMonkey JIT、WebAssembly 运行时或带垃圾回收（GC）的托管堆环境中，底层引擎优化、JIT 去优化或 GC 对象搬移可能破坏严格的 CPU 周期级恒定时间或导致旧内存副本滞留堆中。对极端物理/同机共享缓存侧信道有硬性合规要求的高安全 HSM 场景，应在隔离进程或硬件安全模块内配合经形式化验证的汇编实现使用。可落地的缩小/控制措施（Native 优先、独立签名进程、HSM/KMS、关闭 core dump、CPU 隔离、部署硬件时序回归等）见 [`DEPLOYMENT_HARDENING.md`](DEPLOYMENT_HARDENING.md)。
2. **外部真随机源（CSPRNG）责任**：
   - 本库保持 **Zero-FFI、纯 MoonBit、跨 Wasm/JS/Native 零依赖**，因此不直接耦合宿主操作系统熵源 API。生产部署中，调用方**必须**使用宿主密码学安全随机源（浏览器 `crypto.getRandomValues`、Node.js `node:crypto.randomBytes`、OS `getrandom`/`BCryptGenRandom`）提供全部 `seed` / `random` / `nonce` 参数；切勿在生产环境中复用固定测试种子。
3. **分布式防双花持久化责任**：
   - `privacypass::NonceRegistry` 是用于教学、测试与单实例验证的内存参考实现；多副本生产网关必须将已核销的 32 字节 `nonce` 原子写入共享持久化存储（如 Redis `SET NX` / 数据库唯一约束）以防跨节点重放。
4. **独立第三方形式化审计状态**：
   - 本项目已通过全部官方 IETF 测试向量、OpenSSL 3.5.6（10/10）、纯 Python RFC 预言机（11/11）、Go Cloudflare CIRCL（20/20）、Rust Zcash FROST（8/8）实时双向对拍、95+ 项内部红队对抗回归测试、新增模糊/畸形输入回归与 RSA Native 时序测量（`max |t| = 0.872`），但**尚未经过外部独立第三方商业密码审计机构认证**。审计准备材料、复现命令与残余清单见 [`AUDIT_READINESS.md`](AUDIT_READINESS.md)，漏洞披露流程见 [`SECURITY.md`](../SECURITY.md)。在保护高价值生产资金前，请结合自身威胁模型完成独立代码评审。
