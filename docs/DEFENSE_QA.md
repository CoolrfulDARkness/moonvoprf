# MoonVOPRF 评审答辩白板速查表（Judge Defense Q&A）

> 面向密码学与系统安全评审的 5 个最高频硬核追问，附代码精确锚点与关键公式，便于 60 秒内精准作答。

---

## Q1：VOPRF 批量 DLEQ 证明的健全性（Soundness）如何保证？为什么 `derive_proof_r` 必须用 Hedged Nonce？

**核心原理**：
1. **批量压缩健全性（RFC 9497 §2.2，`voprf/dleq.mbt`）**：
   - 直接对 $m$ 对 $(C_i, D_i)$ 逐个做 Chaum-Pedersen 证明开销为 $O(m)$ 证明体积；RFC 9497 先用 `compute_seed` 将服务端公钥 $B_m$ 绑定，再对每项派生伪随机权重 $d_i = \text{HashToScalar}(\text{seed} \parallel i \parallel C_i \parallel D_i \parallel \text{"Composite"})$，构造线性组合 $M = \sum d_i C_i$、$Z = \sum d_i D_i$，从而将批量等价性归约到单一常量体积（Ristretto255 / P-256 为 `64 B`，P-384 为 `96 B`）的 DLEQ 证明 $(c, s)$：由于证明方计算 $s = r - c \cdot k \pmod q$，验证方校验 $c \stackrel{?}{=} H(B_m \parallel M \parallel Z \parallel t_2 \parallel t_3 \parallel \text{"Challenge"})$，其中 $t_2 = s G + c B_m$、$t_3 = s M + c Z$。
   - 若任意单个 $D_j \ne k C_j$，由于 $d_j$ 在确定 $(C_j, D_j)$ 后由随机预言机生成，攻击者使 $\sum d_i (D_i - k C_i) = \mathcal{O}$ 的概率仅为 $1/q \approx 2^{-252}$。
2. **Hedged Nonce 防止私钥恢复（`voprf/protocol.mbt::derive_proof_r`）**：
   - DLEQ 响应方程为 $s = r - c \cdot k \pmod q$。若服务端两次对不同盲化元素（或不同 POPRF `info`）意外复用同一 `seed`，而旧式派生只算 $r = H(\text{seed} \parallel k)$，则两次证明共享同一 $r$ 但拥有不同挑战 $c_1 \ne c_2$，攻击者只需一步即可反解服务端长期私钥：$k = (s_1 - s_2)(c_2 - c_1)^{-1} \bmod q$。
   - 我们在审计 `8face6d` 中将 `derive_proof_r` 升级为 `HedgedProofRandom-`，用显式长度前缀绑定 `seed`、`sk`、`info` 以及当次批量全部 `blinded_elements`，即使上层误复用 `seed`，只要输入或 `info` 不同，生成的 $r$ 在密码学上完全独立。

---

## Q2：为什么底层不直接用 Ed25519，而是专门实现 RFC 9496 Ristretto255？Elligator-2 在其中起什么作用？

**核心原理（`crypto/ristretto255/ristretto255.mbt`）**：
1. **消除 Cofactor $h = 8$ 带来的协议灾难**：
   - Curve25519 / Ed25519 群阶为 $8 \ell$，存在 8 阶小阶子群。VOPRF、OPAQUE、FROST 的安全证明全部假设底层是**素数阶群（Prime-Order Group）**。若直接用 Ed25519，攻击者可向 VOPRF 服务端注入小阶点触发密钥位泄漏，或在 FROST / DLEQ 中构造不同编码表示同一商群元素导致延展性（Malleability）与重放绕过。
   - **Ristretto255** 通过在 Edwards 曲线与 Jacobi 四次曲线之间构造 4-to-1 商群映射，把每个等价类唯一规范化为 32 字节编码；反序列化严格校验高比特、域边界、平方根存在性与非负性，保证解码出的任何合法字节串都严格落在唯一素数阶群 $\mathcal{G}$ 中，无任何小阶分量。
2. **双分支 Elligator-2（`from_uniform_bytes`）实现不可区分的 `hash_to_group`**：
   - VOPRF 与 OPAQUE 必须将口令/令牌均匀哈希到群点且**绝不能暴露其离散对数**（不能用 $H(x) \cdot G$）。
   - `Point::from_uniform_bytes(b64)` 将 `expand_message_xmd` 产出的 64 字节拆为两个 32 字节字段元素，分别运行恒定时间 Elligator-2 映射得到两点 $P_1, P_2$ 后相加 $P_1 + P_2$。单次 Elligator-2 只覆盖约一半群元素，两路独立映射相加在随机预言机模型下严格统计不可区分于群上均匀分布（Indifferentiability）。

---

## Q3：OPAQUE 如何在“零代码重复”前提下复用 `voprf`？抗用户枚举 Fake `KE2` 为什么能瞒过攻击者？

**核心原理（`opaque/{opaque,registration,ake}.mbt`）**：
1. **零重复委托架构**：
   - RFC 9807 OPAQUE 的第一阶段本质就是 RFC 9497 **Base OPRF（Mode `0x00`）**。我们在 `7342711` 中彻底删除了独立的 `moonopaque/oprf` 副本，`opaque` 直接调用 `@voprf.{oprf_blind, oprf_blind_with_scalar, oprf_blind_evaluate, oprf_finalize, derive_key_pair_for_mode(..., Mode::Oprf, ...), validate_public_key}`；`ClientRegistrationState` 与 `ClientLoginState` 内部直接持有 `@voprf.BlindState`，实现 0 份重复 OPRF 代码且 9/9 RFC 9807 Appendix C 官方向量逐字节通过。
2. **抗用户枚举 Fake `KE2`（RFC 9807 §6.3.2.2 & §10.9，`generate_ke2_for_unknown_user`）**：
   - 若服务端对不存在的用户名直接返回 `404 User Not Found` 或跳过 OPRF 计算，攻击者可通过响应或时序批量枚举注册邮箱。
   - 本实现严格遵循 RFC 9807 §6.3.2.2：对未知用户由当次 `random_bytes` 派生 `masking_nonce`、`server_nonce`、`server_keyshare_seed` 与随机 `fake_masking_key`，搭配预置常量有效假公钥（`dummy_client_public_key`）与全零 `Envelope` 构造假记录，照常执行完整的 OPRF 盲求值 + 3DH 密钥协商（与已知用户 `generate_ke2` 执行**完全相同的 6 次椭圆曲线标量乘**，无额外密钥派生时序差），返回与真实用户**字节长度与结构完全一致**的 `KE2`（Ristretto255/Curve25519 均 `320 B`，P-256 均 `259 B`）。客户端解盲后解封 Envelope 时在恒定时间比对 `auth_tag` 失败（`InvalidEnvelopeTag`）——这与“用户存在但口令错误”的表现完全不可区分。

---

## Q4：FROST 为什么只需 2 轮通信就能抵抗 Wagner / ROS 亚指数攻击？Identifiable Abort 是如何精确定位作弊者的？

**核心原理（`frost/{signing,nonce,dkg}.mbt`）**：
1. **绑定因子 $\rho_i$ 粉碎 Wagner / ROS 并发攻击（RFC 9591 §4.4）**：
   - 早期 2 轮门限 Schnorr 协议（仅承诺单个 $D_i = d_i G$）会被 Drijvers 等人提出的并发 $k$-sum / Wagner / ROS 攻击在多项式或亚指数时间内伪造签名，因为攻击者可以并行开启多个会话并自适应线性组合承诺 $R$。
   - RFC 9591 要求每个签名者在 Round 1 提交**一对**一次性承诺 $(D_i, E_i)$，并在 Round 2 根据完整群公钥 $PK$、消息摘要 $H_4(m)$ 以及**严格升序编码的全员承诺列表** $H_5(L)$ 为每个参与者计算唯一绑定因子：
     $$\rho_i = H_1(PK \parallel H_4(m) \parallel H_5(L) \parallel i)$$
   - 群承诺变为 $R = \sum_{i \in S} (D_i + \rho_i E_i)$。一旦消息或任何一人的承诺变动，所有人的 $\rho_i$ 都会经随机预言机整体重随机化，彻底破坏 ROS 攻击所需的线性代数可控性；同时 `SigningNonces::consume()` 强制一次性消费并立即覆写为 `scalar_zero`，阻断 Nonce 复用私钥泄漏。
2. **RFC 9591 §5.4 Identifiable Abort（`frost/signing.mbt::aggregate`）**：
   - 聚合器收到份额 $\{z_i\}$ 后，利用 Pedersen DKG / Feldman VSS 产生的每个成员公开验证份额 $Y_i$，逐一校验 Schnorr 份额方程：
     $$z_i \cdot G \stackrel{?}{=} (D_i + \rho_i E_i) + (c \cdot \lambda_i) \cdot Y_i$$
   - 其中 $\lambda_i$ 为该参与者在当前签名集合中的拉格朗日插值系数。由于 $Y_i$ 公开可验证且 $z_i$ 绑定了 $i$ 的唯一份额，聚合器无需知晓任何诚实节点的私钥份额，即可精确挑出全部不满足等式的作弊节点 ID 并返回 `Err(FrostError::CheaterDetected(ids))`（例如交互实验室与 CLI 实测精准捕获 `[2]` 或 `[3]`）。

---

## Q5：运行在 JS / Wasm / GC 语言上的密码库，你们的“恒定时间”边界和 Threat Model 到底是什么？

**诚实、可验证的工程回答（见 `docs/CONSTANT_TIME.md` 25 项逐访问点台账与 `docs/SECURITY_AUDIT.md` §4）**：
1. **我们在源码与算法层做满了可控防线**：
   - 所有秘密比较走无分支异或累加（`crypto/ct::ct_eq`）；
   - 标量乘全部采用 **4-bit 固定窗口 + 全表恒定时间查表**（绝不使用 secret-dependent `double-and-add` 分支或查表索引）；
   - P-256 与 P-384 均使用完备无分支 Jacobian 点加公式、CIOS Montgomery 算术与 `@ct.ct_select_byte` 压缩前缀选择；Ristretto255 的 `raw_sub8`、`Scalar::add` 与 `sc_mont_mul` 已全部消除数据相关分支；
   - `crypto/kdf` 可变敏感工作缓冲（`argon2id`/`scrypt`/`hmac`/`drbg`）均在返回前主动调用 `@ct.zeroize*`（带防死代码消除 sink）原地覆写清零；`frost` 的 `SigningNonces` 与 DKG 多项式在消费后立即以 `(ops.scalar_zero)()` 覆写槽位阻断逻辑复用；同时透明披露 RFC 9106 Argon2id 后半段与 RFC 7914 scrypt `ROMix` 的数据相关内存硬寻址系 RFC 规范强制定义的抗 ASIC 特性。
2. **我们明确声明运行时的物理边界（Non-Goals）**：
   - 我们**绝不夸大声称**纯高级语言编译到 JS JIT / Wasm VM / 带 GC 托管堆后能提供等价于手写汇编 + HSM 的硬件周期级恒定时间或零拷贝物理擦除保证——JIT 推测编译或 GC 搬移属于宿主运行时信任基（TCB）。
   - 同时，因为本库坚持 100% Zero-FFI 跨三端可移植，**真随机源（CSPRNG）与多节点持久化 `NonceRegistry` 由宿主集成层提供**（例如浏览器 WebCrypto `crypto.getRandomValues`、Node `node:crypto`、Redis `SET NX`）。
   - 这种“源码算法级严格恒定时间 + 官方向量与 OpenSSL / Go Cloudflare CIRCL / Rust Zcash FROST 实时双向互验 + 诚实披露 TCB/运行时边界”的工程姿态，正是现代内存安全密码库（如 RustCrypto / Go `crypto` / WebAssembly 隐私协议栈）的标准实践。
3. **不追求“消除”时如何“缩小与控制”（`v0.6.1` 新增）**：
   - **实际时序测量**：`scripts/rsa_timing_ttest.py` 在 Native 上对 `rsabssa_blind_sign` 做两类输入交错采样与 Welch t 检验（3 轮 × 600 样本，`max |t| = 0.872`，均值差 ≤ 0.47%）；它是宿主/工具链相关的回归冒烟，不是形式化证明。
   - **模糊/畸形输入回归**：RSA 2,000 组随机 DER/PEM/SPKI + 1,000 组随机签名/收尾输入；Privacy Pass 1,500 组随机缓冲 × 6 个公开解码器，全部要求类型化拒绝且不 panic/abort。
   - **部署侧控制**：长期密钥优先 Native/HSM/独立签名进程；关闭 core dump、限制 ptrace/交换、CPU 隔离、统一错误出口、限流与多节点 nonce 原子存储；完整清单见 `docs/DEPLOYMENT_HARDENING.md`。
   - **审计准备**：`SECURITY.md`（私密披露）、`docs/AUDIT_READINESS.md`（范围、证据矩阵、复现命令、待办清单）把“外部审计前缺少自证材料”的边界缩小到可交付状态。

---

## Q6：既然尚未经过第三方商业审计，如何让评委/审计师快速判断“哪些已经验证、哪些仍是边界”？

- **一页入口**：`docs/AUDIT_READINESS.md` 汇总审计范围、资产、证据矩阵、一键复现命令与仍待外部完成的事项；`SECURITY.md` 说明支持版本、私密报告与协调披露；`docs/CONSTANT_TIME.md` §5 按“规范强制 / 公开校验 / 运行时 TCB / RSA 残余”四类诚实分类；`docs/DEPLOYMENT_HARDENING.md` 给出运行时/HSM/密钥管理控制清单。
- **可执行证据而非自述**：RFC 9474 A.3/A.4、RFC 9578 A.1/A.2、RFC 9497/9807/9591 向量逐字节通过；三端 229/229；OpenSSL 10/10、Python RFC 11/11、Go CIRCL 20/20、Rust FROST 8/8；RSA 模糊回归与时序测量可本地复现。
- **明确未完成**：独立第三方人工审计、形式化验证、Wasm/JS/ARM/macOS/共享物理核时序测量与 HSM 集成仍由外部/宿主完成；本库不宣称“已获证明”或“绝对免疫侧信道”。
