# fusion-vault 落地方案 v1.0

> 统一密钥与凭证管家：本地加密凭证守护进程 + 标准 SSH-Agent 协议 + 加密同步。
> 语言 Rust，首发平台 HarmonyOS (OHOS)，随后 macOS/Linux。

---

## 0. 前提假设（先对齐再动手）

1. **"先支持鸿蒙"的含义假设**：OHOS 设备作为凭证守护进程的宿主，为其上的 git/ssh/终端类工具提供鉴权；PC 端（macOS/Linux）作为第二落地目标同步推进（开发调试主要在 PC 上做）。
2. **OHOS 沙箱风险（最大技术风险，见 §6）**：标准 `SSH_AUTH_SOCK` 跨应用共享在 OHOS 应用沙箱下可能受限。阶段一先做到"同沙箱内可用 + 协议完全兼容"，跨应用共享是否需要系统签名权限，在 M5 用真机验证后决定；若被阻塞，按 §4.2 缺口协议登记 GAP。
3. **边界**：不做身份联邦/登录（fusion-identity 职责），不做任何 LLM 能力，不直接 import 其他仓库私有内部模块。
4. **Agent 服务用 Unix socket，不占 TCP 端口**，无需登记 port-registry.yaml。

## 1. 总体架构

```text
┌─────────────────────────────────────────────────────┐
│  vault-cli (unlock / add / list / rm / sync / doctor)│
├─────────────────────────────────────────────────────┤
│  vault-agent                 vault-store            │
│  ├─ SSH-Agent server         ├─ 本地加密文件后端     │
│  │  (Unix socket, wire codec)├─ 远端加密同步后端     │
│  ├─ unlock 状态机            └─ 版本与冲突处理       │
│  └─ control channel (M6)                            │
├─────────────────────────────────────────────────────┤
│  vault-core（纯逻辑，无 I/O）                        │
│  ├─ domain: Entry / KeyRing / UnlockLifecycle        │
│  ├─ crypto: Argon2id + AES-256-GCM 信封             │
│  └─ wire:   SSH-Agent 协议编解码                     │
├─────────────────────────────────────────────────────┤
│  platform/ohos  (HarmonyOS 壳 + Rust NDK 交叉编译)   │
└─────────────────────────────────────────────────────┘
```

## 2. 核心设计

### 2.1 加密信封（vault-core/crypto）

- 口令 → **Argon2id**（m=64MB, t=3, p=1）派生 KEK。
- 保险库文件 `~/.fusion-vault/vault.bin`：固定 header（magic + version + salt + argon2 参数）+ 分块 **AES-256-GCM** 密文（每块独立 nonce，防篡改可定位）。
- 派生出的 master key 仅常驻内存：`mlock` 锁页 + drop 时 zeroize；**任何路径不得落盘、不得写日志**，日志一律 redact。
- 自动锁定：默认 5 分钟无访问即清除内存 master key，回到 locked 状态；`vault unlock` 重新解锁。

### 2.2 SSH-Agent 服务（vault-agent）

- 监听 `$FUSION_VAULT_SOCK`（默认 `~/.fusion-vault/agent.sock`），权限 0600。
- **协议子集手写实现（约 300 行 wire codec，不引入重型依赖）**，消息覆盖标准客户端所需：
  - `SSH_AGENTC_REQUEST_IDENTITIES (11)` / `SSH_AGENT_IDENTITIES_ANSWER (12)`
  - `SSH_AGENTC_SIGN_REQUEST (13)` / `SSH_AGENT_SIGN_RESPONSE (14)`
  - `SSH_AGENTC_ADD_IDENTITY (17)` / `SSH_AGENTC_REMOVE_IDENTITY (18)`
  - 其余一律回 `SSH_AGENT_FAILURE (5)`
- 密钥类型：Ed25519、RSA（签名算法 `rsa-sha2-256`）、ECDSA P-256（`ecdsa-sha2-nistp256`）均已支持。
- 合规验收：`ssh-add -l`、`git push`（SSH 远端）、`ssh -T` 在不改任何配置、仅设 `SSH_AUTH_SOCK` 的前提下工作。
- 锁定态行为：所有 sign 请求回 FAILURE 并打日志（redact），提示需 unlock。

### 2.3 凭证模型（vault-core/domain）

```text
Entry {
  id: Uuid
  kind: Ssh { comment, public_key } | ApiKey { service, env }
  ciphertext: Vec<u8>     // AES-256-GCM，密钥为 vault master key
  version: u64            // 单调递增，供同步冲突判定
  updated_at: u64
}
KeyRing { entries: Vec<Entry> }
```

- API Key 的消费方式分两阶段：M1 起 `vault get <id>`（CLI 输出，供 `$(vault get ...)` 注入 env）；M6 加 control channel（同一 socket 上的 JSON-RPC 命名空间，供 gateway 等本地进程程序化取钥）。

### 2.4 加密同步（vault-store）

- `vault sync push|pull [host]`：经 SSH 传输（**复用本仓库自身 agent 的密钥做 SSH 鉴权**，自举），把整个 vault.bin 加密块推到远端 `~/.fusion-vault/remote/`。
- 冲突策略：version 单调递增，push 时比较远端版本，**last-writer-wins + 覆盖前把远端旧文件落备份** `vault.bin.bak-<ts>`；不搞 CRDT（简单优先，需求出现再升级）。
- 远端解密仍需口令，同步内容在传输与远端均保持密文形态。

### 2.5 HarmonyOS 适配（platform/ohos）

- Rust 目标 `aarch64-unknown-linux-ohos`（Rust tier-2 支持）+ OHOS NDK 交叉编译；`cargo ndk` 类脚本封装。
- 结构：ArkTS 壳 App（解锁 UI、密钥列表、同步开关）+ Rust 编译 `.so`（NAPI 桥接）或独立 native daemon 进程。
- socket 路径落在应用沙箱目录；阶段一服务同沙箱内的终端/git 工具。
- 全部 OHOS 差异代码隔离在 platform trait 后面，vault-core 零平台依赖。

## 3. 里程碑与验收标准

| 里程碑 | 内容 | 验收标准（可机器验证） |
| :--- | :--- | :--- |
| **M0 骨架** | Cargo workspace + CI + clippy/fmt 门禁 | `cargo build && cargo test && cargo clippy -D warnings` 全绿 |
| **M1 加密核心** | vault-core 信封 + 本地存储 + CLI unlock/add/list/get/rm | 单测：错口令解密失败；roundtrip 正确；日志无密钥明文（redact 断言测试） |
| **M2 SSH-Agent** | Ed25519 agent 服务 + wire codec | 集成测试：真实 `ssh-add -l` 列出密钥；用 agent 签名后 `ssh-keygen -y` 校验；git over SSH 拉取成功 |
| **M3 安全加固** | RSA/ECDSA ✅、mlock/zeroize、auto-lock、并发请求处理 | 锁定后 sign 回 FAILURE；auto-lock 定时测试；`cargo clippy` 无 unsafe 例外未审计 |
| **M4 加密同步** | sync push/pull + 版本冲突 + 备份 | 集成测试：双端同步 roundtrip；版本冲突走 LWW+备份；传输抓包无明文 |
| **M5 OHOS 移植** | 交叉编译 + ArkTS 壳 + 真机验证 | OHOS 真机：unlock → 内置终端 `ssh-add -l` 可见密钥；跨应用共享结论明确（可用/需权限/登记 GAP） |
| **M6 控制通道** | 同 socket JSON-RPC 取 API Key | gateway 侧集成测试：程序化取钥 + 权限白名单 |

每个里程碑结束做 checkpoint（规则 10）：跑全量测试 + 更新 README 双语文档。

## 4. 依赖清单（最小化）

```toml
[workspace.dependencies]
argon2 = "0.5"            # KDF
aes-gcm = "0.10"          # 信封加密
ed25519-dalek = "2"       # Ed25519 签名
rsa = "0.9"               # ssh-rsa（PKCS#1 v1.5 + SHA-256 → rsa-sha2-256）
p256 = "0.13"             # ecdsa-sha2-nistp256
rand = "0.8"
zeroize = "1"             # 内存清零
libc = "0.2"              # mlock / unix socket
clap = "4"                # CLI
tokio = { version = "1", features = ["rt-multi-thread", "net", "io-util", "time", "signal"] }
serde / serde_json        # M6 control channel
tracing / tracing-subscriber  # 结构化日志（强制 redact 层）
```

明确**不引入**：完整 ssh 客户端库（同步用系统 `ssh` 二进制）、ssh-agent-lib（wire 子集手写更薄）。

## 5. 测试与质量

- 单测：crypto roundtrip、wire codec 对 RFC 向量、状态机迁移。
- 集成测试（M2/M4）：起真实 agent 进程 → `ssh-add`/`ssh`/`git` 端到端。
- 安全断言测试：日志 redact、错误口令、损坏密文、并发 sign。
- 仓库 `evals/` 目录留验收断言配置位（按需接 fusion-harness，不自造评测框架）。

## 6. 风险清单

| 风险 | 影响 | 对策 |
| :--- | :--- | :--- |
| OHOS 沙箱限制跨应用 socket 共享 | "全家桶共享"在 OHOS 打折 | M5 真机验证；被阻塞则登记 GAP + 阶段内闭环（同沙箱服务）+ 研究系统权限方案 |
| OHOS NDK 交叉编译踩坑（argon2/aes-gcm 的 C 依赖） | M5 延期 | 优先选纯 Rust 实现（argon2/aes-gcm/ed25519-dalek 均为纯 Rust，已规避） |
| master key 内存泄露路径 | 安全事故 | zeroize 全覆盖 + redact 层单测 + M3 专项审计 |
| 同步冲突丢数据 | 用户密钥丢失 | 覆盖前强制备份 + version 检查；文档明示 LWW 语义 |
| workspace 内已有 `tailscale-harmonyos/` 先例经验 | — | M5 前调研该仓库的 OHOS 网络权限/socket 实践，复用结论 |

## 7. 目录规划

```text
fusion-vault/
├── Cargo.toml            # workspace
├── vault-core/           # domain + crypto + wire（无 I/O）
├── vault-agent/          # SSH-Agent 服务 + 状态机
├── vault-store/          # 本地存储 + 同步
├── vault-cli/            # CLI 入口
├── platform/ohos/        # OHOS 壳与桥接（M5）
├── evals/                # 验收断言配置（占位）
├── docs/                 # 本方案 + capability-gaps.md
└── README.md / README_CN.md
```
