# fusion-vault

统一的本地凭证与密钥管家，内置标准 SSH-Agent 接口。

**一次解锁，全家桶共享鉴权** —— git、ssh、tailscale、fusion-gateway 等 API 令牌全部通过同一个本地加密守护进程完成鉴权。

## 特性

- **标准 SSH-Agent**：Unix socket 上实现完整 agent 协议。密钥类型：Ed25519、RSA（签名算法 `rsa-sha2-256`）、ECDSA P-256（`ecdsa-sha2-nistp256`）。`ssh-add -l`、`git push`、`ssh-keygen -Y sign` 无需改动即可使用。
- **一个保险库，两类条目**：SSH 私钥与 API 令牌统一存储；AES-256-GCM 分块加密，Argon2id 派生主密钥，内存 zeroize + mlock 保护。
- **控制通道**：第二个 Unix socket 上的 JSON-RPC，供程序化访问 —— unlock/lock/status/list/get/add/rm，程序通过 `get` 获取条目值（fusion-gateway 集成用）。
- **加密同步**：`sync push/pull` 经 ssh/scp（BatchMode）同步到远端主机。按单调递增 `vault_version` 做后写优先（LWW）；pull 覆盖前本地自动备份（`vault.bin.bak-<ts>`）。
- **空闲自动锁定**：默认 300 秒无操作自动加锁（`--idle-lock-secs` 可调）。
- **鸿蒙就绪**：守护进程以 cdylib（`libvault_daemon.so`）形式随 HAP 壳（`platform/ohos/hap/fusion-vault-shell`）进程内 dlopen 加载 —— 手机 SELinux 禁止 exec 应用自带二进制，故不用子进程；沙箱路径经 `FUSION_VAULT_HOME` 适配。

## 构建

```bash
cargo build --release
```

## 使用

```bash
fusion-vault serve                       # 启动守护进程（agent + ctrl socket）
fusion-vault unlock                      # 创建/解锁保险库（交互输入口令）
fusion-vault add-ssh /path/to/private-key   # 导入 OpenSSH 私钥（或 "-" 从 stdin 读入）
fusion-vault add-api fusion-gateway --env prod --secret <value>
fusion-vault list
fusion-vault get <id>                    # 打印某个条目的值
fusion-vault pub <id>                    # 打印 SSH 公钥行

export SSH_AUTH_SOCK=~/.fusion-vault/agent.sock
ssh-add -l                               # 列出保险库中的密钥
git push                                 # 经保险库完成签名/认证

fusion-vault sync push user@host         # 上传保险库到远端
fusion-vault sync pull user@host         # 拉取更新的远端保险库（先备份）
fusion-vault lock
fusion-vault status
```

环境变量：`FUSION_VAULT_HOME` 覆盖基础目录（默认 `~/.fusion-vault`）；`FUSION_VAULT_CTRL` 覆盖 CLI 连接的控制 socket 路径。

## 架构

```text
vault-core    加密封装（Argon2id + AES-256-GCM）、key-ring 模型、agent 线路编解码 —— 无 I/O
vault-store   本地加密文件、原子写入、备份、远端同步传输
vault-agent   ssh-agent 服务 + 控制通道 + 解锁状态机（tokio）
vault-cli     serve 装配 + ctrl 客户端：薄 CLI 二进制兼进程内库
platform/ohos vault-daemon cdylib + ArkTS HAP 壳（dlopen 载体）
```

## 鸿蒙（OHOS）

```bash
scripts/build-ohos.sh                       # 交叉编译并将 cdylib 暂存进 HAP 壳
cd platform/ohos/hap/fusion-vault-shell
/Applications/DevEco-Studio.app/Contents/tools/ohpm/bin/ohpm install
/Applications/DevEco-Studio.app/Contents/tools/hvigor/bin/hvigorw \
    --mode module -p product=default assembleHap --no-daemon
# → entry/build/default/outputs/default/entry-default-unsigned.hap
```

应用启动即在进程内自动拉起守护进程（`vault_start(filesDir)`）；socket 位于 `<filesDir>/.fusion-vault/`。详见 [platform/ohos/README.md](platform/ohos/README.md)。

同步语义：仅当远端 `vault_version` 严格大于本地时 pull 才应用；覆盖前先备份本地文件。并发编辑冲突需重新 push 解决。

## 安全说明

- 主密钥仅存在于内存（mlock + zeroize），绝不落盘、绝不进日志。
- 保险库文件与 socket 权限均为 `0600`，socket 位于 `~/.fusion-vault/`。
- 条目只能经控制通道（`add-ssh`/`add-api`）添加；agent socket 拒绝 add/remove 请求。
- 多设备同步为后写优先；覆盖前备份缓解数据丢失。

## 状态

M0–M6 全部完成（macOS 端到端实测：unlock → ssh-add → ssh-keygen 签名/验签 → sync push/pull 含备份）。鸿蒙 HAP 壳已可构建（未签名）；真机验证待做（见 [platform/ohos/README.md](platform/ohos/README.md)）。

- English docs: [README.md](README.md)
- 方案： [docs/PLAN.md](docs/PLAN.md)
