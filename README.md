# fusion-vault

Unified local credential & secret manager with a standard SSH-Agent interface.

**One unlock, shared authentication everywhere** — git, ssh, tailscale, and API tokens for services like fusion-gateway all authenticate through a single local encrypted daemon.

## Features

- **Standard SSH-Agent**: exposes a Unix socket speaking the real agent protocol. Key types: Ed25519, RSA (signatures as `rsa-sha2-256`), ECDSA P-256 (`ecdsa-sha2-nistp256`). `ssh-add -l`, `git push`, `ssh-keygen -Y sign` work unmodified.
- **One vault, two kinds of entries**: SSH private keys and API tokens, sealed with AES-256-GCM (chunked), master key derived with Argon2id, zeroized on drop, mlock-pinned.
- **Control channel**: JSON-RPC over a second Unix socket for programmatic access — unlock/lock/status/list/get/add/rm; programs fetch token values via `get` (fusion-gateway integration).
- **Encrypted sync**: `sync push/pull` to a remote host over ssh/scp (BatchMode). Last-writer-wins by monotonic `vault_version`; local vault is backed up (`vault.bin.bak-<ts>`) before a pull overwrites it.
- **Idle auto-lock**: vault locks after 300s of inactivity by default (`--idle-lock-secs`).
- **HarmonyOS-ready**: daemon ships as a cdylib (`libvault_daemon.so`) dlopen'd in-process by the HAP shell (`platform/ohos/hap/fusion-vault-shell`) — SELinux on phones denies `execv` of app binaries, so no child process is used; sandbox paths via `FUSION_VAULT_HOME`.

## Build

```bash
cargo build --release
```

## Usage

```bash
fusion-vault serve                       # start daemon (agent + ctrl socket)
fusion-vault unlock                      # create/unlock vault (prompts for passphrase)
fusion-vault add-ssh /path/to/private-key   # import an OpenSSH private key (or "-" for stdin)
fusion-vault add-api fusion-gateway --env prod --secret <value>
fusion-vault list
fusion-vault get <id>                    # print an entry value
fusion-vault pub <id>                    # print an SSH public key line

export SSH_AUTH_SOCK=~/.fusion-vault/agent.sock
ssh-add -l                               # keys from the vault
git push                                 # signed/authenticated via the vault

fusion-vault sync push user@host         # upload vault to remote
fusion-vault sync pull user@host         # restore newer remote vault (backup first)
fusion-vault lock
fusion-vault status
```

Environment: `FUSION_VAULT_HOME` overrides the base dir (`~/.fusion-vault` by default); `FUSION_VAULT_CTRL` overrides the control socket path for the CLI.

## Architecture

```text
vault-core    crypto envelope (Argon2id + AES-256-GCM), key-ring model, agent wire codec — no I/O
vault-store   local encrypted file, atomic saves, backups, remote sync transport
vault-agent   ssh-agent server + control channel + unlock state machine (tokio)
vault-cli     serve wiring + ctrl client: thin CLI binary AND in-process library
platform/ohos vault-daemon cdylib + ArkTS HAP shell (dlopen carrier)
```

## HarmonyOS (OHOS)

```bash
scripts/build-ohos.sh                       # cross-compile + stage cdylib into HAP shell
cd platform/ohos/hap/fusion-vault-shell
/Applications/DevEco-Studio.app/Contents/tools/ohpm/bin/ohpm install
/Applications/DevEco-Studio.app/Contents/tools/hvigor/bin/hvigorw \
    --mode module -p product=default assembleHap --no-daemon
# → entry/build/default/outputs/default/entry-default-unsigned.hap
```

The app auto-starts the daemon in-process (`vault_start(filesDir)`); sockets live under `<filesDir>/.fusion-vault/`. See [platform/ohos/README.md](platform/ohos/README.md).

Sync semantics: pull applies only when the remote `vault_version` is strictly greater than local; the local file is backed up first. Conflicting edits must be resolved by re-pushing.

## Security notes

- Master key lives in memory only (mlock + zeroize); never written to disk or logs.
- Vault file and sockets are `0600`; sockets live in `~/.fusion-vault/`.
- Entries are added only via the control channel (`add-ssh`/`add-api`); the agent socket refuses add/remove requests.
- Multi-device sync is last-writer-wins by version; a pre-overwrite backup mitigates data loss.

## Status

M0-M6 complete (macOS verified end-to-end: unlock, ssh-add, ssh-keygen sign/verify, sync push/pull with backup). OHOS HAP shell builds (unsigned); real-device verification pending (see [platform/ohos/README.md](platform/ohos/README.md)).

## Docs

- 中文文档: [README_CN.md](README_CN.md)
- Plan: [docs/PLAN.md](docs/PLAN.md)
