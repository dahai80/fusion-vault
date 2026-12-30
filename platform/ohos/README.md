# OHOS Platform (M5)

HarmonyOS (OHOS) integration for fusion-vault. The Rust workspace stays
zero-platform-dependency; everything OHOS-specific lives here.

## Layout

```text
platform/ohos/
├── README.md             # this file: integration model + build steps
├── vault-daemon/         # Rust cdylib crate (libvault_daemon.so)
└── hap/
    └── fusion-vault-shell/   # ArkTS carrier shell (DevEco/hvigor project)
```

## Integration model

SELinux on OHOS phones denies `execv` of any app-shipped binary (verified by
fusion-gateway-shell: EACCES even for mode 0700 files; startNativeChildProcess
returns 801 on phones). The daemon therefore runs INSIDE the app process:

1. `vault-daemon` is a `cdylib` exporting `vault_start(home)` /
   `vault_running()`. It sets `FUSION_VAULT_HOME`, spawns the agent serve loop
   (`vault_cli::run_serve`) on its own thread with a tokio runtime.
2. The HAP shell (`hap/fusion-vault-shell`) contains:
   - `libvault_daemon.so` — Rust cdylib, staged into `entry/libs/arm64-v8a/`
   - `libvault_spawn.so` — NAPI shim that dlopens the cdylib and exposes
     `vaultStart(home)` / `vaultRunning()` to ArkTS
3. `EntryAbility` auto-starts the daemon on launch with
   `home = context.filesDir`. Sockets land in
   `<filesDir>/.fusion-vault/{agent.sock,ctrl.sock}` (the
   `FUSION_VAULT_HOME` override handles the sandbox having no writable
   `$HOME`).
4. ArkTS can talk JSON-RPC over the ctrl socket for unlock/lock/status.

## Build

```bash
# 1. Cross-compile Rust + stage the cdylib into the HAP shell
scripts/build-ohos.sh

# 2. Build the HAP (unsigned without signing material)
cd platform/ohos/hap/fusion-vault-shell
/Applications/DevEco-Studio.app/Contents/tools/ohpm/bin/ohpm install
/Applications/DevEco-Studio.app/Contents/tools/hvigor/bin/hvigorw \
    --mode module -p product=default assembleHap --no-daemon
# → entry/build/default/outputs/default/entry-default-unsigned.hap
```

Toolchain notes:

- `aarch64-unknown-linux-ohos` is a tier-2 Rust target; the linker is wired in
  `.cargo/config.toml` to the OHOS NDK clang.
- Use rustup's cargo (`~/.cargo/bin` first on PATH) — the Homebrew cargo has
  no rustup-managed targets. `scripts/build-ohos.sh` handles this.
- The cdylib only needs `libc.so` at runtime (verify with the NDK's
  `llvm-readelf -d`), so no extra packaging is required.

## Sandbox risk (PLAN.md §6)

Cross-app `SSH_AUTH_SOCK` sharing on OHOS may be blocked by app-sandbox
isolation; if system-signature permission is required and unobtainable, the
fallback is same-sandbox service + registering a GAP per ECOSYSTEM_MAP.md
§4.2. Verdict requires a real device.

## Acceptance checklist (real device, pending)

- [ ] HAP installs and daemon auto-starts (vault_start rc 0, vaultRunning true)
- [ ] daemon serves ssh-agent protocol inside the app sandbox
- [ ] unlock via ctrl socket → `list` shows keys
- [ ] cross-app socket sharing verdict recorded (open / gated / GAP filed)
