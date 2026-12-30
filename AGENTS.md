# AGENTS.md

This file provides guidance to Fusion-Code when working with code in this repository.

## Project Overview

**fusion-vault** — Unified local credential & secret manager ("一次解锁，全家桶共享鉴权").

- A local encrypted credential daemon exposing a **standard SSH-Agent protocol** socket, so git/ssh/tailscale/remote hosts all authenticate through one unlock.
- Also manages API keys (e.g. fusion-gateway keys) with encrypted sync of configuration to remote hosts.
- Language: **Rust**. First-class target: **HarmonyOS** (OHOS), then macOS/Linux.
- Related but distinct: `fusion-identity` (identity federation, port 11470). fusion-vault does NOT do identity/login federation — only secret storage, agent protocol serving, and encrypted sync.

Status: **greenfield** (no code yet). Commands below apply once the Cargo scaffold lands.

## Commands

```bash
cargo build                      # build
cargo test                       # run all tests
cargo test <test_name>           # run a single test
cargo test -- --nocapture        # show log output during tests
cargo clippy --all-targets -- -D warnings   # lint (CI gate)
cargo fmt                        # format (4-space indent is Rust default)
```

## Architecture (planned)

Crate layout (workspace, keep each file < 3000 lines, split when exceeded):

- `vault-core` — crypto envelope (encrypted store), key-ring model, domain schema. No I/O.
- `vault-agent` — SSH-Agent protocol server (Unix socket, agent protocol wire format). The unlock lifecycle: locked → unlocked (in-memory master key) → serve sign requests.
- `vault-store` — secret storage backends (local encrypted file; remote encrypted sync).
- `vault-cli` — thin CLI entry (`vault unlock/add/list/sync/doctor`).
- Platform shim for HarmonyOS — OHOS build target glue; keep all OHOS-specific code isolated behind a platform trait.

Hard rules for this repo:

- The master key / unlocked secret material must never be written to disk or logs. Logging is mandatory elsewhere (log decisions, state transitions, sync results) but redact all key material.
- SSH-Agent protocol compliance is the contract: standard tools (`ssh-add`, `git`, `SSH_AUTH_SOCK` clients) must work unmodified.

## Ecosystem Boundaries (MANDATORY)

This is an **L4 domain app** in the fusion ecosystem. Before writing any implementation code:

1. Read `~/fusion/ECOSYSTEM_MAP.md` and `~/fusion/DOMAIN_APP_RULES.template.md` first.
2. The instantiated boundary rules live at `.fusion-code/rules/domain-boundary.md` in this repo — they take precedence.
3. Output the `[Boundary Check]` 4-line block at the top of your reply before creating/modifying any source file or dependency.
4. Any missing base capability must be registered in `docs/capability-gaps.md` with a `# TODO(fusion-gap-XXX)` stub — never build a private engine in this repo.
5. If a port is needed for the daemon/IPC, it must be registered in `architecture/port-registry.yaml` (workspace root) and verified with `scripts/check-ports.py`. Prefer a Unix socket (no TCP port) to stay out of the port registry.
6. This repo is greenfield: it must NOT depend on other repos' private internals. External model calls are out of scope entirely (no LLM features here).

## Workflow Rules

- All GitHub operations (issues, PRs, commits, reviews) in **English**. Code comments and logs in English.
- Product docs are bilingual: `README.md` (English) + `README_CN.md` (Chinese).
- Cross-repo issues for fusion-* repos are created by the Leader role only (see `~/fusion/AGENTS.md`).
- Closing an issue requires a closing comment with fix commit/PR + verification evidence.
- When a task completes, compact the session context; keep the current file, interface design, and pending-task list.
