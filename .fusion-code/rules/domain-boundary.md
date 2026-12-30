# DOMAIN APP RULES — fusion-vault (L4 Thin Glue Mandatory Rules)

> **Role**: This repo is an **L4 domain application (Thin Glue)** in the `fusion-*` ecosystem.
> **Supreme constitution**: cross-repo capability ownership and dependency direction follow `../../ECOSYSTEM_MAP.md`. Search it before modifying code. These rules must not override the ecosystem map.

---

## 1. Legal Code Whitelist (directories are the boundary)

This repo only stores thin-glue code strongly related to **credential vaulting (unified secret manager + SSH-Agent)**. All new files must fall into one of:

| Directory | Allowed responsibilities (L4-legal only) | Explicitly forbidden |
| :--- | :--- | :--- |
| `vault-core/src/domain/` | Domain schema: key-ring model, secret envelope, unlock lifecycle rules | Generic LLM wrappers, generic retry/cache utils |
| `vault-core/src/adapters/` | Thin adapters: crypto backends (AES-GCM/Argon2), SSH-Agent wire codec, platform keychain glue | Model routing logic, multi-agent scheduling loops |
| `vault-agent/` | SSH-Agent protocol server (Unix socket), unlock state machine endpoint | Generic orchestration engines, task queues |
| `vault-store/` | Storage backends: local encrypted file, remote encrypted sync | Self-written distributed systems machinery |
| `vault-cli/` | Thin CLI entry (`vault unlock/add/list/sync/doctor`), arg parsing only | Business orchestration loops, loading local model weights |
| `platform/ohos/` | HarmonyOS (OHOS) platform shim behind a trait | Anything touching other platforms inline |

> If a new feature does not naturally fit the above, it is **suspected base capability** — check `ECOSYSTEM_MAP.md` §3 first.

---

## 2. Out-of-Boundary Red Lines (zero-tolerance blacklist)

Strictly forbidden in this repo:

- **No model direct-connect or hand-written fault tolerance**: no `openai / anthropic` imports, no hand-rolled `retry / backoff / fallback / rate_limit` → all external model calls (if ever needed) go through **fusion-gateway**. This repo should have none — LLM features are out of scope.
- **No in-process inference/training**: no MLX weights loading, no KV cache, no training loops → **fusion-mlx** / **fusion-trainer**.
- **No self-made orchestration engine**: no `while` loop + local JSON/SQLite checkpoint/queue/approval flow → declare config and delegate to **fusion-cowork**.
- **No self-made agent framework**: no multi-role message bus, generic tool-calling loop, context window manager → **fusion-agent-studio**.
- **No self-made eval/keeper scripts**: no private eval runner, no complex keep-alive shell daemons → **fusion-harness** / **fusion-supervisor**.
- **Security domain note**: secret storage + SSH-Agent serving IS this repo's domain (legal). Identity federation/login flows belong to **fusion-identity** — do not duplicate them here.

---

## 3. Preflight Gate (mandatory before coding)

Before creating files, modifying source, or adding dependencies, output this 4-line block at the top of your reply (never omit, never keep silent in reasoning):

```text
[Boundary Check]
1. Layering & deps (Map §1): PASS / FAIL — contracts used: {{fusion-* public contracts}}
2. Wheel reinvention (Map §3): PASS / FAIL — no overlapping base capability
3. Thin-glue scope (Map §4.1): PASS / FAIL — target dirs: {{domain/adapters/agent/store/cli/platform}}
4. Capability gap (Map §4.2): NONE / GAP-{{ID}} — {{if GAP: target fusion-* and stub path}}
```

If any item FAILs, stop coding and align first (redesign, fix dependency direction, or follow §4.2 gap protocol). The `[Boundary Check]` block is also the machine-verifiable anchor for the fusion-code#590 PreToolUse hard gate.
