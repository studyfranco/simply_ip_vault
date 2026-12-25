# Documentation Index (`simply_ip_vault`)

Role-oriented navigation index under the STDD v1.3.0 documentation layout.
Only [`README.md`](../README.md) and [`AGENT.MD`](../AGENT.MD) live at the repository root; all durable specifications, contracts, and architecture indices live under `docs/`. Working session logs and scratch audit notes are kept off-repo outside Git.

## Navigation by Role

| Role | Documents to Read |
| :--- | :--- |
| **New Operator / Onboarding** | [`README.md`](../README.md), [`docs/specs/GOALS.md`](specs/GOALS.md), [`.agents/skills/use-ip-vault/SKILL.md`](../.agents/skills/use-ip-vault/SKILL.md) |
| **Planner / Spec Auditor** | [`docs/specs/GOALS.md`](specs/GOALS.md), [`docs/specs/FEATURES.md`](specs/FEATURES.md), [`AGENT.MD`](../AGENT.MD) |
| **Backend Designer / `dev-back`** | [`docs/contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md), [`docs/contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md), [`docs/architecture/FILE_MAP.MD`](architecture/FILE_MAP.MD) |
| **Database Engineer (`dev-db`)** | [`docs/contracts/SCHEMA.MD`](contracts/SCHEMA.MD), [`docs/contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md) |
| **Frontend Designer / `dev-front`** | [`docs/contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md), [`docs/contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md) |
| **QA Test Author / `feature-verifier`** | [`docs/specs/FEATURES.md`](specs/FEATURES.md), [`docs/contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md), [`docs/contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md), [`docs/contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md), [`docs/contracts/SCHEMA.MD`](contracts/SCHEMA.MD) |

## File Inventory

- [`docs/specs/GOALS.md`](specs/GOALS.md) — Service scope, `isolate` / `ext` boundary, security invariants, placeholder rules
- [`docs/specs/FEATURES.md`](specs/FEATURES.md) — Normative `REQ-001`..`REQ-015` catalog, Gherkin acceptance scenarios, black-box traceability
- [`docs/contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md) — Exhaustive HTTP API contract (`CANONICAL_V1`, routes, payloads, errors)
- [`docs/contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md) — Three-tier Master / Parent / Daughter RBAC model, shared byte-identically with `simply_hook_executor`
- [`docs/contracts/SCHEMA.MD`](contracts/SCHEMA.MD) — SQL-agnostic SeaORM database schema, relations, FKs, and indexes
- [`docs/contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md) — KDE Plasma Breeze Dark dashboard UI contract, 8-tab matrix, `.identity-pill`, modals, subpath safety
- [`docs/architecture/FILE_MAP.MD`](architecture/FILE_MAP.MD) — Source, migration, test, static asset, and script architecture index
- [`docs/assets/architecture.svg`](assets/architecture.svg) — SVG architecture and network-boundary diagram embedded in `README.md`
- [`.agents/skills/use-ip-vault/SKILL.md`](../.agents/skills/use-ip-vault/SKILL.md) — Agent operational playbook for driving the `simply_ip_vault` API
