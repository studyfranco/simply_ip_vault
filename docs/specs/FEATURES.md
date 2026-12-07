# Features & Requirements Specification (`simply_ip_vault`)

Normative STDD v1.3.0 specification for `simply_ip_vault`. Every `REQ-XXX` requirement maps to black-box API and browser acceptance tests in `tests_blackbox/`, verified continuously by `scripts/verify_req_traceability.sh`.

---

## Requirements Matrix

### REQ-001 — Unauthenticated Liveness & Readiness Probes
- **Contract:** `GET /health`, `GET /healthz`, `GET /ready`, and `GET /readyz` are mounted outside `/api` and require no authentication. `/ready` and `/readyz` succeed only when DB queries succeed and the Master identity is pinned.
- **Scenario:**
  - `Given` a running `simply_ip_vault` process with a live DB and pinned Master key
  - `When` an unauthenticated client queries `/health`, `/healthz`, `/ready`, and `/readyz`
  - `Then` `/health` and `/healthz` respond `200 OK` with `{"status":"ok"}`, `/ready` and `/readyz` respond `200 OK` with `{"status":"ready","database":"up"}`, and none disclose build version or internal error text.

### REQ-002 — CANONICAL_V1 HMAC-SHA256 Auth, Anti-Replay, bound_ips & Strict Extractors
- **Contract:** Every `/api/*` route validates `X-Timestamp` (±300s), `X-API-Key`, mandatory `sha256=` prefix on `X-Signature-256` (`METHOD\nTARGET\nTIMESTAMP\nRAW_BODY` over `OriginalUri` path + query), single-use anti-replay (`401`), and `bound_ips` CIDR check (`403` evaluated *after* HMAC succeeds). Unknown JSON fields or invalid UUID paths fail cleanly in the `{"error": ...}` envelope (`400`).
- **Scenario:**
  - `Given` requests with missing auth headers, bare hex signature, stale timestamp, replayed signature, disallowed `bound_ips`, and unknown JSON fields
  - `When` sent to `/api/*`
  - `Then` auth/freshness/replay return `401`, disallowed `bound_ips` after valid HMAC returns `403`, and unknown JSON / bad path IDs return `400` in JSON.

### REQ-003 — Three-Tier RBAC Hierarchy & Master Immutability
- **Contract:** Enforces `Master` / `Parent` (`can_manage_keys`) / `Daughter` tiers per `docs/contracts/RBAC_MODEL.md`. `is_master` is rejected `400` by `deny_unknown_fields` deserialization; Master deletion, rotation, and non-`bound_ips` edits return `403`; non-Masters granting global scopes (R4) return `403`; `GET /api/keys` separates `"full"` (own subtree) from `"minimal"` (shared groups), and invisible targets return `404`.
- **Scenario:**
  - `Given` Master, Parent, and Daughter callers
  - `When` callers supply `is_master`, try to delete/rotate/rename Master, request R4 scope elevation as Parent, or query out-of-scope keys
  - `Then` `is_master` returns `400`, Master immutability and R4 return `403`, and out-of-scope keys return `404` or `"minimal"` views as specified.

### REQ-004 — API Key Lifecycle, Secret Rotation & §6 Pre-Flight Owned-Entity Inventory
- **Contract:** `POST /api/keys` returns `{id, plaintext_key, signing_secret, name, bound_ips}` once (`200`). `POST /api/keys/{id}/rotate` and `/rotate-secret` invalidate previous credentials immediately. `DELETE /api/keys/{id}` enforces §6 pre-flight inventory (`409 Conflict` listing `owned_entities` for any owned groups or webhooks in the subtree), and accepts `resolutions` (`delete` or `reassign`) or succeeds `204` once clear.
- **Scenario:**
  - `Given` a Daughter owning an IP group
  - `When` Master invokes `DELETE /api/keys/{id}` without resolutions, then re-submits after cleanup or with an explicit resolution map
  - `Then` the un-resolved delete responds `409 Conflict` naming the owned group, and the resolved delete succeeds `204` and cascades the key subtree.

### REQ-005 — Per-Group Permission Grants & Delegation Rules (R1/R2/R6/R7)
- **Contract:** `POST /api/keys/{id}/groups` (alias `/permissions`) and `DELETE /api/keys/{id}/permissions/{group_identifier}` enforce `can_manage_keys` + held `can_manage` on the target group (R2), per-verb R1/R7 ceilings (and least-privilege `can_read` implied by `can_write`/`can_delete`), and pure R6 revocation without holding the removed verb.
- **Scenario:**
  - `Given` a Parent with `can_manage_keys` and group grant `can_manage + can_read + can_write` (no `can_delete`)
  - `When` delegating `can_write` to a Daughter vs delegating `can_delete`, and then revoking via `DELETE`
  - `Then` `can_write` succeeds, unheld `can_delete` returns `403`, and `DELETE` revokes cleanly (`200`/`204`).

### REQ-006 — IP Groups CRUD, Ownership & Whitelist Exclusions
- **Contract:** `/api/groups` and alias `/api/ip_groups` support listing (scoped to any accessible group for non-Masters, `200 []` when none), creation (`banlist`/`whitelist`, `allow_private_ips`, `excluded_whitelist_ids`), owner/Master update (`PUT`), owner/Master lifecycle deletion (`DELETE`, §3 — `can_manage` alone is insufficient `403`), and Master-only `PUT /api/groups/{id}/owner`.
- **Scenario:**
  - `Given` whitelist and banlist groups configured with `excluded_whitelist_ids`
  - `When` listing, updating policy, testing non-owner deletion with `can_manage`, and reassigning ownership via Master
  - `Then` Master reassignment succeeds (`200`), non-owner lifecycle delete fails `403`, and owner delete succeeds `204`.

### REQ-007 — IP Records Upsert, Delta Querying, Soft-Delete, Restore, Purge & Exclusions
- **Contract:** `POST /api/ban`, `POST /api/white`, `GET /api/ips` (`groups`, `since`, `include_deleted`, `include_total`, `status`, `format=minimal`), `DELETE /api/ips` (soft default, `hard=true`), `POST /api/ips/restore`, and `POST /api/system/purge-ips` enforce CIDR canonicalization, locked-record checks (`403`), and protected whitelist overlap rejection (`409 Conflict` on `/api/ban`).
- **Scenario:**
  - `Given` a public IP protected by an excluded whitelist group and another public CIDR
  - `When` `POST /api/ban` targets both, followed by `DELETE /api/ips` (soft), `POST /api/ips/restore`, and `GET /api/ips?include_total=true&include_deleted=true`
  - `Then` the whitelisted CIDR returns `409 Conflict`, soft-delete & restore preserve membership transitions, and `include_total=true` returns `{data, total, ...}`.

### REQ-008 — Transactional Bulk Batch Sync (POST /api/records/batch)
- **Contract:** `POST /api/records/batch` accepts `upsert` (`can_write`) and `full_replace` (`can_write` + `can_delete`), canonicalizes addresses, rejects duplicate canonical addresses (`400`), skips whitelist-excluded CIDRs incrementing `skipped_excluded`, soft-deletes omitted unlocked records in `full_replace`, and honors `skip_webhooks`.
- **Scenario:**
  - `Given` a banlist with an excluded whitelist and existing IP records
  - `When` a caller runs `POST /api/records/batch` with `mode: "upsert"` (including an excluded IP) and then `mode: "full_replace"` omitting prior records
  - `Then` `skipped_excluded` counts the skipped protected IP and `full_replace` increments `soft_deleted` for omitted unlocked records.

### REQ-009 — Creator-Private Webhooks, Auth Modes, Test/Clone, Executions & SSRF Protection
- **Contract:** `/api/webhooks`, `POST /api/webhooks/{id}/test`, `POST /api/webhooks/{id}/clone`, `PUT /api/webhooks/{id}/owner`, `GET /api/webhooks/executions`, and `DELETE /api/webhooks/executions/{id}` are creator-private (`404` anti-oracle for other non-Masters). Enforces per-mode preconditions (`400` on missing `secret_token`, `api_key`, or `{body}` in `hmac_template`), signs `CANONICAL_V1` events when `ALLOW_PRIVATE_WEBHOOKS=true`, records `webhook_executions` rows, and blocks loopback/private webhook targets by default.
- **Scenario:**
  - `Given` an allowed test daemon (`ALLOW_PRIVATE_WEBHOOKS=true`) dispatching `CANONICAL_V1` on `POST /api/ban` and `POST /api/webhooks/{id}/test`, and a default daemon (`ALLOW_PRIVATE_WEBHOOKS=false`)
  - `When` triggering webhook delivery vs testing a loopback webhook URL under default SSRF policy
  - `Then` the mock receiver receives valid signed JSON deliveries with recorded executions, `clone` issues a fresh secret, another user receives `404`, and the default daemon blocks loopback webhook dispatch.

### REQ-010 — Scoped Ban Analytics & Multi-Group Intersection
- **Contract:** `GET /api/stats/analytics` and `GET /api/stats/intersection` return group stats, top causes, recidivists, and group intersections scoped strictly to groups readable (`can_read`) by the caller.
- **Scenario:**
  - `Given` an address banned in two groups where a Daughter only holds `can_read` on one
  - `When` Master and the Daughter query `/api/stats/analytics` and `/api/stats/intersection`
  - `Then` Master receives both groups/intersection data while the Daughter sees only authorized group metrics.

### REQ-011 — Master-Only System Settings & Live Flag Toggling
- **Contract:** `GET /api/settings` and `PUT /api/settings` are Master-only (`403` for non-Master) and report configuration, entity counts, and runtime toggles (`normalize_ipv6_to_48`).
- **Scenario:**
  - `Given` Master and non-Master keys
  - `When` both request `GET /api/settings` and Master updates `normalize_ipv6_to_48` via `PUT /api/settings`
  - `Then` non-Master gets `403`, Master gets `200`, and `PUT` reflects the updated setting immediately.

### REQ-012 — Master-Only Audit Logs & Denormalized Actor Persistence
- **Contract:** `GET /api/audit-logs` is strictly Master-only (`403` for non-Master), supports filters (`action`, `client_ip`, `api_key`, `limit`, `offset`), and retains `NOT NULL` denormalized `api_key_name`, `api_key_prefix`, and `client_ip` even after the acting key row is deleted.
- **Scenario:**
  - `Given` an API key that performs a tracked mutation and is later deleted
  - `When` a non-Master calls `GET /api/audit-logs` and Master queries matching audit rows
  - `Then` the non-Master receives `403` and Master still sees the deleted key's `api_key_name` and `api_key_prefix`.

### REQ-013 — WebUI Login, Subpath Base Override, 8-Tab RBAC Visibility & Header .identity-pill
- **Contract:** Dashboard authenticates with `#login-key` + `#login-secret` + optional `#login-api-base`, enforces 8-tab RBAC visibility via `enforceRBACUI()`, and renders `#current-key-tier` as `.identity-pill.identity-pill-{master|parent|daughter}` containing `.identity-pill-dot`, uppercase tier label, and `.identity-pill-name` (`textContent`).
- **Scenario:**
  - `Given` Daughter and Parent keys opened in headless Chromium via CDP
  - `When` each logs in on `/`
  - `Then` `#current-key-tier` displays `.identity-pill` with matching tier class, dot, uppercase role, and key name, while disallowed tabs and `#open-manage-ip` stay hidden (`display: none`).

### REQ-014 — WebUI Breeze Dark Elevated Surfaces, Opacity fadeIn & Responsive Viewports
- **Contract:** `.login-card` and `.modal-card` compute `#383e45` / `#565b63`, `@keyframes fadeIn` is opacity-only, `.container` spans `max-width: min(2400px, 96vw)`, `#open-manage-ip` opens `#manage-ip-modal`, and desktop (`1440x900`) + mobile (`390x844`) maintain zero horizontal overflow and zero page/console errors.
- **Scenario:**
  - `Given` Master credentials in headless Chromium at `1440x900` then `390x844`
  - `When` inspecting `.login-card`, `@keyframes fadeIn`, all 8 visible Master tabs, and clicking `#open-manage-ip`
  - `Then` elevated surfaces compute `rgb(56, 62, 69)` / `rgb(86, 91, 99)`, `fadeIn` has no `transform`, `scrollWidth <= innerWidth` on both viewports, and zero console/page errors occur.

### REQ-015 — Boot Encryption Key Canary, Byte-Identical RBAC Contract & STDD Hygiene / CI
- **Contract:** Restarting with a mismatched `VAULT_ENCRYPTION_KEY` against a DB holding sealed secrets aborts startup (`exit != 0`). Repo enforces strictly `README.md` + `AGENT.MD` at root, `docs/` indexed in `docs/INDEX.md`, zero working `.md` files in Git, `docs/contracts/RBAC_MODEL.md` byte-identical to `simply_hook_executor`, 100% `REQ-001`..`REQ-015` traceability, and zero `cargo audit --deny warnings` exclusions.
- **Scenario:**
  - `Given` an initialized DB sealed with key A
  - `When` `simply_ip_vault` restarts with key B and `./scripts/verify_req_traceability.sh` + `cmp` run
  - `Then` key-mismatched startup fails non-zero, `docs/contracts/RBAC_MODEL.md` matches byte-for-byte, and traceability reports `15/15 (100%)` with `0` CI bypasses.

---

## Traceability Matrix

| Requirement | Domain | Acceptance Test Function(s) |
| :--- | :--- | :--- |
| `REQ-001` | Public Probes | `test_health_and_readiness_probes` |
| `REQ-002` | Auth / Replay / `bound_ips` | `test_canonical_auth_replay_bound_ips_and_strict_json` |
| `REQ-003` | RBAC Hierarchy & Master Immutability | `test_rbac_hierarchy_master_immutability_and_delegation` |
| `REQ-004` | API Key Lifecycle & §6 Inventory | `test_key_lifecycle_rotation_and_owned_entity_conflict` |
| `REQ-005` | Per-Group Permissions (R1/R2/R6/R7) | `test_rbac_hierarchy_master_immutability_and_delegation` |
| `REQ-006` | IP Groups CRUD & Ownership | `test_ip_groups_records_exclusions_restore_and_purge` |
| `REQ-007` | IP Records, Exclusions, Restore, Purge | `test_ip_groups_records_exclusions_restore_and_purge` |
| `REQ-008` | Transactional `POST /api/records/batch` | `test_batch_records_upsert_full_replace_and_exclusions` |
| `REQ-009` | Webhooks, Executions & SSRF | `test_webhooks_auth_dispatch_clone_privacy_and_ssrf` |
| `REQ-010` | Scoped Analytics & Intersection | `test_analytics_intersection_settings_and_audit_logs` |
| `REQ-011` | Master-Only Settings | `test_analytics_intersection_settings_and_audit_logs` |
| `REQ-012` | Master-Only Audit Logs | `test_analytics_intersection_settings_and_audit_logs` |
| `REQ-013` | WebUI Login, 8 Tabs & `.identity-pill` | `test_webui_login_rbac_tabs_and_identity_pill` |
| `REQ-014` | WebUI Breeze Surfaces, `fadeIn`, Viewports | `test_webui_breeze_surfaces_fadein_and_responsive_viewports` |
| `REQ-015` | Boot Key Canary & STDD Hygiene / CI | `test_encryption_key_canary_rejects_mismatched_key` |
