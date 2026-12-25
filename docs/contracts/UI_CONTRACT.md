# UI Contract — `simply_ip_vault`

Single source of truth for the vanilla HTML5/CSS3/JS dashboard under `static/` (`static/index.html`, `static/style.css`, `static/app.js`).

## 1. Visual System & Surfaces (KDE Plasma Breeze Dark)

- **Shared `:root` tokens:** `--bg-main: #232629`, `--bg-surface: #31363b`, `--bg-card: #31363b`, `--bg-input: #17191b`, `--text-main: #eff0f1`, `--text-muted: #bdc3c7`, `--accent: #1cdc9a`, `--highlight: #3daee9`, `--border: #4d5057`, `--danger: #e74c3c`, `--warning: #f39c12`.
- **Elevated card surfaces (`#login-screen .login-card`, `.modal-card`, `.modal-card-form`):**
  - `background-color: #383e45;` (`rgb(56, 62, 69)`)
  - `border: 1px solid #565b63;` (`rgb(86, 91, 99)`)
  - Form inputs inside cards use `--bg-input: #17191b`.
- **Offline asset & CSP invariant:** Zero external CDN fonts, stylesheets, scripts, `data:image/svg+xml` URIs, or inline `style=` HTML attributes (`tests/source_hygiene.rs`). Every HTTP response carries `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY`.
- **Reveal animation:** `@keyframes fadeIn` MUST remain **opacity-only** (`0 -> 1`, never animating `transform`, which breaks fixed-descendant stacking/hit-testing).

## 2. Layout & Responsive Viewports

- `.container`: `max-width: min(2400px, 96vw); width: 100%;` with responsive horizontal/vertical container padding (`--container-padding-x: clamp(1rem, 2.5vw, 3rem)`).
- Sticky header + tab bar wrapped in `#top-bar.top-bar`.
- **Zero horizontal overflow:** `document.documentElement.scrollWidth <= window.innerWidth` at both `1440x900` desktop and `390x844` mobile viewports.

## 3. Header Identity Pill (`#current-key-tier`)

Rendered by `enforceRBACUI()` using safe DOM node construction (`textContent`, never `innerHTML`):

```html
<span id="current-key-tier" class="identity-pill identity-pill-{master|parent|daughter}">
  <span class="identity-pill-dot"></span>
  <span>{MASTER|PARENT|DAUGHTER}</span>
  <span class="identity-pill-name">{profile.name}</span>
</span>
```

Keys table rows continue using `.badge.badge-tier.badge-tier-{master|parent|daughter}` (and never show tier badges on `view: "minimal"` rows).

## 4. Navigation Tabs & RBAC Visibility Matrix

`nav.tab-nav[role="tablist"]` pairs every `.tab-btn[data-tab]` with its panel (`.hidden` toggled by `enforceRBACUI()`):

| Tab | `data-tab` | Button ID | Master | Parent (`can_manage_keys`) | Bare Daughter |
| :--- | :--- | :--- | :--- | :--- | :--- |
| IP Records | `firewall` | — | Visible | Visible | Visible |
| IP Groups | `groups` | `#groups-tab-btn` | Visible | Visible | Hidden (`none`) |
| Statistiques & Récidive | `analytics` | `#analytics-tab-btn` | Visible | Hidden unless groups/create | Hidden unless groups/create |
| API Keys & Permissions | `keys` | `#keys-tab-btn` | Visible | Visible | Hidden (`none`) |
| Webhooks | `webhooks` | `#webhooks-tab-btn` | Visible | Hidden unless `can_manage_webhooks` | Hidden unless `can_manage_webhooks` |
| Executions | `executions` | `#executions-tab-btn` | Visible | Hidden unless `can_manage_webhooks` | Hidden unless `can_manage_webhooks` |
| System Settings | `settings` | `#settings-tab-btn` | Visible | Hidden (`none`) | Hidden (`none`) |
| Audit Logs | `audit` | `#audit-tab-btn` | Visible | Hidden (`none`) | Hidden (`none`) |

## 5. Modals-Above-Lists & Secret Reveal

- Primary openers (`#open-manage-ip`, `#btn-open-create-group`, `#btn-open-create-webhook`, `#btn-open-create-key`, `#btn-open-manage-rights`) sit above their tables and open `.modal-overlay` -> `.modal-card` dialogs (`#manage-ip-modal`, `#create-group-modal`, `#create-webhook-modal`, `#create-key-modal`, `#manage-rights-modal`).
- One-time key & signing secret modals (`#key-secret-modal`, `#secret-reveal-modal`, `#signing-secret-modal`) display values via `.key-reveal-value` single-line ellipsis truncation and copy actions.

## 6. Reverse-Proxy Subpath & Authentication Hygiene

- Login form exposes `#login-key`, `#login-secret`, and optional `#login-api-base`.
- Client separates `requestBase` (derived from `window.location.pathname`) from `signingBase` (`#login-api-base` override persisted in `localStorage`).
- Dashboard write payloads never send `is_master` on any `/api/keys*` route.
