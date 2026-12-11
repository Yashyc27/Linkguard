# LinkGuard Phishing Link Checker Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build LinkGuard, an installable single-server phishing link protection product featuring an explainable scikit-learn URL classifier, an SSRF-hardened Playwright sandboxed page inspector, a key-authenticated/rate-limited/cached REST API with allow/block list overrides, a Chromium Manifest V3 extension, an Admin Console, and a preview-before-activate retraining workflow.

**Architecture:** A single Python/FastAPI service (`uv`-managed, SQLite WAL storage) serves both the `/api/v1/*` REST API and the server-rendered Admin Console (`/admin/*`), keeping clean-machine installation down to one command with zero Node build pipeline. A Manifest V3 Chromium extension (`extension/`) loads unpacked directly in Chromium, intercepts link clicks and top-level navigations before visiting suspicious sites, displays plain-English reasons on a warning page, and lets staff trigger sandbox inspection or submit false-positive reports.

**Architecture Diagram:**

```mermaid
graph TD
    subgraph "Chromium Extension (MV3)"
        CS["content.js (Click Interceptor)"] --> BG["background.js (Service Worker + Cache + WebNav)"]
        BG --> WP["warning.html (Reasons + Sandbox + FP Report)"]
        BG --> POP["popup.html / options.html"]
    end

    subgraph "LinkGuard Server (FastAPI + SQLite)"
        API["REST API (/api/v1/check, /api/v1/reports)"] --> SEC["Auth + Rate Limiter + Versioned TTL Cache"]
        SEC --> SVC["LinkChecker Service"]
        SVC --> DB["SQLite (Lists, Verdicts, Reports, Models, Keys)"]
        SVC --> FEAT["URL Feature Extractor + Brand Lookalike"]
        FEAT --> ML["GradientBoostingClassifier + Log-Odds Explainer"]
        SVC --> SBX["Playwright Sandboxed Inspector (SSRF Guard)"]
        ADMIN["Admin Console (/admin/* SSR UI)"] --> DB
        CLI["CLI (linkguard serve / retrain / model)"] --> ML
        CLI --> FEEDS["Console Feedback + Public Feeds"]
    end

    BG -->|X-API-Key HTTPS/HTTP| API
```

**Tech Stack:** Python 3.13 (`uv`), FastAPI, Uvicorn, Jinja2, SQLite3 (stdlib), scikit-learn, joblib, tldextract (offline snapshot), Playwright (headless Chromium), Chromium Manifest V3 (vanilla JS/HTML/CSS), pytest, httpx, Node `node:test`.

## Global Constraints

- Clean-machine installability: runnable from `README.md` on Windows/macOS/Linux without requiring Docker (optional `Dockerfile`/`docker-compose.yml` provided for container deployments).
- Offline-ready defaults: ships with `data/seed_urls.csv` and pre-trained `models/active/` so predictions work immediately after install with no external network fetch.
- Sandboxed fetching only: `sandbox.py` must block private/loopback/link-local/reserved IPs (IPv4 & IPv6) on initial resolution and every Playwright sub-request/redirect, isolate ephemeral incognito contexts, disable downloads/permissions, and enforce strict timeouts and payload limits.
- Auth boundaries: extension `X-API-Key` (`role=extension`) may only call check/report/health endpoints; admin actions require authenticated admin session cookie or admin API key.
- Instant list overrides: allowlist and blocklist updates increment `list_version` so cached verdicts never hide rule changes.

## Review Focus

- `https://login.microsoftonline.com/common/oauth2/authorize` and `https://accounts.google.com/signin` (official brand login URLs must classify as `safe`, not false-positive on `login`/`signin`).
- `https://login.microsoft.com.evil-verify.top/auth` and `https://xn--pypal-4ve.com/signin` (subdomain brand impersonation, homoglyphs, punycode must flag high risk with clear plain-English explanations).
- `http://127.0.0.1:8000/admin` or `http://169.254.169.254/latest/meta-data` passed with `inspect_page=true` (sandbox must refuse private/loopback/metadata SSRF before launching or inside route hooks).
- Allowlist/blocklist precedence + cache invalidation (URL cached as `phishing` immediately returns `safe` with `verdict_source="allowlist"` after rule added, without waiting for TTL).
- Retraining preview safety (running `retrain` saves a `staged` candidate model and shows side-by-side metrics while keeping the currently `active` model untouched until explicit activation).

---

### Task 1: Project Scaffolding, Git Init & Configuration

**Files:**
- Create: `pyproject.toml`, `.python-version`, `.gitignore`, `.env.example`, `src/linkguard/__init__.py`, `src/linkguard/config.py`
- Test: `tests/test_config.py`

**Interfaces:**
- Produces: `Settings` dataclass and `get_settings(base_dir: Path | None = None) -> Settings` in `src/linkguard/config.py`

- [ ] **Step 1:** Initialize git repo (`git init -b main`), create `.gitignore`, `.python-version` (`3.13`), `.env.example`, and `pyproject.toml` with package entry point `linkguard = "linkguard.cli:main"`.
- [ ] **Step 2:** Write failing test in `tests/test_config.py` verifying env overrides, default paths, and data dir resolution; run `uv run pytest tests/test_config.py` to watch fail.
- [ ] **Step 3:** Implement `src/linkguard/config.py` (`Settings`, `get_settings`).
- [ ] **Step 4:** Verify `uv sync` + `uv run pytest tests/test_config.py` pass; commit.

---

### Task 2: SQLite Persistence Layer & Security Primitives

**Files:**
- Create: `src/linkguard/db.py`, `src/linkguard/security.py`
- Test: `tests/test_db_and_security.py`

**Interfaces:**
- Consumes: `Settings`
- Produces:
  - `Database(db_path: Path)` with methods for `init_schema()`, `ensure_bootstrap_credentials(...)`, `verify_api_key(raw_key)`, `create_api_key(...)`, `revoke_api_key(...)`, `authenticate_admin(...)`, `add_rule(...)`, `delete_rule(...)`, `list_rules(...)`, `match_rule(url, canonical_url, domain)`, `record_verdict(...)`, `query_verdicts(...)`, `top_flagged_domains(...)`, `create_report(...)`, `list_reports(...)`, `resolve_report(...)`, `record_model_version(...)`, `activate_model(...)`, `list_model_versions(...)`, `get_state(key)`, `get_training_feedback()`
  - `SlidingWindowRateLimiter`, `TTLCache`, `SessionSigner` in `src/linkguard/security.py`

- [ ] **Step 1:** Write failing tests in `tests/test_db_and_security.py` for schema init, bootstrap credential creation, allow/block rule matching (exact URL, exact domain, subdomain suffix), list_version incrementing, PBKDF2 password hashing, API key role check, sliding window rate limit 429 behavior, and TTL cache key isolation.
- [ ] **Step 2:** Run pytest to verify failure.
- [ ] **Step 3:** Implement `src/linkguard/db.py` and `src/linkguard/security.py`.
- [ ] **Step 4:** Run pytest to verify pass; commit.

---

### Task 3: URL Canonicalizer, Feature Extractor & Plain-English Explainer

**Files:**
- Create: `src/linkguard/features.py`, `src/linkguard/explain.py`
- Test: `tests/test_features.py`, `tests/test_explain.py`

**Interfaces:**
- Produces:
  - `FEATURE_NAMES: list[str]` (20 features)
  - `ParsedURL` & `extract_url_features(url: str) -> tuple[list[float], dict[str, Any]]` in `src/linkguard/features.py`
  - `explain_prediction(model: Any, features: list[float], context: dict[str, Any], reference: list[float], score: float, verdict: str) -> list[dict[str, Any]]` in `src/linkguard/explain.py`

- [ ] **Step 1:** Write failing tests in `tests/test_features.py` covering canonicalization, offline `tldextract`, IPv4/hex-IP/IPv6 detection, punycode `xn--`, entropy, suspicious tokens, `@` authority trick, shortener detection, brand lookalikes (`rnicrosoft`, `paypa1`, `microsft`) vs official brand domains (`login.microsoftonline.com`, `accounts.google.com`, `loom.com` not falsely matching `zoom`), and subdomain brand impersonation (`login.microsoft.com.evil.top`).
- [ ] **Step 2:** Write failing tests in `tests/test_explain.py` ensuring plain-English non-expert sentences are produced from actual model log-odds contributions without mentioning internal feature variable names.
- [ ] **Step 3:** Implement `src/linkguard/features.py` and `src/linkguard/explain.py`.
- [ ] **Step 4:** Run pytest on both files to verify pass; commit.

---

### Task 4: Seed Dataset, Gradient Boosting Model & Retraining Pipeline

**Files:**
- Create: `src/linkguard/feeds.py`, `src/linkguard/model_service.py`, `data/seed_urls.csv`, `data/sample_public_feed.txt`, `models/active/model.joblib`, `models/active/metadata.json`
- Test: `tests/test_model_and_retrain.py`

**Interfaces:**
- Consumes: `features.py`, `db.py`
- Produces:
  - `build_seed_dataset(output_path: Path)` and `load_public_feed(source: str)` in `src/linkguard/feeds.py`
  - `ModelManager(models_dir: Path, db: Database)` with `train_candidate(...)`, `activate_model(version: str)`, `predict(url: str)`, `active_metadata()` in `src/linkguard/model_service.py`

- [ ] **Step 1:** Write failing tests in `tests/test_model_and_retrain.py` verifying training/evaluation metrics (accuracy/precision/recall/F1/ROC-AUC), staging a candidate WITHOUT overwriting active model, verifying official brand login URLs stay `safe` while phishing lookalikes/IP/punycode flag `phishing`/`suspicious`, and verifying console feedback + feed ingestion updates candidate dataset counts.
- [ ] **Step 2:** Run pytest to verify failure.
- [ ] **Step 3:** Implement `src/linkguard/feeds.py` and `src/linkguard/model_service.py`, generate `data/seed_urls.csv` (~2,400 realistic URLs) and `data/sample_public_feed.txt`, and train initial `models/active/` artifact.
- [ ] **Step 4:** Run pytest to verify pass and check realistic classification on edge cases; commit.

---

### Task 5: SSRF-Hardened Sandboxed Headless Browser Inspector

**Files:**
- Create: `src/linkguard/sandbox.py`
- Test: `tests/test_sandbox.py`

**Interfaces:**
- Produces: `SandboxInspectionResult`, `validate_public_url(url: str)`, `analyze_page_signals(...)`, `SandboxedBrowserInspector.inspect(url: str) -> SandboxInspectionResult` in `src/linkguard/sandbox.py`

- [ ] **Step 1:** Write failing tests in `tests/test_sandbox.py` for SSRF rejection (`127.0.0.1`, `localhost`, `10.0.0.1`, `169.254.169.254`, `::1`, non-HTTP schemes, DNS resolving to private IP), DOM signal extraction (password form + brand title mismatch + external form action domain -> high risk bonus & plain-English sentences), and Playwright ephemeral context interception.
- [ ] **Step 2:** Run pytest to verify failure.
- [ ] **Step 3:** Install Chromium via `uv run playwright install chromium` and implement `src/linkguard/sandbox.py`.
- [ ] **Step 4:** Run pytest to verify pass; commit.

---

### Task 6: Core LinkChecker Service, REST API & CLI

**Files:**
- Create: `src/linkguard/service.py`, `src/linkguard/app.py`, `src/linkguard/cli.py`
- Test: `tests/test_api_and_cli.py`

**Interfaces:**
- Consumes: `Database`, `ModelManager`, `SandboxedBrowserInspector`, `SlidingWindowRateLimiter`, `TTLCache`, `SessionSigner`
- Produces:
  - `LinkCheckerService.check_url(url, inspect_page=False, client_source="api", api_key_id=None)`
  - FastAPI endpoints: `GET /health`, `POST /api/v1/check`, `POST /api/v1/reports`, admin JSON endpoints `/api/v1/admin/*`
  - CLI commands: `linkguard serve`, `linkguard retrain`, `linkguard model list|activate`, `linkguard keys create|list|revoke`

- [ ] **Step 1:** Write failing tests in `tests/test_api_and_cli.py` for auth (`401`/`403`, extension key cannot access admin routes), rate limiting (`429` + `Retry-After`), cache hit + immediate invalidation on allow/block update, allowlist/blocklist overrides, FP report submission, and CLI `retrain` preview-before-activation.
- [ ] **Step 2:** Run pytest to verify failure.
- [ ] **Step 3:** Implement `src/linkguard/service.py`, `src/linkguard/app.py`, and `src/linkguard/cli.py`.
- [ ] **Step 4:** Run pytest to verify pass; commit.

---

### Task 7: Admin Console Web Interface (SSR + Progressive JS)

**Files:**
- Create: `src/linkguard/templates/{base,login,verdicts,domains,lists,reports,models,keys}.html`, `src/linkguard/static/{admin.css,admin.js}`
- Modify: `src/linkguard/app.py` (add `/`, `/login`, `/logout`, `/admin*` HTML routes + CSRF protection on form posts)
- Test: `tests/test_admin_ui.py`

**Interfaces:**
- Consumes: `LinkCheckerService`, `Database`, `ModelManager`, `SessionSigner`

- [ ] **Step 1:** Read `impeccable/reference/craft-floor.md` checklist and write failing tests in `tests/test_admin_ui.py` covering unauthenticated redirect to `/login`, login + session cookie + CSRF validation, rendering all 6 admin pages (verdicts, domains, lists, reports, models, keys), inline URL check, list add/delete, FP resolution (approve->allowlist & dismiss), and candidate retrain preview + activation.
- [ ] **Step 2:** Run pytest to verify failure.
- [ ] **Step 3:** Implement templates, CSS, JS, and FastAPI HTML routes.
- [ ] **Step 4:** Run pytest to verify pass; commit.

---

### Task 8: Chromium Manifest V3 Browser Extension

**Files:**
- Create: `extension/manifest.json`, `extension/shared.js`, `extension/background.js`, `extension/content.js`, `extension/warning.{html,css,js}`, `extension/popup.{html,css,js}`, `extension/options.{html,js}`, `extension/icons/icon{16,48,128}.png`
- Test: `tests/test_extension_logic.mjs`

**Interfaces:**
- Consumes: REST API `POST /api/v1/check`, `POST /api/v1/reports`, `GET /health`

- [ ] **Step 1:** Write failing Node unit tests in `tests/test_extension_logic.mjs` for `extension/shared.js` (HTTP/HTTPS URL filtering, ignoring internal/server origins, cache expiration, warning vs block payload normalization, bypass token matching).
- [ ] **Step 2:** Run `node --test tests/test_extension_logic.mjs` to verify failure.
- [ ] **Step 3:** Implement `extension/shared.js`, `manifest.json`, `background.js`, `content.js`, `warning.*`, `popup.*`, `options.*`, and generate clean PNG icons.
- [ ] **Step 4:** Run `node --test tests/test_extension_logic.mjs` to verify pass; commit.

---

### Task 9: Packaging, Docker Compose, Release Artifacts, README/CHANGELOG & Full Verification

**Files:**
- Create: `README.md`, `CHANGELOG.md`, `Dockerfile`, `docker-compose.yml`, `scripts/package_release.py`, `tests/test_e2e_browser.py`
- Output: `dist/linkguard-extension-v0.1.0.zip`, `dist/linkguard-v0.1.0.zip`

- [ ] **Step 1:** Write `tests/test_e2e_browser.py` launching the real LinkGuard server + real Playwright Chromium with `--load-extension=...`:
  - Verify Admin Console renders cleanly across desktop (`1280px`) and mobile (`375px`) with zero console errors, all tabs work, and screenshots look clean.
  - Verify clicking a phishing link in a test web page triggers `warning.html` with plain-English reasons, and submitting a false-positive report shows up in Admin Console!
- [ ] **Step 2:** Write `README.md` (install, configure, use, troubleshoot, uninstall + clean-machine install test instructions), `CHANGELOG.md`, `Dockerfile`, `docker-compose.yml`, and `scripts/package_release.py` (packages extension zip + full versioned source/release zip).
- [ ] **Step 3:** Run FULL test suite (`uv run pytest -v` + `node --test tests/test_extension_logic.mjs`), clean-machine install verification from README steps into a fresh temp venv/dir, package `dist/` artifacts, and inspect screenshots visually with `read_file`.
- [ ] **Step 4:** Final git commit & clean-tree verification (`git status`).
