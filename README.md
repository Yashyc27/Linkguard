# LinkGuard phishing link checker

LinkGuard checks web links before staff open them and gives IT administrators one dashboard to review detections, maintain allow and block lists, handle false-positive reports, and retrain the classifier.

## What is included

- Explainable URL classifier combining a scikit-learn `GradientBoostingClassifier` on 28 URL features with a character n-gram logistic model (`HybridUrlClassifier`). Evaluates URL length, character entropy, consonant runs and vowel ratio, free-hosting platforms, suspicious login/urgency and multilingual tokens, Punycode IDN decoding + homoglyph brand lookalikes (Damerau-Levenshtein), high-risk TLDs, raw IP hosts, `@` redirection syntax, and subdomain/path depth, returning plain-English reasons for each check.
- Optional sandboxed page inspection via Playwright Chromium. Launches an isolated ephemeral context with private-IP and SSRF blocking across direct requests, DNS lookups, and redirects, plus disabled downloads and strict timeouts to inspect page titles and credential-harvesting forms safely.
- FastAPI REST API and SQLite WAL storage with scoped API keys (`extension` and `admin`), sliding-window request and sandbox rate limits (`429` with `Retry-After`), and versioned TTL caching that invalidates immediately when allow/block rules or active models change.
- Chromium Manifest V3 extension (`extension/`) that intercepts clicked links and top-level navigations before opening flagged destinations, shows plain-English reasons on a warning screen, lets staff run a sandbox check or report a false positive, and provides a quick-check toolbar popup.
- Admin Console (`/admin`) with session cookies, CSRF tokens, Verdict History, Top Flagged Domains, Allow & Block Lists, Staff False-Positive Reports, Model Metrics & Retraining, and API Keys.
- Staged retraining CLI (`linkguard retrain`) that combines seed URLs, Admin Console overrides, staff reports, and public feeds, evaluates against unseen domain groups, compares held-out metrics side-by-side with the active model, and waits for approval before activating.

## Install on a clean computer

### Option A: Native Python install (Windows, macOS, Linux)

Prerequisites:
- Python 3.11+ (verified on Python 3.14.8)
- `uv` (recommended) or standard `pip`
- Chromium, Google Chrome, or Microsoft Edge for the browser extension

1. Unpack the release archive or clone the repository and enter the directory:

```bash
cd linkguard-v0.1.0
```

2. Create a virtual environment with your system Python and install LinkGuard:

```bash
python -m venv .venv
```

On Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
uv pip install -e .
```

On macOS or Linux:

```bash
source .venv/bin/activate
uv pip install -e .
```

If you do not have `uv` installed, run `pip install -e .` inside the activated `.venv`.

3. Install Playwright's headless Chromium browser for optional sandboxed page fetches:

```bash
playwright install chromium
```

On Linux servers, run `playwright install --with-deps chromium` so required shared system libraries are installed.

4. Start the server:

```bash
linkguard serve
```

On Windows systems with Smart App Control enabled, invoke LinkGuard through Python directly if `.exe` script wrappers are blocked:

```powershell
python -m linkguard serve
```

On first launch, LinkGuard initializes `data/linkguard.db`, loads the pre-trained model from `models/active/`, prints initial credentials to the terminal, and writes a backup notice to `data/first_run_credentials.txt`.

- Admin Console: `http://127.0.0.1:8000/admin`
- API Health check: `http://127.0.0.1:8000/health`

### Option B: Docker Compose (Linux and server deployments)

Prerequisites: Docker Engine and Docker Compose v2.

```bash
cp .env.example .env
# Optional: set LINKGUARD_ADMIN_PASSWORD and LINKGUARD_EXTENSION_KEY in .env
docker compose up -d --build
```

Read initial generated credentials from the container logs if you did not set them in `.env`:

```bash
docker compose logs linkguard
```

## Configure

### Server environment variables

Copy `.env.example` to `.env` before starting if you want to pin credentials or tune thresholds and limits:

| Variable | Default | Purpose |
|---|---|---|
| `LINKGUARD_HOST` | `127.0.0.1` | Bind address (`0.0.0.0` for LAN access) |
| `LINKGUARD_PORT` | `8000` | HTTP listen port |
| `LINKGUARD_ADMIN_USER` | `admin` | Initial Admin Console username |
| `LINKGUARD_ADMIN_PASSWORD` | Auto-generated | Initial Admin Console password |
| `LINKGUARD_EXTENSION_KEY` | Auto-generated | Initial `extension` API key (`lg_ext_...`) |
| `LINKGUARD_SESSION_SECRET` | Auto-generated | HMAC signing secret for admin session cookies |
| `LINKGUARD_RATE_LIMIT_PER_MIN` | `120` | Requests per minute per API key |
| `LINKGUARD_SANDBOX_RATE_LIMIT_PER_MIN` | `10` | Uncached sandbox page fetches per minute per API key |
| `LINKGUARD_CACHE_TTL_SECONDS` | `300` | Verdict cache lifetime in seconds |
| `LINKGUARD_SANDBOX_ENABLED` | `true` | Enable optional Playwright sandboxed page fetch |
| `LINKGUARD_SANDBOX_TIMEOUT_MS` | `6000` | Navigation timeout for sandboxed page fetch |
| `LINKGUARD_PHISHING_THRESHOLD` | `0.70` | Probability cutoff for a `phishing` verdict |
| `LINKGUARD_SUSPICIOUS_THRESHOLD` | `0.45` | Probability cutoff for a `suspicious` warning |

Once you have signed in and copied your extension API key, delete `data/first_run_credentials.txt`.

### Install and pair the Chromium extension

1. Open Chromium, Google Chrome, or Microsoft Edge and navigate to `chrome://extensions`.
2. Turn on Developer mode in the top right.
3. Click "Load unpacked" and select `extension/` (or extract `dist/linkguard-extension-v0.1.0.zip` and select the extracted folder).
4. Open the extension Options page via extension details or the toolbar popup's Settings link.
5. Set "LinkGuard server URL" to `http://127.0.0.1:8000` (or your server URL) and paste your `lg_ext_...` key into "Extension API key".
6. Click "Save settings", then "Test connection" to confirm `Connected. Active model: v1.2.0`.

## Use

### Staff browser workflow

Clicking links in webmail, chat apps, or web pages checks the destination through `POST /api/v1/check` before loading. Flagged destinations open `warning.html` showing the domain, risk score, and plain-English reasons. Staff can go back to safety, inspect the page safely in the server's isolated sandbox, report a false positive with an optional note for IT, or continue anyway when the destination is not hard-blocked by an Admin Blocklist rule.

### Administrator console and CLI

Inside `/admin`, administrators can manage six views:

- **Verdict History** records timestamp, user or API key client, risk score, and plain-English reasons for every check, lets you test URLs manually with or without sandbox inspection, and lets you allow or block domains in one click.
- **Flagged Domains** ranks top phishing and suspicious domains by check volume and peak risk score.
- **Allow & Block Lists** manages exact URL rules or domain rules (`example.com` covers `*.example.com`). Saving or removing a rule bumps `list_version` and invalidates cached verdicts immediately.
- **Staff Reports** resolves open false-positive submissions with "Approve & allowlist" or "Confirm phishing", turning both decisions into labeled retraining feedback.
- **Model & Retraining** displays held-out accuracy, precision, recall, F1, ROC-AUC, false-positive rate, confusion matrix, and feature weights, plus candidate retraining and activation or rollback (see [MODEL_CARD.md](MODEL_CARD.md) for dataset sources, evaluation metrics, and known weaknesses).
- **API Keys** issues or revokes scoped `extension` and `admin` keys.

Quick check via `curl`:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: lg_ext_your_key_here" \
  -d '{"url": "http://rnicrosoft-security-alert.xyz/login/verify", "inspect_page": false}'
```

Stage and activate a candidate model from the CLI:

```bash
# Stage using console feedback plus snapshot and live public feeds
linkguard retrain --use-default-feeds

# Stage non-interactively and review metrics in /admin/models
linkguard retrain --feed https://openphish.com/feed.txt --stage-only

# List and promote or roll back model versions
linkguard model list
linkguard model activate <version>
```

Manage API keys from the CLI:

```bash
linkguard keys list
linkguard keys create --name "Finance Team" --role extension
linkguard keys revoke <key-id>
```

## Development and tests

```bash
# Python unit, integration, sandbox, and Playwright Admin Console tests
pytest -v

# Chromium extension shared logic tests
node --test tests/test_extension_logic.mjs

# Package dist/linkguard-extension-v0.1.0.zip and dist/linkguard-v0.1.0.zip
python scripts/package_release.py
```

## Troubleshooting

### Windows `os error 4551` blocks `.venv\Scripts\python.exe` or `linkguard.exe`

Create the environment with system Python (`python -m venv .venv`) rather than letting `uv sync` download an untrusted Python binary, install packages with `uv pip install -e .` or `pip install -e .`, and invoke commands via `python -m linkguard ...`.

### Extension status shows "Needs API key" or "Server offline"

Confirm `linkguard serve` is running, open Extension Settings, enter your `lg_ext_...` key from initial logs or API Keys, and click "Test connection".

### Sandboxed fetch reports a private or local IP block

LinkGuard enforces SSRF checks against `localhost`, loopback, RFC1918 subnets, CGNAT, IPv6 local addresses, cloud metadata (`169.254.169.254`), non-HTTP redirects, and oversized responses.

### HTTP 429 Too Many Requests during bulk API testing

Increase `LINKGUARD_RATE_LIMIT_PER_MIN` or `LINKGUARD_SANDBOX_RATE_LIMIT_PER_MIN` in `.env` and restart the server.

### Playwright fails inside a Linux container

Confirm `LINKGUARD_SANDBOX_NO_SANDBOX=true` is enabled (set by default in `Dockerfile` and `docker-compose.yml`).

## Uninstall

1. Stop the server (`Ctrl+C`, or `docker compose down -v` to remove containers and persistent volumes).
2. Open `chrome://extensions` in Chromium and click Remove on LinkGuard.
3. Delete the LinkGuard project directory, including `.venv/` and `data/`.
