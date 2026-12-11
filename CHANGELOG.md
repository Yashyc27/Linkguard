# Changelog

All notable changes to LinkGuard are documented in this file.

## [0.1.0] - 2026-12-03

### Added

- Collected OpenPhish, PhishTank, Phishing.Database, and Tranco top-sites URLs alongside curated login/typosquat test samples into `data/seed_urls.csv` (`11,955` rows), designed the SQLite schema (`urls`, `verdicts`, `lists`, `reports`, `model_versions`, `api_keys`, `admin_users`), and built the initial FastAPI service.
- Implemented 28 URL feature extractors (`extract_url_features`), domain-grouped `HybridUrlClassifier` training (`GradientBoostingClassifier` + `TfidfVectorizer(char_wb)` logistic ensemble, promoted as `v1.2.0`), plain-English explanation generation (`explain_prediction`), allow/block overrides, and versioned TTL caching.
- Built the Chromium Manifest V3 extension (`extension/`) with link interception, warning page (`warning.html`), quick-check popup, and settings page, alongside the Admin Console (`/admin`) covering Verdict History, Flagged Domains, Allow & Block Lists, Staff Reports, Model & Retraining, and API Keys.
- Added `Dockerfile`, `docker-compose.yml`, `.env.example`, scoped API key auth, request and sandbox rate limits, CSRF and session revocation protections, Playwright sandboxed fetch with DNS-pinning and redirect SSRF validation, CLI subcommands (`serve`, `train`, `retrain`, `model`, `keys`), and `scripts/package_release.py`.
- Tuned `suspicious_threshold` (`0.45`) and `phishing_threshold` (`0.70`) on the held-out unseen domain split, improved Admin Console accessibility and extension warning copy, ran clean-machine release installation checks, and built versioned release zips in `dist/`.
