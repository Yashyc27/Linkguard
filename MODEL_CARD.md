# LinkGuard Model Card (`v1.2.0`)

This model card documents the active LinkGuard phishing classifier trained in [src/linkguard/model_service.py](src/linkguard/model_service.py) and exported to [models/active/metadata.json](models/active/metadata.json).

## Model summary

- **Active version:** `v1.2.0`
- **Architecture:** `HybridUrlClassifier`, combining a scikit-learn `GradientBoostingClassifier` (`n_estimators=420`, `learning_rate=0.04`, `max_depth=4`, `min_samples_leaf=4`, `subsample=0.85`, weight `0.60`) on 28 structural URL features with a character n-gram (`char_wb`, 3 to 5 chars, max 6,000 features) `TfidfVectorizer` + `LogisticRegression(C=3.0)` pipeline (weight `0.40`).
- **Explainability:** Every prediction uses symmetric log-odds perturbations across the 28 structural features relative to the benign training median (`benign_reference`) to generate plain-English reason sentences, supplemented by text-pattern attribution when the n-gram model contributes strongly.
- **Decision thresholds:** `0.45` for `suspicious` warnings and `0.70` for `phishing` verdicts (configurable via `LINKGUARD_SUSPICIOUS_THRESHOLD` and `LINKGUARD_PHISHING_THRESHOLD`). Administrator allow and block list rules always override model predictions.

## Dataset sources

Training combined `11,955` deduplicated rows from [data/seed_urls.csv](data/seed_urls.csv) plus `1` resolved Admin Console feedback label (`11,956` samples total: `5,073` phishing and `6,883` benign):

| Source | Label | Count | Notes |
|---|---|---:|---|
| Tranco Top Sites (`tranco-list.eu`) | Benign (`0`) | 4,663 | Live top domains paired with varied benign subpaths |
| PhishTank (`data.phishtank.com`) | Phishing (`1`) | 1,500 | Verified live phishing submissions |
| Phishing.Database (`Phishing.Database`) | Phishing (`1`) | 1,500 | Active community-tracked phishing links |
| OpenPhish (`openphish.com`) | Phishing (`1`) | 286 | Live community phishing feed URLs |
| Enterprise seed & supplement | Mixed (`0`/`1`) | 3,935 | Deterministic multi-hyphen SaaS portals and targeted lookalike/evasion templates |
| Curated edge cases | Mixed (`0`/`1`) | 71 | 44 official SaaS logins and 27 high-risk brand lookalikes |
| Admin Console feedback | Benign (`0`) | 1 | Resolved staff report feedback |

No live phishing destination is ever fetched outside the SSRF-hardened Playwright sandbox.

## Held-out test metrics (`v1.2.0`)

Evaluation uses `StratifiedGroupKFold(n_splits=5)` grouped by registered domain so no domain appears in both training and test splits (`2,395` unseen test samples from the holdout fold):

| Metric | Suspicious cutoff (`0.45`) | Phishing cutoff (`0.70`) |
|---|---:|---:|
| Accuracy | 98.33% | - |
| Precision | 99.00% | 99.69% |
| Recall | 97.05% | 95.38% |
| F1 Score | 98.01% | - |
| ROC-AUC | 0.9979 | 0.9979 |
| False Positive Rate | 0.73% | 0.22% |

Confusion matrix at the `0.45` warning threshold (`2,395` held-out unseen domain samples):

| | Predicted Safe | Predicted Flagged |
|---|---:|---:|
| **Actual Benign (`1,378`)** | 1,368 (TN) | 10 (FP) |
| **Actual Phishing (`1,017`)** | 30 (FN) | 987 (TP) |

Top tree feature importances: `is_https` (`0.2664`), `high_risk_tld` (`0.1844`), `url_length` (`0.1422`), `hyphen_count` (`0.0752`), `path_length` (`0.0713`), `suspicious_token_count` (`0.0676`), `digit_ratio` (`0.0499`), and `is_free_hosting` (`0.0406`).

### Version progression

- `v0.1.0-baseline`: 6-feature `LogisticRegression` Day 1 baseline (`train_baseline`).
- `v1.0.0`: 20-feature `GradientBoostingClassifier` trained on `5,097` initial URLs. When benchmarked later on the expanded `11,301`-URL real-feed 5-fold CV, the baseline configuration scored `96.97%` accuracy, `98.68%` precision, `94.36%` recall, `96.46%` F1, and `0.9892` ROC-AUC.
- `v1.2.0`: Added 8 structural signals (`is_free_hosting`, `brand_in_path`, `path_depth`, `has_suspicious_script_ext`, `max_consonant_run`, `vowel_ratio`, `is_trusted_tld`, `is_official_brand`), Punycode IDN + confusable character folding, and character n-gram blending on `11,956` URLs, raising held-out ROC-AUC to `0.9979` and F1 to `0.9801` (with `99.69%` precision at `0.70`).

## Known weaknesses and limitations

- Bare compromised domains and opaque short links with no phishing tokens or lookalike names (for example `https://jeffshoub.com/` or `https://lnk.sk/ftv58`) cannot be distinguished reliably from URL text alone and depend on Admin Blocklist rules or optional sandboxed page inspection (`inspect_page=true`).
- Novel legitimate sites using non-ASCII Punycode IDNs or high-risk TLDs (such as `https://adguard-vpn.online/` or `https://xn--42cf7cgd7gxbd4m7c.cc/`) generated most of the 10 held-out false positives (`0.73%` FPR) and can be allowlisted cleanly by staff false-positive reports.
- Brand phishing hosted inside official third-party productivity tools (for example shared cloud documents) bypasses domain-level checks unless inspected in the sandboxed browser.
- Lexical scoring does not verify WHOIS domain age or TLS certificate issuer history, which keeps checks sub-millisecond and offline-capable at the trade-off of needing regular `linkguard retrain` updates from public threat feeds.
