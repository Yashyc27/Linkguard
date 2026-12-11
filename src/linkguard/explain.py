"""Model-faithful per-feature contribution attribution and plain-English reason sentences."""

from __future__ import annotations

from typing import Any

import numpy as np

from linkguard.features import FEATURE_NAMES

_LABELS: dict[str, str] = {
    "brand_lookalike_score": "Brand Lookalike",
    "brand_in_subdomain": "Brand Name in Subdomain",
    "has_ip_host": "Raw IP Address Host",
    "has_punycode": "Punycode / Hidden Characters",
    "has_at_symbol": "@ Symbol Redirection Trick",
    "high_risk_tld": "High-Risk Domain Ending",
    "suspicious_token_count": "Login or Urgent Action Words",
    "subdomain_depth": "Deeply Nested Subdomains",
    "domain_entropy": "Random-Looking Domain Name",
    "hyphen_count": "Multiple Hyphens in Domain",
    "digit_ratio": "Heavy Use of Digits in Domain",
    "url_length": "Unusually Long Web Address",
    "hostname_length": "Long Domain Name",
    "path_length": "Long Link Path",
    "query_length": "Long Tracking/Query Parameters",
    "is_https": "Unencrypted HTTP Connection",
    "non_standard_port": "Unusual Server Port",
    "percent_encoding_count": "Encoded Characters in Address",
    "is_shortener": "Shortened Link Hiding Destination",
    "special_delim_count": "Complex Link Parameters",
    "is_free_hosting": "Free Web Hosting Subdomain",
    "brand_in_path": "Brand Name Inside Link Path",
    "path_depth": "Deeply Nested Link Path",
    "has_suspicious_script_ext": "Suspicious Login Script File",
    "max_consonant_run": "Unusual Domain Spelling",
    "vowel_ratio": "Low-Vowel Domain Name",
    "is_trusted_tld": "Government / Academic Domain",
    "is_official_brand": "Official Brand Domain",
}


def _model_log_odds(model: Any, matrix: np.ndarray) -> np.ndarray:
    if hasattr(model, "decision_function"):
        raw = np.asarray(model.decision_function(matrix), dtype=float)
        return raw.reshape(-1)
    probs = np.clip(np.asarray(model.predict_proba(matrix), dtype=float)[:, 1], 1e-6, 1.0 - 1e-6)
    return np.log(probs / (1.0 - probs))


_BRAND_DISPLAY: dict[str, str] = {
    "paypal": "PayPal",
    "docusign": "DocuSign",
    "github": "GitHub",
    "linkedin": "LinkedIn",
    "wellsfargo": "Wells Fargo",
    "bankofamerica": "Bank of America",
    "intuit": "Intuit / QuickBooks",
    "cloudflare": "Cloudflare",
    "microsoft": "Microsoft",
    "google": "Google",
    "apple": "Apple",
    "amazon": "Amazon",
    "okta": "Okta",
    "slack": "Slack",
    "dropbox": "Dropbox",
    "zoom": "Zoom",
    "adobe": "Adobe",
    "netflix": "Netflix",
    "chase": "Chase",
    "stripe": "Stripe",
    "salesforce": "Salesforce",
    "atlassian": "Atlassian",
    "coinbase": "Coinbase",
    "binance": "Binance",
    "facebook": "Facebook / Meta",
    "fedex": "FedEx",
    "ups": "UPS",
    "dhl": "DHL",
}


def brand_display_name(raw: str | None) -> str:
    if not raw:
        return "a known company"
    return _BRAND_DISPLAY.get(raw.lower(), raw.title())


def _render_risk_sentence(feature: str, ctx: dict[str, Any]) -> str:
    host = ctx.get("hostname", "this address")
    reg = ctx.get("registered_domain", host)
    tld = ctx.get("tld", "")
    if feature == "brand_lookalike_score":
        brand = brand_display_name(ctx.get("matched_brand"))
        return f"The domain '{reg}' closely mimics '{brand}', a common lookalike login tactic."
    if feature == "brand_in_subdomain":
        brand = brand_display_name(ctx.get("subdomain_brand"))
        return f"The link places '{brand}' at the front of the address while the real destination is '{reg}'."
    if feature == "has_ip_host":
        return f"The address points directly to an IP number ({host}) instead of a registered company domain."
    if feature == "has_punycode":
        return "The domain uses Punycode encoding, which can disguise lookalike letters."
    if feature == "has_at_symbol":
        return "The address contains an '@' symbol, which browsers use to discard everything before '@' and send you elsewhere."
    if feature == "high_risk_tld":
        if tld:
            return f"It uses a '.{tld}' domain ending that is frequently abused for temporary phishing sites."
        return "It uses a domain ending frequently seen on temporary phishing sites."
    if feature == "suspicious_token_count":
        tokens = ", ".join(f"'{t}'" for t in (ctx.get("suspicious_tokens") or [])[:4])
        count = int(ctx.get("suspicious_token_count", 0))
        noun = "word" if count == 1 else "words"
        detail = f" ({tokens})" if tokens else ""
        return f"The link includes {count} sign-in or urgency {noun}{detail} commonly seen in fake login pages."
    if feature == "subdomain_depth":
        depth = ctx.get("subdomain_depth", 0)
        return f"The address stacks {depth} extra sub-levels in front of the real domain '{reg}'."
    if feature == "domain_entropy":
        return f"The domain '{reg}' looks randomly generated instead of a recognizable company name."
    if feature == "hyphen_count":
        hyphens = ctx.get("hyphen_count", 0)
        return f"The domain uses {hyphens} hyphens, a pattern common in lookalike domains."
    if feature == "digit_ratio":
        return "The domain mixes an unusual number of digits into its name, often to imitate letters."
    if feature == "url_length":
        return f"The link is unusually long ({ctx.get('url_length', 0)} characters), which can hide the true destination."
    if feature == "hostname_length":
        return f"The site name itself is unusually long ({ctx.get('hostname_length', 0)} characters)."
    if feature == "path_length":
        return "The link includes an unusually long path that can obscure the destination."
    if feature == "query_length":
        return "The link carries unusually long tracking or redirect parameters."
    if feature == "special_delim_count":
        return "The web address contains unusually complex tracking parameters or nested redirects."
    if feature == "is_https":
        return "The link uses unencrypted HTTP instead of HTTPS, so entered details travel without encryption."
    if feature == "non_standard_port":
        return f"The link connects on an unusual network port (:{ctx.get('port')}) instead of standard web traffic."
    if feature == "percent_encoding_count":
        return "The address hides characters with percent-encoding, which can obscure the destination."
    if feature == "is_shortener":
        return f"It uses a link shortener ({reg}) that hides where the link actually goes."
    if feature == "is_free_hosting":
        return f"The link is hosted on a free publishing platform ('{host}') commonly used for throwaway phishing pages."
    if feature == "brand_in_path":
        brand = brand_display_name(ctx.get("path_brand"))
        return f"The link path mentions '{brand}' even though this site is hosted on '{reg}'."
    if feature == "path_depth":
        depth = int(ctx.get("path_depth", 0))
        return f"The link passes through {depth} nested path segments, which can conceal fake login pages."
    if feature == "has_suspicious_script_ext":
        return "The link targets a script or static login file pattern commonly used by credential-stealing kits."
    if feature == "max_consonant_run":
        return f"The domain name ('{reg}') uses an unusual string of consonants typical of auto-generated sites."
    if feature == "vowel_ratio":
        return f"The domain name ('{reg}') contains very few vowels, which often indicates an auto-generated phishing domain."
    return "The link structure matches patterns commonly seen in phishing campaigns."


def _is_feature_actually_risky(feature: str, value: float, ctx: dict[str, Any]) -> bool:
    if feature in ("is_trusted_tld", "is_official_brand"):
        return False
    if feature == "is_https":
        return value < 0.5
    if feature == "vowel_ratio":
        return value <= 0.18
    if feature in {
        "brand_lookalike_score",
        "brand_in_subdomain",
        "has_ip_host",
        "has_punycode",
        "has_at_symbol",
        "high_risk_tld",
        "non_standard_port",
        "is_shortener",
        "is_free_hosting",
        "brand_in_path",
        "has_suspicious_script_ext",
    }:
        return value > 0.0
    if feature == "path_depth":
        return value >= 5.0
    if feature == "max_consonant_run":
        return value >= 5.0
    if feature == "suspicious_token_count":
        return value >= 1.0
    if feature == "subdomain_depth":
        return value >= 2.0
    if feature == "hyphen_count":
        return value >= 2.0
    if feature == "url_length":
        return value >= 75.0
    if feature == "hostname_length":
        return value >= 28.0
    if feature == "path_length":
        return value >= 45.0
    if feature == "query_length":
        return value >= 50.0
    if feature == "special_delim_count":
        return value >= 4.0
    if feature == "domain_entropy":
        return value >= 3.4
    if feature == "digit_ratio":
        return value >= 0.15
    if feature == "percent_encoding_count":
        return value >= 2.0
    return value > 0.0


def explain_prediction(
    *,
    model: Any,
    features: list[float],
    context: dict[str, Any],
    reference: list[float],
    score: float,
    verdict: str,
    max_reasons: int = 5,
) -> list[dict[str, Any]]:
    """Compute symmetric log-odds feature attributions and map top signals to plain sentences."""
    x = np.asarray(features, dtype=float)
    base = np.asarray(reference, dtype=float)
    n = len(FEATURE_NAMES)

    # Batch: [x, base, x_with_i_from_base (n), base_with_i_from_x (n)]
    batch = np.vstack(
        [
            x.reshape(1, n),
            base.reshape(1, n),
            np.repeat(x.reshape(1, n), n, axis=0),
            np.repeat(base.reshape(1, n), n, axis=0),
        ]
    )
    for i in range(n):
        batch[2 + i, i] = base[i]
        batch[2 + n + i, i] = x[i]

    logits = _model_log_odds(model, batch)
    fx = logits[0]
    fbase = logits[1]

    contributions: list[tuple[int, float]] = []
    for i in range(n):
        diff_from_x = fx - logits[2 + i]
        diff_from_base = logits[2 + n + i] - fbase
        attr = 0.5 * (diff_from_x + diff_from_base)
        contributions.append((i, float(attr)))

    if verdict in ("phishing", "suspicious"):
        ranked = sorted(
            (
                (idx, contrib)
                for idx, contrib in contributions
                if contrib > 0.02 and _is_feature_actually_risky(FEATURE_NAMES[idx], float(x[idx]), context)
            ),
            key=lambda item: item[1],
            reverse=True,
        )
        reasons = [
            {
                "feature": FEATURE_NAMES[idx],
                "label": _LABELS.get(FEATURE_NAMES[idx], FEATURE_NAMES[idx]),
                "value": round(float(x[idx]), 4),
                "contribution": round(contrib, 4),
                "sentence": _render_risk_sentence(FEATURE_NAMES[idx], context),
            }
            for idx, contrib in ranked[:max_reasons]
        ]
        if not reasons:
            reasons.append(
                {
                    "feature": "combined_signals",
                    "label": "Combined Address Signals",
                    "value": round(score, 4),
                    "contribution": round(score, 4),
                    "sentence": "Several smaller structural patterns in this web address resemble known phishing links.",
                }
            )
        return reasons

    # Safe URLs: clear reassuring plain-English explanation
    safe_reasons: list[dict[str, Any]] = []
    reg_domain = context.get("registered_domain") or context.get("hostname") or "this site"
    if context.get("is_https"):
        safe_reasons.append(
            {
                "feature": "is_https",
                "label": "Encrypted HTTPS Connection",
                "value": 1.0,
                "contribution": round(abs(contributions[FEATURE_NAMES.index("is_https")][1]), 4),
                "sentence": f"'{reg_domain}' uses encrypted HTTPS and a standard domain structure.",
            }
        )
    if context.get("brand_lookalike_score", 0.0) == 0.0 and context.get("brand_in_subdomain", 0) == 0:
        safe_reasons.append(
            {
                "feature": "brand_lookalike_score",
                "label": "No Brand Impersonation",
                "value": 0.0,
                "contribution": 0.0,
                "sentence": "No brand lookalike tricks or hidden address encoding were found.",
            }
        )
    return safe_reasons[:max_reasons]
