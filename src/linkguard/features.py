"""Offline URL canonicalization, structural feature extraction, and brand lookalike scoring."""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import tldextract

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

FEATURE_NAMES: list[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "subdomain_depth",
    "domain_entropy",
    "digit_ratio",
    "hyphen_count",
    "suspicious_token_count",
    "has_ip_host",
    "has_punycode",
    "high_risk_tld",
    "brand_lookalike_score",
    "brand_in_subdomain",
    "has_at_symbol",
    "is_https",
    "non_standard_port",
    "percent_encoding_count",
    "is_shortener",
    "special_delim_count",
    "is_free_hosting",
    "brand_in_path",
    "path_depth",
    "has_suspicious_script_ext",
    "max_consonant_run",
    "vowel_ratio",
    "is_trusted_tld",
    "is_official_brand",
]

SUSPICIOUS_TOKENS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "secure",
    "account",
    "update",
    "confirm",
    "suspend",
    "password",
    "credential",
    "wallet",
    "billing",
    "invoice",
    "support",
    "recover",
    "auth",
    "sso",
    "mfa",
    "unlock",
    "webscr",
    "alert",
    "security",
    "portal",
    "office",
    "sharepoint",
    "onedrive",
    "helpdesk",
    "iniciar",
    "sesion",
    "connexion",
    "anmelden",
    "accedi",
    "entrar",
    "konto",
    "checkout",
    "claim",
    "airdrop",
    "webmail",
    "validation",
)

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "click",
        "work",
        "cfd",
        "icu",
        "buzz",
        "rest",
        "cam",
        "sbs",
        "live",
        "site",
        "online",
        "vip",
        "loan",
        "win",
        "bid",
        "club",
        "ink",
        "pw",
        "cc",
        "surf",
        "monster",
        "quest",
        "shop",
        "cyou",
        "xin",
        "fit",
        "tokyo",
        "pro",
        "wtf",
        "one",
        "biz",
    }
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "rb.gy",
        "is.gd",
        "v.gd",
        "ow.ly",
        "shorturl.at",
        "cutt.ly",
        "tiny.cc",
        "buff.ly",
        "goo.gl",
        "rebrand.ly",
        "short.io",
        "lnk.sk",
        "clck.ru",
        "surl.li",
    }
)

BRAND_OFFICIAL_DOMAINS: dict[str, frozenset[str]] = {
    "microsoft": frozenset(
        {
            "microsoft.com",
            "microsoftonline.com",
            "live.com",
            "outlook.com",
            "office.com",
            "office365.com",
            "azure.com",
            "windows.net",
            "bing.com",
            "sharepoint.com",
            "microsoftpersonalcontent.com",
        }
    ),
    "google": frozenset(
        {
            "google.com",
            "gmail.com",
            "googleapis.com",
            "googleusercontent.com",
            "youtube.com",
            "gstatic.com",
            "withgoogle.com",
        }
    ),
    "apple": frozenset({"apple.com", "icloud.com", "me.com", "mzstatic.com"}),
    "paypal": frozenset({"paypal.com", "paypalobjects.com"}),
    "amazon": frozenset(
        {
            "amazon.com",
            "amazon.co.uk",
            "amazon.de",
            "amazon.ca",
            "amazon.in",
            "amazonaws.com",
        }
    ),
    "okta": frozenset({"okta.com", "oktacdn.com"}),
    "slack": frozenset({"slack.com", "slack-edge.com"}),
    "dropbox": frozenset({"dropbox.com", "dropboxusercontent.com"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
    "github": frozenset({"github.com", "githubusercontent.com", "github.io"}),
    "zoom": frozenset({"zoom.us", "zoom.com"}),
    "adobe": frozenset({"adobe.com", "adobelogin.com"}),
    "linkedin": frozenset({"linkedin.com", "licdn.com"}),
    "netflix": frozenset({"netflix.com"}),
    "chase": frozenset({"chase.com", "jpmorgan.com"}),
    "wellsfargo": frozenset({"wellsfargo.com"}),
    "bankofamerica": frozenset({"bankofamerica.com"}),
    "stripe": frozenset({"stripe.com"}),
    "salesforce": frozenset({"salesforce.com", "force.com"}),
    "intuit": frozenset({"intuit.com", "quickbooks.com", "turbotax.com"}),
    "atlassian": frozenset({"atlassian.com", "atlassian.net", "bitbucket.org", "trello.com"}),
    "cloudflare": frozenset({"cloudflare.com"}),
    "coinbase": frozenset({"coinbase.com"}),
    "binance": frozenset({"binance.com"}),
    "facebook": frozenset({"facebook.com", "fb.com", "meta.com", "instagram.com"}),
    "fedex": frozenset({"fedex.com"}),
    "ups": frozenset({"ups.com"}),
    "dhl": frozenset({"dhl.com"}),
}

_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_INT_IP_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d{7,10})$")
_OCTAL_IP_RE = re.compile(r"^(?:0[0-7]{1,3}\.){3}0[0-7]{1,3}$")
_EXPLICIT_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_SCRIPT_EXT_RE = re.compile(
    r"(?:/(?:index\d*|login|signin|auth|verify|webscr|logon|confirm)\.(?:php|aspx|html?|cgi)\b|/wpdoc/)",
    re.IGNORECASE,
)

FREE_HOSTING_SUFFIXES: frozenset[str] = frozenset(
    {
        "github.io",
        "gitlab.io",
        "wasmer.app",
        "framer.app",
        "framer.website",
        "webflow.io",
        "pages.dev",
        "web.app",
        "firebaseapp.com",
        "netlify.app",
        "workers.dev",
        "vercel.app",
        "herokuapp.com",
        "glitch.me",
        "weebly.com",
        "wixsite.com",
        "blogspot.com",
        "000webhostapp.com",
        "duckdns.org",
        "ngrok-free.app",
        "trycloudflare.com",
        "onrender.com",
        "fly.dev",
        "surge.sh",
        "lovable.app",
        "replit.app",
    }
)


def extract_domain_parts(hostname: str) -> tuple[str, str, str, str]:
    """Return (registered_domain, domain_label, subdomain, tld) using the offline PSL snapshot."""
    ext = _EXTRACTOR(hostname.lower())
    registered = ext.top_domain_under_public_suffix or hostname.lower()
    return registered, ext.domain, ext.subdomain, ext.suffix.lower()


def validate_domain_pattern(pattern: str) -> str:
    """Validate and normalize a domain allow/block rule pattern."""
    cleaned = pattern.strip().lower().lstrip("*.").rstrip(".")
    if not cleaned or any(ch in cleaned for ch in ("/", "?", "#", "@", " ", "\t", "\n")):
        raise ValueError("Enter a domain name without schemes, paths, or spaces (for example, example.com)")
    if "://" in cleaned or ":" in cleaned and not _is_ip_host(cleaned):
        raise ValueError("Enter a domain name without a protocol or port (for example, example.com)")
    if "." not in cleaned and cleaned != "localhost" and not _is_ip_host(cleaned):
        raise ValueError("Enter a valid domain name (for example, example.com)")
    return cleaned


def canonicalize_url(raw_url: str) -> str:
    """Normalize URL scheme, host casing, default ports, fragment, and query parameter order."""
    text = raw_url.strip()
    if not text:
        raise ValueError("URL cannot be empty")
    if "://" not in text:
        if _EXPLICIT_SCHEME_RE.match(text):
            raise ValueError(f"Unsupported URL scheme: {text.split(':', 1)[0].lower()}")
        text = f"http://{text}"
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {scheme}")

    hostname = (parts.hostname or "").lower().rstrip(".")
    if not hostname:
        raise ValueError("URL must include a hostname")
    if "." not in hostname and hostname != "localhost" and not _is_ip_host(hostname):
        raise ValueError(f"Invalid hostname: {hostname}")

    # Rebuild netloc preserving userinfo if present (needed so @ spoofing remains observable)
    userinfo = ""
    if "@" in parts.netloc:
        userinfo = parts.netloc.split("@", 1)[0] + "@"

    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port number") from exc
    host_formatted = f"[{hostname}]" if ":" in hostname else hostname
    port_suffix = ""
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        port_suffix = f":{port}"

    netloc = f"{userinfo}{host_formatted}{port_suffix}"
    path = parts.path or "/"
    query = ""
    if parts.query:
        query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))

    return urlunsplit((scheme, netloc, path, query, ""))


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip_host(hostname: str) -> bool:
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return bool(_INT_IP_RE.match(host) or _OCTAL_IP_RE.match(host))


def _damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if abs(la - lb) > 3:
        return abs(la - lb)
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[la][lb]


_CONFUSABLE_TRANS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ї": "i",
        "ј": "j",
        "ѕ": "s",
        "к": "k",
        "м": "m",
        "н": "h",
        "т": "t",
        "α": "a",
        "ε": "e",
        "ο": "o",
        "ρ": "p",
        "ι": "i",
    }
)

_UNIQUE_TECH_BRANDS: frozenset[str] = frozenset(
    {
        "paypal",
        "microsoft",
        "docusign",
        "dropbox",
        "quickbooks",
        "salesforce",
        "cloudflare",
        "wellsfargo",
        "bankofamerica",
        "coinbase",
        "binance",
        "linkedin",
        "netflix",
        "atlassian",
        "instagram",
        "facebook",
        "adobe",
    }
)


def _decode_idn_ascii_fold(text: str) -> str:
    """Decode punycode labels when valid and fold diacritics/common confusables to ASCII."""
    decoded = text
    if "xn--" in text:
        try:
            decoded = text.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            decoded = text
    translated = decoded.lower().translate(_CONFUSABLE_TRANS)
    decomposed = unicodedata.normalize("NFKD", translated)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return re.sub(r"[^a-z0-9-]", "", stripped)


def _normalize_homoglyphs(text: str) -> list[str]:
    base = (
        text.lower()
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("0", "o")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("@", "a")
        .replace("$", "s")
    )
    folded = _decode_idn_ascii_fold(base)
    out = {base.replace("1", "l"), base.replace("1", "i")}
    if folded and folded != base:
        out.add(folded.replace("1", "l"))
        out.add(folded.replace("1", "i"))
    return list(out)


def _analyze_brand_risk(
    domain_label: str, subdomain: str, registered_domain: str
) -> tuple[float, str | None, int, str | None]:
    best_score = 0.0
    matched_brand: str | None = None
    brand_in_sub = 0
    sub_brand: str | None = None

    label_lower = domain_label.lower()
    sub_lower = subdomain.lower()
    sub_tokens = [t for t in re.split(r"[-_.]", sub_lower) if t]
    domain_tokens = [t for t in re.split(r"[-_]", label_lower) if t]

    norm_candidates = _normalize_homoglyphs(label_lower)
    norm_tokens = [cand for tok in domain_tokens for cand in _normalize_homoglyphs(tok)]

    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if registered_domain in official_domains:
            continue

        # Subdomain impersonation check (e.g. login.microsoft.com.evil.top)
        if brand_in_sub == 0:
            if len(brand) <= 4:
                if brand in sub_tokens or any(brand in _normalize_homoglyphs(t) for t in sub_tokens):
                    brand_in_sub = 1
                    sub_brand = brand
            else:
                if brand in sub_lower or any(brand in cand for tok in sub_tokens for cand in _normalize_homoglyphs(tok)):
                    brand_in_sub = 1
                    sub_brand = brand

        # Domain lookalike check
        if len(brand) <= 4:
            if any(cand == brand for cand in norm_candidates + norm_tokens):
                score = 1.0
            elif len(brand) >= 4 and brand in domain_tokens:
                score = 0.85
            else:
                score = 0.0
        else:
            max_dist = 1 if len(brand) <= 6 else 2
            score = 0.0
            if brand in label_lower or any(brand in cand for cand in norm_candidates):
                score = 1.0 if any(cand == brand for cand in norm_candidates) else 0.85
            else:
                for cand in set(norm_candidates + [t for t in norm_tokens if len(t) >= 5]):
                    dist = _damerau_levenshtein(cand, brand)
                    if dist == 0:
                        score = max(score, 1.0)
                    elif dist <= max_dist:
                        score = max(score, 1.0 if dist == 1 else 0.90)

        if score > best_score:
            best_score = score
            matched_brand = brand

    return best_score, matched_brand, brand_in_sub, sub_brand


def extract_url_features(raw_url: str) -> tuple[list[float], dict[str, Any]]:
    """Extract ordered feature vector and human-readable metadata from a URL."""
    canonical = canonicalize_url(raw_url)
    parts = urlsplit(canonical)
    hostname = (parts.hostname or "").lower()
    ext = _EXTRACTOR(hostname)

    has_ip = 1 if _is_ip_host(hostname) else 0
    registered_domain = hostname if has_ip else (ext.top_domain_under_public_suffix or hostname)
    domain_label = "" if has_ip else ext.domain
    subdomain = "" if has_ip else ext.subdomain
    tld = "" if has_ip else ext.suffix.lower()
    top_tld = tld.split(".")[-1] if tld else ""

    sub_labels = [s for s in subdomain.split(".") if s and s != "www"]
    host_for_stats = hostname[4:] if hostname.startswith("www.") else hostname

    digit_count = sum(1 for c in host_for_stats if c.isdigit())
    digit_ratio = round(digit_count / max(1, len(host_for_stats)), 4)
    hyphen_count = host_for_stats.count("-")
    domain_entropy = round(_shannon_entropy(host_for_stats), 4)

    haystack = f"{hostname} {parts.path} {parts.query}".lower()
    found_tokens = [
        tok for tok in SUSPICIOUS_TOKENS if re.search(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])", haystack)
        or tok in hostname
    ]
    # Preserve deterministic unique order
    seen_tokens = list(dict.fromkeys(found_tokens))

    has_punycode = 1 if ("xn--" in hostname or any(ord(ch) > 127 for ch in hostname)) else 0
    high_risk_tld = 1 if (top_tld in HIGH_RISK_TLDS or tld in HIGH_RISK_TLDS) else 0

    brand_score, matched_brand, brand_in_sub, sub_brand = _analyze_brand_risk(
        domain_label=domain_label,
        subdomain=subdomain,
        registered_domain=registered_domain,
    )

    has_at = 1 if "@" in parts.netloc else 0
    is_https = 1 if parts.scheme == "https" else 0
    non_standard_port = 1 if parts.port is not None and parts.port not in (80, 443) else 0
    pct_count = len(_PCT_RE.findall(canonical))
    is_shortener = 1 if registered_domain in URL_SHORTENERS else 0
    special_delim_count = (
        parts.path.count("//")
        + parts.query.count("&")
        + parts.query.count("=")
        + canonical.count("_")
        + canonical.count(";")
    )
    is_free_hosting = (
        1
        if any(hostname == fh or hostname.endswith(f".{fh}") for fh in FREE_HOSTING_SUFFIXES)
        else 0
    )

    path_lower = parts.path.lower()
    path_brand: str | None = None
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if registered_domain in official_domains or len(brand) <= 3:
            continue
        if re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", path_lower) or (
            brand in _UNIQUE_TECH_BRANDS and brand in path_lower
        ):
            path_brand = brand
            break
    brand_in_path = 1 if path_brand else 0
    path_depth = len([seg for seg in parts.path.split("/") if seg])
    has_suspicious_script_ext = 1 if _SCRIPT_EXT_RE.search(path_lower) else 0

    label_alpha = [c for c in domain_label.lower() if c.isalpha()]
    vowels = set("aeiou")
    vowel_count = sum(1 for c in label_alpha if c in vowels)
    vowel_ratio = round(vowel_count / max(1, len(label_alpha)), 4) if label_alpha else 0.0
    max_consonant_run = 0
    cur_run = 0
    for ch in domain_label.lower():
        if ch.isalpha() and ch not in vowels:
            cur_run += 1
            if cur_run > max_consonant_run:
                max_consonant_run = cur_run
        else:
            cur_run = 0

    is_trusted_tld = (
        1
        if (
            tld in {"gov", "edu", "mil", "gob.es", "gov.uk", "ac.uk", "edu.au", "gc.ca", "europa.eu", "nic.in"}
            or tld.startswith(("gov.", "edu.", "gob.", "ac.", "nic."))
        )
        else 0
    )
    is_official_brand = 1 if any(registered_domain in doms for doms in BRAND_OFFICIAL_DOMAINS.values()) else 0

    vector: list[float] = [
        float(len(canonical)),
        float(len(hostname)),
        float(len(parts.path)),
        float(len(parts.query)),
        float(len(sub_labels)),
        float(domain_entropy),
        float(digit_ratio),
        float(hyphen_count),
        float(len(seen_tokens)),
        float(has_ip),
        float(has_punycode),
        float(high_risk_tld),
        float(brand_score),
        float(brand_in_sub),
        float(has_at),
        float(is_https),
        float(non_standard_port),
        float(pct_count),
        float(is_shortener),
        float(special_delim_count),
        float(is_free_hosting),
        float(brand_in_path),
        float(path_depth),
        float(has_suspicious_script_ext),
        float(max_consonant_run),
        float(vowel_ratio),
        float(is_trusted_tld),
        float(is_official_brand),
    ]

    context: dict[str, Any] = {
        "canonical_url": canonical,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "domain_label": domain_label,
        "subdomain": subdomain,
        "tld": tld,
        "url_length": len(canonical),
        "hostname_length": len(hostname),
        "subdomain_depth": len(sub_labels),
        "domain_entropy": domain_entropy,
        "digit_ratio": digit_ratio,
        "hyphen_count": hyphen_count,
        "suspicious_tokens": seen_tokens,
        "suspicious_token_count": len(seen_tokens),
        "has_ip_host": has_ip,
        "has_punycode": has_punycode,
        "high_risk_tld": high_risk_tld,
        "brand_lookalike_score": brand_score,
        "matched_brand": matched_brand,
        "brand_in_subdomain": brand_in_sub,
        "subdomain_brand": sub_brand,
        "has_at_symbol": has_at,
        "is_https": is_https,
        "non_standard_port": non_standard_port,
        "port": parts.port,
        "percent_encoding_count": pct_count,
        "is_shortener": is_shortener,
        "special_delim_count": special_delim_count,
        "is_free_hosting": is_free_hosting,
        "brand_in_path": brand_in_path,
        "path_brand": path_brand,
        "path_depth": path_depth,
        "has_suspicious_script_ext": has_suspicious_script_ext,
        "max_consonant_run": max_consonant_run,
        "vowel_ratio": vowel_ratio,
        "is_trusted_tld": is_trusted_tld,
        "is_official_brand": is_official_brand,
    }
    return vector, context
