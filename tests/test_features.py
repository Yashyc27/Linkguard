import pytest

from linkguard.features import (
    FEATURE_NAMES,
    canonicalize_url,
    extract_url_features,
    validate_domain_pattern,
)


def test_canonicalize_url_normalizes_scheme_host_and_port() -> None:
    assert canonicalize_url("HTTPS://Example.COM:443/Login/?b=2&a=1#frag") == (
        "https://example.com/Login/?a=1&b=2"
    )
    assert canonicalize_url("login.example.com/auth") == "http://login.example.com/auth"


def test_feature_vector_length_matches_feature_names() -> None:
    vec, ctx = extract_url_features("https://www.google.com/search?q=invoices")
    assert len(vec) == len(FEATURE_NAMES)
    assert ctx["registered_domain"] == "google.com"
    assert ctx["brand_lookalike_score"] == 0.0
    assert ctx["brand_in_subdomain"] == 0


def test_official_brand_login_pages_not_flagged_as_lookalikes() -> None:
    for url in (
        "https://login.microsoftonline.com/common/oauth2/authorize",
        "https://accounts.google.com/signin/v2/identifier",
        "https://github.com/login",
        "https://app.slack.com/signin",
        "https://www.loom.com/login",  # must not false-match 4-char brand 'zoom'
    ):
        _, ctx = extract_url_features(url)
        assert ctx["brand_lookalike_score"] == 0.0, f"False lookalike on {url}"
        assert ctx["brand_in_subdomain"] == 0, f"False subdomain brand on {url}"


def test_detects_lookalike_homoglyph_punycode_ip_and_subdomain_abuse() -> None:
    _, homoglyph_ctx = extract_url_features("https://rnicrosoft-support.xyz/login/verify")
    assert homoglyph_ctx["brand_lookalike_score"] >= 0.85
    assert homoglyph_ctx["matched_brand"] == "microsoft"
    assert homoglyph_ctx["high_risk_tld"] == 1
    assert homoglyph_ctx["suspicious_token_count"] >= 2

    _, typo_ctx = extract_url_features("https://paypa1-security.com/signin")
    assert typo_ctx["brand_lookalike_score"] >= 0.85
    assert typo_ctx["matched_brand"] == "paypal"

    _, sub_ctx = extract_url_features("https://login.microsoft.com.verify-user.top/auth")
    assert sub_ctx["brand_in_subdomain"] == 1
    assert sub_ctx["subdomain_brand"] == "microsoft"
    assert sub_ctx["subdomain_depth"] >= 3

    _, puny_ctx = extract_url_features("https://xn--pypal-4ve.com/signin")
    assert puny_ctx["has_punycode"] == 1

    _, ip_ctx = extract_url_features("http://198.51.100.42:8080/owa/auth/logon.aspx")
    assert ip_ctx["has_ip_host"] == 1
    assert ip_ctx["non_standard_port"] == 1

    _, at_ctx = extract_url_features("https://accounts.google.com@evil-login.net/auth")
    assert at_ctx["has_at_symbol"] == 1


def test_canonicalize_url_rejects_non_http_schemes_and_bad_ports() -> None:
    for bad in ("mailto:sec@acme.com", "javascript:alert(1)", "ftp://files.acme.com/a", "https://example.com:bad/path"):
        with pytest.raises(ValueError):
            canonicalize_url(bad)


def test_validate_domain_pattern_accepts_domains_and_rejects_urls() -> None:
    assert validate_domain_pattern("  SUB.Example.COM. ") == "sub.example.com"
    assert validate_domain_pattern("localhost") == "localhost"
    for invalid in ("https://example.com/login", "example.com/path", "localhost:8000", "127.0.0.1:8000", "no_tld"):
        with pytest.raises(ValueError):
            validate_domain_pattern(invalid)


def test_detects_free_hosting_path_brand_and_script_lures() -> None:
    _, free_ctx = extract_url_features("https://sudochip.github.io/amazon-project/checkout.html")
    assert free_ctx["is_free_hosting"] == 1
    assert free_ctx["brand_in_path"] == 1
    assert free_ctx["path_brand"] == "amazon"

    _, script_ctx = extract_url_features("https://swiftmaxline-ltd.com/wpdoc/signin.html")
    assert script_ctx["has_suspicious_script_ext"] == 1
    assert script_ctx["is_free_hosting"] == 0

    _, official_ctx = extract_url_features("https://github.com/login")
    assert official_ctx["is_free_hosting"] == 0
    assert official_ctx["brand_in_path"] == 0

    _, idn_ctx = extract_url_features("https://xn--pypal-4ve.com/signin")
    assert idn_ctx["has_punycode"] == 1
    assert idn_ctx["brand_lookalike_score"] >= 0.85
    assert idn_ctx["matched_brand"] == "paypal"

    _, dga_ctx = extract_url_features("https://trjwhn.com/release/pakb")
    assert dga_ctx["max_consonant_run"] >= 5
    assert dga_ctx["vowel_ratio"] == 0.0
