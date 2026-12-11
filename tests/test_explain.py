import numpy as np

from linkguard.explain import explain_prediction
from linkguard.features import FEATURE_NAMES, extract_url_features


class _AdditiveLogOddsModel:
    """Minimal linear-in-log-odds test stub matching scikit-learn's decision_function."""

    def __init__(self, weights: dict[str, float]) -> None:
        self.weights = np.array([weights.get(name, 0.0) for name in FEATURE_NAMES], dtype=float)

    def decision_function(self, x):
        arr = np.asarray(x, dtype=float)
        return arr @ self.weights - 2.0


def test_explain_prediction_generates_plain_english_sentences_from_model_contributions() -> None:
    model = _AdditiveLogOddsModel(
        {
            "brand_lookalike_score": 3.5,
            "high_risk_tld": 2.0,
            "has_punycode": 2.5,
            "suspicious_token_count": 0.6,
            "is_https": -0.5,
        }
    )
    vec, ctx = extract_url_features("http://rnicrosoft-verify.xyz/login")
    reference = [0.0] * len(FEATURE_NAMES)
    reference[FEATURE_NAMES.index("is_https")] = 1.0

    reasons = explain_prediction(
        model=model,
        features=vec,
        context=ctx,
        reference=reference,
        score=0.92,
        verdict="phishing",
    )

    assert len(reasons) >= 3
    joined = " ".join(r["sentence"] for r in reasons)
    assert "microsoft" in joined.lower()
    assert ".xyz" in joined.lower()
    # Non-expert language: must never leak raw Python feature names
    for r in reasons:
        assert "brand_lookalike_score" not in r["sentence"]
        assert "high_risk_tld" not in r["sentence"]
        assert r["contribution"] > 0


def test_explain_prediction_for_safe_url_returns_reassuring_plain_sentences() -> None:
    model = _AdditiveLogOddsModel({"is_https": -1.5, "brand_lookalike_score": 3.0})
    vec, ctx = extract_url_features("https://docs.python.org/3/library/sqlite3.html")
    reference = [0.0] * len(FEATURE_NAMES)
    reference[FEATURE_NAMES.index("is_https")] = 1.0

    reasons = explain_prediction(
        model=model,
        features=vec,
        context=ctx,
        reference=reference,
        score=0.05,
        verdict="safe",
    )
    assert len(reasons) >= 1
    assert any("https" in r["sentence"].lower() or "standard" in r["sentence"].lower() for r in reasons)


def test_explain_prediction_renders_free_hosting_and_brand_in_path() -> None:
    model = _AdditiveLogOddsModel({"is_free_hosting": 2.5, "brand_in_path": 2.8})
    vec, ctx = extract_url_features("https://sudochip.github.io/amazon-project/checkout.html")
    reference = [0.0] * len(FEATURE_NAMES)
    reference[FEATURE_NAMES.index("is_https")] = 1.0

    reasons = explain_prediction(
        model=model,
        features=vec,
        context=ctx,
        reference=reference,
        score=0.88,
        verdict="phishing",
    )
    joined = " ".join(r["sentence"] for r in reasons).lower()
    assert "amazon" in joined
    assert "free publishing platform" in joined
