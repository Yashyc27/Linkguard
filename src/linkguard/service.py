"""Core link-checking orchestrator combining list overrides, cache, ML model, and sandbox fetch."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from linkguard.config import Settings
from linkguard.db import Database
from linkguard.explain import explain_prediction
from linkguard.features import canonicalize_url, extract_domain_parts
from linkguard.model_service import ModelManager
from linkguard.sandbox import SandboxedBrowserInspector
from linkguard.security import TTLCache


class LinkCheckerService:
    """Evaluates URLs with allow/block overrides, versioned caching, ML scoring, and optional sandbox fetch."""

    def __init__(
        self,
        *,
        settings: Settings,
        db: Database,
        model_manager: ModelManager,
        sandbox: SandboxedBrowserInspector,
        cache: TTLCache,
    ) -> None:
        self.settings = settings
        self.db = db
        self.model_manager = model_manager
        self.sandbox = sandbox
        self.cache = cache

    def peek_cache(self, raw_url: str, *, inspect_page: bool = False) -> tuple[tuple[Any, ...], dict[str, Any] | None]:
        canon = canonicalize_url(raw_url)
        use_sandbox = bool(inspect_page and self.settings.sandbox_enabled)
        list_version = self.db.get_list_version()
        model_version = self.model_manager.active_version or "none"
        key = (canon, use_sandbox, list_version, model_version)
        return key, self.cache.get(key)

    def check_url(
        self,
        raw_url: str,
        *,
        inspect_page: bool = False,
        client_source: str = "api",
        api_key_id: str | None = None,
        actor: str | None = None,
        bypass_cache: bool = False,
    ) -> dict[str, Any]:
        canon = canonicalize_url(raw_url)
        hostname = (urlsplit(canon).hostname or "").lower()
        registered_domain, _, _, _ = extract_domain_parts(hostname)

        use_sandbox = bool(inspect_page and self.settings.sandbox_enabled)
        list_version = self.db.get_list_version()
        model_version = self.model_manager.active_version or "none"
        cache_key = (canon, use_sandbox, list_version, model_version)

        if not bypass_cache:
            cached_payload = self.cache.get(cache_key)
            if cached_payload is not None:
                result = dict(cached_payload)
                result["cached"] = True
                return result

        rule = self.db.match_rule(raw_url, canon, hostname)
        if rule is not None:
            if rule["rule_type"] == "allow":
                verdict = "safe"
                score = 0.0
                verdict_source = "allowlist"
                reasons = [
                    {
                        "feature": "allowlist",
                        "label": "Administrator Allowlist",
                        "value": 1.0,
                        "contribution": 0.0,
                        "sentence": (
                            f"Allowed by your IT administrator's allowlist rule for '{rule['pattern']}'."
                            + (f" ({rule['note']})" if rule.get("note") else "")
                        ),
                    }
                ]
            else:
                verdict = "phishing"
                score = 1.0
                verdict_source = "blocklist"
                reasons = [
                    {
                        "feature": "blocklist",
                        "label": "Administrator Blocklist",
                        "value": 1.0,
                        "contribution": 1.0,
                        "sentence": (
                            f"Blocked by your IT administrator's blocklist rule for '{rule['pattern']}'."
                            + (f" ({rule['note']})" if rule.get("note") else "")
                        ),
                    }
                ]
            sandbox_dict = None
        else:
            ml_res = self.model_manager.predict(canon)
            score = float(ml_res["score"])
            orig_verdict = str(ml_res["verdict"])
            verdict = orig_verdict
            verdict_source = "model"
            reasons = list(ml_res["reasons"])
            sandbox_dict = None

            if use_sandbox:
                sbx = self.sandbox.inspect(canon)
                sandbox_dict = sbx.to_dict()
                if sbx.status == "completed":
                    if sbx.risk_bonus > 0:
                        score = round(min(1.0, score + sbx.risk_bonus), 4)
                        if score >= self.settings.phishing_threshold:
                            verdict = "phishing"
                        elif score >= self.settings.suspicious_threshold:
                            verdict = "suspicious"
                    # Recompute URL explanations for the updated verdict so safe bullets never leak into warnings
                    if verdict != orig_verdict and "benign_reference" in self.model_manager.active_model_and_meta()[1]:
                        model, meta = self.model_manager.active_model_and_meta()
                        reasons = explain_prediction(
                            model=model,
                            features=ml_res["features"],
                            context=ml_res["context"],
                            reference=meta["benign_reference"],
                            score=score,
                            verdict=verdict,
                        )
                    if sbx.sentences:
                        sbx_reasons = [
                            {
                                "feature": "sandbox_page_fetch",
                                "label": "Live Sandboxed Page Check",
                                "value": sbx.risk_bonus,
                                "contribution": sbx.risk_bonus,
                                "sentence": sent,
                            }
                            for sent in sbx.sentences
                        ]
                        reasons = sbx_reasons + (
                            [] if verdict != orig_verdict and orig_verdict == "safe" else reasons
                        )
                    verdict_source = "model+sandbox"

        verdict_id = self.db.record_verdict(
            url=raw_url.strip(),
            canonical_url=canon,
            domain=hostname,
            registered_domain=registered_domain,
            verdict=verdict,
            score=score,
            verdict_source=verdict_source,
            model_version=model_version,
            reasons=reasons,
            sandbox=sandbox_dict,
            client_source=client_source,
            api_key_id=api_key_id,
            actor=actor,
        )

        payload: dict[str, Any] = {
            "verdict_id": verdict_id,
            "url": raw_url.strip(),
            "canonical_url": canon,
            "domain": hostname,
            "registered_domain": registered_domain,
            "verdict": verdict,
            "score": round(score, 4),
            "verdict_source": verdict_source,
            "model_version": model_version,
            "cached": False,
            "reasons": reasons[:5],
            "sandbox": sandbox_dict,
        }
        if sandbox_dict is None or sandbox_dict.get("status") != "error":
            self.cache.set(cache_key, payload)
        return payload
