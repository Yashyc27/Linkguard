"""FastAPI REST API and Admin Console application."""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from linkguard.admin_ui import register_admin_ui
from linkguard.config import Settings, get_settings
from linkguard.db import Database
from linkguard.features import canonicalize_url, validate_domain_pattern
from linkguard.model_service import ModelManager
from linkguard.sandbox import SandboxedBrowserInspector
from linkguard.security import SessionSigner, SlidingWindowRateLimiter, TTLCache
from linkguard.service import LinkCheckerService


class CheckRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    inspect_page: bool = False
    bypass_cache: bool = False
    source: str = Field(default="api", max_length=32)


class ReportRequest(BaseModel):
    verdict_id: str | None = None
    url: str = Field(..., min_length=1, max_length=2048)
    reported_verdict: str = Field(default="phishing", max_length=32)
    user_note: str = Field(default="", max_length=1000)


class ListRuleRequest(BaseModel):
    rule_type: str = Field(..., pattern="^(allow|block)$")
    match_type: str = Field(..., pattern="^(domain|url)$")
    pattern: str = Field(..., min_length=1, max_length=2048)
    note: str = Field(default="", max_length=500)


class ResolveReportRequest(BaseModel):
    action: str = Field(..., pattern="^(approve_allowlist|confirm_phishing)$")
    note: str = Field(default="", max_length=500)
    allow_domain: bool = True


class RetrainRequest(BaseModel):
    feeds: list[str] = Field(default_factory=list)
    include_console_feedback: bool = True
    version: str | None = None


class CreateKeyRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    role: str = Field(default="extension", pattern="^(extension|admin)$")


def write_bootstrap_notice(settings: Settings, bootstrap: dict[str, Any]) -> None:
    """Persist first-run generated credentials locally with restricted file permissions."""
    if not (bootstrap.get("admin_created") or bootstrap.get("extension_key_created")):
        return
    creds_file = settings.data_dir / "first_run_credentials.txt"
    creds_file.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "LinkGuard First-Run Credentials (store safely and delete this file once configured)",
        f"Admin Console URL: http://{settings.host}:{settings.port}/admin",
        f"Admin Username:    {bootstrap['admin_user']}",
    ]
    if bootstrap.get("admin_password"):
        lines.append(f"Admin Password:    {bootstrap['admin_password']}")
    if bootstrap.get("extension_key"):
        lines.append(f"Extension API Key: {bootstrap['extension_key']}")
    creds_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(creds_file, 0o600)


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    db = Database(cfg.db_path)
    db.init_schema()
    bootstrap = db.ensure_bootstrap_credentials(
        admin_user=cfg.admin_user,
        admin_password=cfg.admin_password,
        extension_key=cfg.extension_key,
    )
    write_bootstrap_notice(cfg, bootstrap)

    session_secret = db.get_or_create_session_secret(cfg.session_secret)
    signer = SessionSigner(session_secret)

    model_manager = ModelManager(
        models_dir=cfg.models_dir,
        db=db,
        phishing_threshold=cfg.phishing_threshold,
        suspicious_threshold=cfg.suspicious_threshold,
    )
    sandbox = SandboxedBrowserInspector(
        timeout_ms=cfg.sandbox_timeout_ms,
        max_bytes=cfg.sandbox_max_bytes,
        no_sandbox=cfg.sandbox_no_sandbox,
    )
    cache = TTLCache(max_size=cfg.cache_max_size, ttl_seconds=cfg.cache_ttl_seconds)
    rate_limiter = SlidingWindowRateLimiter(limit=cfg.rate_limit_per_min, window_seconds=60)
    sandbox_limiter = SlidingWindowRateLimiter(limit=cfg.sandbox_rate_limit_per_min, window_seconds=60)
    login_limiter = SlidingWindowRateLimiter(limit=15, window_seconds=60)
    checker = LinkCheckerService(
        settings=cfg,
        db=db,
        model_manager=model_manager,
        sandbox=sandbox,
        cache=cache,
    )

    app = FastAPI(title="LinkGuard Phishing Link Checker", version="0.1.0")
    app.state.settings = cfg
    app.state.db = db
    app.state.signer = signer
    app.state.model_manager = model_manager
    app.state.sandbox = sandbox
    app.state.cache = cache
    app.state.rate_limiter = rate_limiter
    app.state.sandbox_limiter = sandbox_limiter
    app.state.login_limiter = login_limiter
    app.state.checker = checker
    app.state.bootstrap = bootstrap

    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"^(chrome-extension://[a-z]{32}|https?://(127\.0\.0\.1|localhost)(:\d+)?)$",
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-API-Key", "X-CSRF-Token"],
    )

    def require_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> dict[str, Any]:
        info = db.verify_api_key(x_api_key)
        if not info:
            raise HTTPException(status_code=401, detail="Valid X-API-Key header required")
        return info

    def require_admin_auth(
        request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
    ) -> str:
        if x_api_key:
            info = db.verify_api_key(x_api_key)
            if not info:
                raise HTTPException(status_code=401, detail="Invalid API key")
            if info["role"] != "admin":
                raise HTTPException(status_code=403, detail="Admin privilege required")
            return f"key:{info['name']}"
        cookie = request.cookies.get("lg_session")
        user = signer.verify(cookie, expected_version=db.get_session_version())
        if user and cookie:
            if request.method in ("POST", "PUT", "PATCH", "DELETE"):
                if not signer.verify_csrf(cookie, x_csrf_token):
                    raise HTTPException(status_code=403, detail="X-CSRF-Token header required for cookie auth")
            return user
        raise HTTPException(status_code=401, detail="Admin authentication required")

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "model_version": model_manager.active_version,
            "sandbox_enabled": cfg.sandbox_enabled,
            "cache": cache.stats(),
        }

    @app.post("/api/v1/check")
    def api_check(
        payload: CheckRequest,
        response: Response,
        key_info: dict[str, Any] = Depends(require_api_key),
    ) -> dict[str, Any]:
        try:
            canonicalize_url(payload.url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        decision = rate_limiter.check(f"key:{key_info['id']}", cost=1)
        headers = {
            "X-RateLimit-Limit": str(decision.limit),
            "X-RateLimit-Remaining": str(decision.remaining),
            "X-RateLimit-Reset": str(decision.reset_after),
        }
        if not decision.allowed:
            headers["Retry-After"] = str(decision.retry_after)
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded. Retry in {decision.retry_after} seconds.",
                headers=headers,
            )

        if payload.inspect_page and cfg.sandbox_enabled:
            _, cached_hit = checker.peek_cache(payload.url, inspect_page=True)
            if payload.bypass_cache or cached_hit is None:
                sbx_decision = sandbox_limiter.check(f"sbx:{key_info['id']}", cost=1)
                if not sbx_decision.allowed:
                    raise HTTPException(
                        status_code=429,
                        detail=f"Sandbox inspection rate limit exceeded. Retry in {sbx_decision.retry_after} seconds.",
                        headers={**headers, "Retry-After": str(sbx_decision.retry_after)},
                    )

        for k, v in headers.items():
            response.headers[k] = v

        return checker.check_url(
            payload.url,
            inspect_page=payload.inspect_page,
            client_source=payload.source,
            api_key_id=key_info["id"],
            actor=key_info["name"],
            bypass_cache=payload.bypass_cache,
        )

    @app.post("/api/v1/reports", status_code=201)
    def api_create_report(
        payload: ReportRequest,
        key_info: dict[str, Any] = Depends(require_api_key),
    ) -> dict[str, Any]:
        try:
            canon = canonicalize_url(payload.url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        domain = (urlsplit(canon).hostname or "").lower()
        report_id = db.create_report(
            verdict_id=payload.verdict_id,
            url=canon,
            domain=domain,
            reported_verdict=payload.reported_verdict,
            user_note=payload.user_note,
        )
        return {"report_id": report_id, "status": "open", "url": canon}

    @app.get("/api/v1/admin/verdicts")
    def admin_list_verdicts(
        verdict: str | None = None,
        q: str | None = None,
        limit: int = 100,
        _admin: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        return {"items": db.query_verdicts(verdict_filter=verdict, search=q, limit=limit)}

    @app.get("/api/v1/admin/domains")
    def admin_top_domains(
        limit: int = 20,
        _admin: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        return {"items": db.top_flagged_domains(limit=limit)}

    @app.get("/api/v1/admin/lists")
    def admin_get_lists(
        rule_type: str | None = None,
        _admin: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        return {"items": db.list_rules(rule_type=rule_type), "list_version": db.get_list_version()}

    @app.post("/api/v1/admin/lists", status_code=201)
    def admin_add_list_rule(
        payload: ListRuleRequest,
        admin_user: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        try:
            pattern = (
                canonicalize_url(payload.pattern)
                if payload.match_type == "url"
                else validate_domain_pattern(payload.pattern)
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return db.add_rule(
            payload.rule_type,
            payload.match_type,
            pattern,
            payload.note,
            created_by=admin_user,
        )

    @app.delete("/api/v1/admin/lists/{rule_id}")
    def admin_delete_list_rule(
        rule_id: int,
        _admin: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        if not db.delete_rule(rule_id):
            raise HTTPException(status_code=404, detail="Rule not found")
        return {"deleted": True, "id": rule_id}

    @app.get("/api/v1/admin/reports")
    def admin_list_reports(
        status: str | None = None,
        _admin: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        return {"items": db.list_reports(status=status)}

    @app.post("/api/v1/admin/reports/{report_id}/resolve")
    def admin_resolve_report(
        report_id: str,
        payload: ResolveReportRequest,
        admin_user: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        updated = db.resolve_report(
            report_id,
            action=payload.action,
            note=payload.note,
            resolved_by=admin_user,
            allow_domain=payload.allow_domain,
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Report not found")
        return updated

    @app.get("/api/v1/admin/models")
    def admin_list_models(_admin: str = Depends(require_admin_auth)) -> dict[str, Any]:
        return {
            "active_version": model_manager.active_version,
            "versions": db.list_model_versions(),
        }

    @app.post("/api/v1/admin/models/retrain", status_code=201)
    def admin_retrain_model(
        payload: RetrainRequest,
        _admin: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        seed_csv = cfg.data_dir / "seed_urls.csv"
        try:
            candidate = model_manager.train_candidate(
                seed_csv=seed_csv,
                feed_sources=payload.feeds,
                include_console_feedback=payload.include_console_feedback,
                version=payload.version,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "candidate": candidate,
            "active": db.get_active_model_record(),
        }

    @app.post("/api/v1/admin/models/{version}/activate")
    def admin_activate_model(
        version: str,
        _admin: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        try:
            activated = model_manager.activate_model(version)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        cache.clear()
        return {"activated": activated}

    @app.get("/api/v1/admin/keys")
    def admin_list_keys(_admin: str = Depends(require_admin_auth)) -> dict[str, Any]:
        return {"items": db.list_api_keys()}

    @app.post("/api/v1/admin/keys", status_code=201)
    def admin_create_key(
        payload: CreateKeyRequest,
        _admin: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        raw_key, record = db.create_api_key(payload.name, role=payload.role)
        return {"api_key": raw_key, "record": record}

    @app.post("/api/v1/admin/keys/{key_id}/revoke")
    def admin_revoke_key(
        key_id: str,
        _admin: str = Depends(require_admin_auth),
    ) -> dict[str, Any]:
        if not db.revoke_api_key(key_id):
            raise HTTPException(status_code=404, detail="API key not found")
        return {"revoked": True, "id": key_id}

    register_admin_ui(app)
    return app
