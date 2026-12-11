"""Server-rendered Admin Console routes with revocable session cookies and CSRF protection."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

from fastapi import APIRouter, FastAPI, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from linkguard.features import canonicalize_url, validate_domain_pattern
from linkguard.feeds import build_seed_dataset

_PKG_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(_PKG_DIR / "templates"))


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url=url, status_code=status.HTTP_303_SEE_OTHER)


def _redirect_flash(url: str, kind: str, message: str) -> RedirectResponse:
    resp = _redirect(url)
    payload = json.dumps({"kind": kind, "message": message})
    resp.set_cookie("lg_flash", payload, httponly=True, samesite="lax", max_age=30)
    return resp


def _pop_flash(request: Request) -> tuple[str | None, str | None]:
    raw = request.cookies.get("lg_flash")
    if not raw:
        return None, None
    try:
        data = json.loads(raw)
        kind = data.get("kind")
        msg = str(data.get("message") or "")
        if kind == "ok":
            return msg, None
        if kind == "err":
            return None, msg
    except Exception:
        pass
    return None, None


def _clear_flash_cookie(response: Response, request: Request) -> Response:
    if request.cookies.get("lg_flash"):
        response.delete_cookie("lg_flash")
    return response


def _auth_context(request: Request) -> tuple[str, str, str] | None:
    token = request.cookies.get("lg_session")
    signer = request.app.state.signer
    session_ver = request.app.state.db.get_session_version()
    username = signer.verify(token, expected_version=session_ver)
    if not username or not token:
        return None
    return username, token, signer.csrf_token(token)


def _require_csrf(request: Request, token: str, csrf_token: str | None) -> None:
    if not request.app.state.signer.verify_csrf(token, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")


def _base_ctx(
    request: Request,
    *,
    nav: str,
    admin_user: str,
    csrf_token: str,
    flash_ok: str | None = None,
    flash_err: str | None = None,
) -> dict[str, Any]:
    db = request.app.state.db
    mgr = request.app.state.model_manager
    cookie_ok, cookie_err = _pop_flash(request)
    return {
        "request": request,
        "nav": nav,
        "admin_user": admin_user,
        "csrf_token": csrf_token,
        "counts": db.summary_counts(),
        "active_model_version": mgr.active_version,
        "sandbox_enabled": request.app.state.settings.sandbox_enabled,
        "flash_ok": flash_ok or cookie_ok,
        "flash_err": flash_err or cookie_err,
    }


def register_admin_ui(app: FastAPI) -> None:
    """Mount static assets and register Admin Console SSR routes on the FastAPI app."""
    app.mount("/static", StaticFiles(directory=str(_PKG_DIR / "static")), name="static")
    router = APIRouter()

    @router.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return _redirect("/admin")

    @router.get("/login", response_class=HTMLResponse, include_in_schema=False)
    def login_page(request: Request) -> HTMLResponse:
        if _auth_context(request) is not None:
            return _redirect("/admin")  # type: ignore[return-value]
        return templates.TemplateResponse(request, "login.html", {"error": None, "username": "admin"})

    @router.post("/login", response_class=HTMLResponse, include_in_schema=False)
    def login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
    ) -> HTMLResponse:
        client_ip = request.client.host if request.client else "unknown"
        decision = request.app.state.login_limiter.check(f"login:{client_ip}")
        if not decision.allowed:
            return templates.TemplateResponse(
                request,
                "login.html",
                {"error": f"Too many login attempts. Wait {decision.retry_after} seconds.", "username": username},
                status_code=429,
            )

        db = request.app.state.db
        if not db.authenticate_admin(username.strip(), password):
            return templates.TemplateResponse(
                request,
                "login.html",
                {"error": "Invalid username or password.", "username": username.strip()},
                status_code=401,
            )

        ver = db.get_session_version()
        token = request.app.state.signer.sign(username.strip(), ttl_seconds=86_400, version=ver)
        resp = _redirect("/admin")
        resp.set_cookie(
            key="lg_session",
            value=token,
            httponly=True,
            samesite="lax",
            max_age=86_400,
        )
        return resp  # type: ignore[return-value]

    @router.post("/logout", include_in_schema=False)
    def logout(request: Request, csrf_token: str = Form(default="")) -> RedirectResponse:
        auth = _auth_context(request)
        if auth:
            _, session_tok, _ = auth
            _require_csrf(request, session_tok, csrf_token)
            request.app.state.db.bump_session_version()
        resp = _redirect("/login")
        resp.delete_cookie("lg_session")
        return resp

    @router.get("/admin", response_class=HTMLResponse, include_in_schema=False)
    def admin_verdicts(
        request: Request,
        verdict: str | None = None,
        q: str | None = None,
        tested: str | None = None,
    ) -> HTMLResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")  # type: ignore[return-value]
        user, _, csrf = auth
        db = request.app.state.db
        ctx = _base_ctx(request, nav="verdicts", admin_user=user, csrf_token=csrf)
        ctx["verdict_filter"] = verdict if verdict in ("safe", "suspicious", "phishing") else None
        ctx["search"] = q or ""
        ctx["verdicts"] = db.query_verdicts(verdict_filter=ctx["verdict_filter"], search=q, limit=100)
        ctx["tested_result"] = db.get_verdict(tested) if tested else None
        resp = templates.TemplateResponse(request, "verdicts.html", ctx)
        return _clear_flash_cookie(resp, request)  # type: ignore[return-value]

    @router.post("/admin/check", include_in_schema=False)
    def admin_check_url(
        request: Request,
        url: str = Form(...),
        inspect_page: str | None = Form(default=None),
        csrf_token: str = Form(default=""),
    ) -> RedirectResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")
        user, session_tok, _ = auth
        _require_csrf(request, session_tok, csrf_token)
        try:
            res = request.app.state.checker.check_url(
                url,
                inspect_page=bool(inspect_page),
                client_source="console",
                actor=user,
                bypass_cache=bool(inspect_page),
            )
            return _redirect(f"/admin?tested={quote_plus(res['verdict_id'])}")
        except ValueError as exc:
            return _redirect_flash("/admin", "err", str(exc))

    @router.get("/admin/domains", response_class=HTMLResponse, include_in_schema=False)
    def admin_domains(request: Request) -> HTMLResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")  # type: ignore[return-value]
        user, _, csrf = auth
        ctx = _base_ctx(request, nav="domains", admin_user=user, csrf_token=csrf)
        ctx["domains"] = request.app.state.db.top_flagged_domains(limit=30)
        resp = templates.TemplateResponse(request, "domains.html", ctx)
        return _clear_flash_cookie(resp, request)  # type: ignore[return-value]

    @router.get("/admin/lists", response_class=HTMLResponse, include_in_schema=False)
    def admin_lists(request: Request) -> HTMLResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")  # type: ignore[return-value]
        user, _, csrf = auth
        db = request.app.state.db
        ctx = _base_ctx(request, nav="lists", admin_user=user, csrf_token=csrf)
        ctx["rules"] = db.list_rules()
        ctx["list_version"] = db.get_list_version()
        ctx["form_data"] = {"rule_type": "allow", "match_type": "domain", "pattern": "", "note": ""}
        resp = templates.TemplateResponse(request, "lists.html", ctx)
        return _clear_flash_cookie(resp, request)  # type: ignore[return-value]

    @router.post("/admin/lists", response_class=HTMLResponse, include_in_schema=False)
    def admin_add_rule(
        request: Request,
        rule_type: str = Form(...),
        match_type: str = Form(...),
        pattern: str = Form(...),
        note: str = Form(default=""),
        csrf_token: str = Form(default=""),
    ) -> HTMLResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")  # type: ignore[return-value]
        user, session_tok, csrf = auth
        _require_csrf(request, session_tok, csrf_token)
        db = request.app.state.db
        try:
            cleaned = (
                canonicalize_url(pattern)
                if match_type == "url"
                else validate_domain_pattern(pattern)
            )
            db.add_rule(rule_type, match_type, cleaned, note, created_by=user)
            return _redirect_flash(
                "/admin/lists",
                "ok",
                f"Saved {rule_type} rule for {cleaned}. Cache updated immediately.",
            )  # type: ignore[return-value]
        except ValueError as exc:
            ctx = _base_ctx(
                request,
                nav="lists",
                admin_user=user,
                csrf_token=csrf,
                flash_err=str(exc),
            )
            ctx["rules"] = db.list_rules()
            ctx["list_version"] = db.get_list_version()
            ctx["form_data"] = {
                "rule_type": rule_type,
                "match_type": match_type,
                "pattern": pattern,
                "note": note,
            }
            return templates.TemplateResponse(request, "lists.html", ctx, status_code=422)

    @router.post("/admin/lists/{rule_id}/delete", include_in_schema=False)
    def admin_delete_rule(
        request: Request,
        rule_id: int,
        csrf_token: str = Form(default=""),
    ) -> RedirectResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")
        _, session_tok, _ = auth
        _require_csrf(request, session_tok, csrf_token)
        request.app.state.db.delete_rule(rule_id)
        return _redirect_flash("/admin/lists", "ok", "Rule removed.")

    @router.get("/admin/reports", response_class=HTMLResponse, include_in_schema=False)
    def admin_reports(request: Request, status: str | None = None) -> HTMLResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")  # type: ignore[return-value]
        user, _, csrf = auth
        ctx = _base_ctx(request, nav="reports", admin_user=user, csrf_token=csrf)
        ctx["status_filter"] = (
            status if status in ("open", "approved_allowlist", "confirmed_phishing") else None
        )
        ctx["reports"] = request.app.state.db.list_reports(status=ctx["status_filter"])
        resp = templates.TemplateResponse(request, "reports.html", ctx)
        return _clear_flash_cookie(resp, request)  # type: ignore[return-value]

    @router.post("/admin/reports/{report_id}/resolve", include_in_schema=False)
    def admin_resolve_report(
        request: Request,
        report_id: str,
        action: str = Form(...),
        note: str = Form(default=""),
        csrf_token: str = Form(default=""),
    ) -> RedirectResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")
        user, session_tok, _ = auth
        _require_csrf(request, session_tok, csrf_token)
        try:
            updated = request.app.state.db.resolve_report(
                report_id,
                action=action,
                note=note,
                resolved_by=user,
                allow_domain=True,
            )
        except ValueError as exc:
            return _redirect_flash("/admin/reports", "err", str(exc))
        if not updated:
            return _redirect_flash("/admin/reports", "err", "Report not found.")
        msg = (
            f"Approved report and added '{updated['domain']}' to allowlist."
            if action == "approve_allowlist"
            else f"Confirmed '{updated['domain']}' as phishing."
        )
        return _redirect_flash("/admin/reports", "ok", msg)

    @router.get("/admin/models", response_class=HTMLResponse, include_in_schema=False)
    def admin_models(request: Request) -> HTMLResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")  # type: ignore[return-value]
        user, _, csrf = auth
        db = request.app.state.db
        ctx = _base_ctx(request, nav="models", admin_user=user, csrf_token=csrf)
        ctx["active_model"] = db.get_active_model_record()
        ctx["versions"] = db.list_model_versions()
        resp = templates.TemplateResponse(request, "models.html", ctx)
        return _clear_flash_cookie(resp, request)  # type: ignore[return-value]

    @router.post("/admin/models/retrain", include_in_schema=False)
    def admin_retrain_model(
        request: Request,
        version: str = Form(default=""),
        feed_source: str = Form(default=""),
        include_console_feedback: str | None = Form(default=None),
        csrf_token: str = Form(default=""),
    ) -> RedirectResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")
        _, session_tok, _ = auth
        _require_csrf(request, session_tok, csrf_token)

        cfg = request.app.state.settings
        seed_csv = cfg.data_dir / "seed_urls.csv"
        if not seed_csv.exists():
            build_seed_dataset(seed_csv)

        feeds: list[str] = []
        if feed_source.strip():
            feeds.append(feed_source.strip())
        elif (cfg.data_dir / "sample_public_feed.txt").exists():
            feeds.append(str(cfg.data_dir / "sample_public_feed.txt"))

        try:
            candidate = request.app.state.model_manager.train_candidate(
                seed_csv=seed_csv,
                feed_sources=feeds,
                include_console_feedback=bool(include_console_feedback),
                version=version.strip() or None,
            )
        except ValueError as exc:
            return _redirect_flash("/admin/models", "err", str(exc))

        msg = (
            f"Staged candidate model '{candidate['version']}' "
            f"(F1 {candidate['metrics']['f1']*100:.1f}%, ROC-AUC {candidate['metrics']['roc_auc']:.4f}). "
            "Review metrics below before activating."
        )
        return _redirect_flash("/admin/models", "ok", msg)

    @router.post("/admin/models/{version}/activate", include_in_schema=False)
    def admin_activate_model(
        request: Request,
        version: str,
        csrf_token: str = Form(default=""),
    ) -> RedirectResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")
        _, session_tok, _ = auth
        _require_csrf(request, session_tok, csrf_token)
        try:
            request.app.state.model_manager.activate_model(version)
            request.app.state.cache.clear()
            return _redirect_flash("/admin/models", "ok", f"Activated model {version}. Cache cleared.")
        except Exception as exc:
            return _redirect_flash("/admin/models", "err", str(exc))

    @router.get("/admin/keys", response_class=HTMLResponse, include_in_schema=False)
    def admin_keys(request: Request) -> HTMLResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")  # type: ignore[return-value]
        user, _, csrf = auth
        ctx = _base_ctx(request, nav="keys", admin_user=user, csrf_token=csrf)
        ctx["keys"] = request.app.state.db.list_api_keys()
        ctx["created_raw_key"] = None
        resp = templates.TemplateResponse(request, "keys.html", ctx)
        return _clear_flash_cookie(resp, request)  # type: ignore[return-value]

    @router.post("/admin/keys", response_class=HTMLResponse, include_in_schema=False)
    def admin_create_key(
        request: Request,
        name: str = Form(...),
        role: str = Form(default="extension"),
        csrf_token: str = Form(default=""),
    ) -> HTMLResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")  # type: ignore[return-value]
        user, session_tok, csrf = auth
        _require_csrf(request, session_tok, csrf_token)
        raw_key, _ = request.app.state.db.create_api_key(name, role=role)
        ctx = _base_ctx(
            request,
            nav="keys",
            admin_user=user,
            csrf_token=csrf,
        )
        ctx["flash_ok"] = None
        ctx["keys"] = request.app.state.db.list_api_keys()
        ctx["created_raw_key"] = raw_key
        return templates.TemplateResponse(request, "keys.html", ctx)

    @router.post("/admin/keys/{key_id}/revoke", include_in_schema=False)
    def admin_revoke_key(
        request: Request,
        key_id: str,
        csrf_token: str = Form(default=""),
    ) -> RedirectResponse:
        auth = _auth_context(request)
        if not auth:
            return _redirect("/login")
        _, session_tok, _ = auth
        _require_csrf(request, session_tok, csrf_token)
        request.app.state.db.revoke_api_key(key_id)
        return _redirect_flash("/admin/keys", "ok", "API key revoked.")

    app.include_router(router)
