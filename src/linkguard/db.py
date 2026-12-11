"""SQLite persistence for URLs, verdicts, allow/block lists, reports, keys, and models."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from linkguard.features import canonicalize_url, validate_domain_pattern
from linkguard.security import generate_api_key, hash_api_key, hash_password, verify_password

_DUMMY_PW_HASH = hash_password("constant-time-dummy-password-placeholder")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS urls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_url TEXT UNIQUE NOT NULL,
    domain TEXT NOT NULL,
    registered_domain TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_urls_domain ON urls(domain);

CREATE TABLE IF NOT EXISTS verdicts (
    id TEXT PRIMARY KEY,
    url_id INTEGER NOT NULL REFERENCES urls(id),
    created_at TEXT NOT NULL,
    url TEXT NOT NULL,
    canonical_url TEXT NOT NULL,
    domain TEXT NOT NULL,
    registered_domain TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN ('safe', 'suspicious', 'phishing')),
    score REAL NOT NULL,
    verdict_source TEXT NOT NULL,
    model_version TEXT,
    reasons_json TEXT NOT NULL,
    sandbox_json TEXT,
    client_source TEXT NOT NULL DEFAULT 'api',
    api_key_id TEXT,
    actor TEXT
);

CREATE INDEX IF NOT EXISTS idx_verdicts_created_at ON verdicts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_verdicts_domain ON verdicts(domain);
CREATE INDEX IF NOT EXISTS idx_verdicts_verdict ON verdicts(verdict);

CREATE TABLE IF NOT EXISTS lists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_type TEXT NOT NULL CHECK(rule_type IN ('allow', 'block')),
    match_type TEXT NOT NULL CHECK(match_type IN ('domain', 'url')),
    pattern TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL,
    UNIQUE(match_type, pattern)
);

CREATE INDEX IF NOT EXISTS idx_lists_lookup ON lists(match_type, pattern);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    verdict_id TEXT REFERENCES verdicts(id),
    url_id INTEGER REFERENCES urls(id),
    url TEXT NOT NULL,
    domain TEXT NOT NULL,
    reported_verdict TEXT NOT NULL,
    user_note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'approved_allowlist', 'confirmed_phishing')),
    resolution_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    resolved_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status, created_at DESC);

CREATE TABLE IF NOT EXISTS model_versions (
    version TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK(status IN ('active', 'staged', 'archived')),
    created_at TEXT NOT NULL,
    activated_at TEXT,
    artifact_path TEXT NOT NULL,
    training_samples INTEGER NOT NULL,
    phishing_samples INTEGER NOT NULL,
    benign_samples INTEGER NOT NULL,
    source_summary_json TEXT NOT NULL,
    metrics_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('extension', 'admin')),
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS admin_users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class Database:
    """Thread-safe SQLite data access object for LinkGuard."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._last_used_lock = threading.Lock()
        self._last_used_written: dict[str, float] = {}

    @contextmanager
    def connect(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        if immediate:
            conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.execute(
                "INSERT OR IGNORE INTO system_state(key, value) VALUES('list_version', '1')"
            )
            conn.execute(
                "INSERT OR IGNORE INTO system_state(key, value) VALUES('session_version', '1')"
            )
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(verdicts)").fetchall()}
            if "actor" not in cols:
                conn.execute("ALTER TABLE verdicts ADD COLUMN actor TEXT")

    def list_tables(self) -> list[str]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        return [r["name"] for r in rows]

    def get_session_version(self) -> int:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT value FROM system_state WHERE key='session_version'"
            ).fetchone()
        return int(row["value"]) if row else 1

    def bump_session_version(self) -> int:
        with self.connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT value FROM system_state WHERE key='session_version'"
            ).fetchone()
            next_val = (int(row["value"]) if row else 1) + 1
            conn.execute(
                "INSERT OR REPLACE INTO system_state(key, value) VALUES('session_version', ?)",
                (str(next_val),),
            )
        return next_val

    def get_or_create_session_secret(self, configured: str | None = None) -> str:
        if configured:
            return configured
        candidate = secrets.token_urlsafe(32)
        with self.connect(immediate=True) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO system_state(key, value) VALUES('session_secret', ?)",
                (candidate,),
            )
            row = conn.execute(
                "SELECT value FROM system_state WHERE key='session_secret'"
            ).fetchone()
        return str(row["value"])

    def ensure_bootstrap_credentials(
        self,
        admin_user: str = "admin",
        admin_password: str | None = None,
        extension_key: str | None = None,
    ) -> dict[str, Any]:
        """Create initial admin user and extension API key if none exist yet."""
        now = _utc_now()
        result: dict[str, Any] = {
            "admin_created": False,
            "extension_key_created": False,
            "admin_user": admin_user,
            "admin_password": None,
            "extension_key": None,
        }
        with self.connect(immediate=True) as conn:
            admin_count = conn.execute("SELECT COUNT(*) FROM admin_users").fetchone()[0]
            if admin_count == 0:
                raw_pw = admin_password or secrets.token_urlsafe(14)
                conn.execute(
                    "INSERT INTO admin_users(username, password_hash, created_at) VALUES (?, ?, ?)",
                    (admin_user, hash_password(raw_pw), now),
                )
                result["admin_created"] = True
                result["admin_password"] = raw_pw

            key_count = conn.execute(
                "SELECT COUNT(*) FROM api_keys WHERE active=1 AND role='extension'"
            ).fetchone()[0]
            if key_count == 0:
                raw_key = extension_key or generate_api_key("lg_ext_")
                conn.execute(
                    """INSERT INTO api_keys(id, name, key_prefix, key_hash, role, active, created_at)
                       VALUES (?, ?, ?, ?, 'extension', 1, ?)""",
                    (
                        str(uuid.uuid4()),
                        "Default Staff Extension Key",
                        raw_key[:12],
                        hash_api_key(raw_key),
                        now,
                    ),
                )
                result["extension_key_created"] = True
                result["extension_key"] = raw_key
        return result

    def authenticate_admin(self, username: str, password: str) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT password_hash FROM admin_users WHERE username = ?",
                (username,),
            ).fetchone()
        if not row:
            verify_password(password, _DUMMY_PW_HASH)
            return False
        return verify_password(password, row["password_hash"])

    def verify_api_key(self, raw_key: str | None) -> dict[str, Any] | None:
        if not raw_key:
            return None
        key_hash = hash_api_key(raw_key.strip())
        with self.connect() as conn:
            row = conn.execute(
                "SELECT id, name, key_prefix, role, active FROM api_keys WHERE key_hash = ? AND active = 1",
                (key_hash,),
            ).fetchone()
            if not row:
                return None
            key_id = str(row["id"])
            should_update = False
            now_mono = time.monotonic()
            with self._last_used_lock:
                prev = self._last_used_written.get(key_id, 0.0)
                if now_mono - prev >= 60.0:
                    self._last_used_written[key_id] = now_mono
                    should_update = True
            if should_update:
                conn.execute(
                    "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
                    (_utc_now(), key_id),
                )
            return dict(row)

    def create_api_key(self, name: str, role: str = "extension") -> tuple[str, dict[str, Any]]:
        if role not in ("extension", "admin"):
            raise ValueError("role must be 'extension' or 'admin'")
        prefix = "lg_ext_" if role == "extension" else "lg_adm_"
        raw_key = generate_api_key(prefix)
        key_id = str(uuid.uuid4())
        now = _utc_now()
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO api_keys(id, name, key_prefix, key_hash, role, active, created_at)
                   VALUES (?, ?, ?, ?, ?, 1, ?)""",
                (key_id, name.strip() or "Unnamed Key", raw_key[:12], hash_api_key(raw_key), role, now),
            )
            row = conn.execute(
                "SELECT id, name, key_prefix, role, active, created_at, last_used_at FROM api_keys WHERE id = ?",
                (key_id,),
            ).fetchone()
        return raw_key, dict(row)

    def list_api_keys(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, name, key_prefix, role, active, created_at, last_used_at FROM api_keys ORDER BY created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def revoke_api_key(self, key_id: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute("UPDATE api_keys SET active = 0 WHERE id = ?", (key_id,))
        return cur.rowcount > 0

    def get_list_version(self) -> int:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT value FROM system_state WHERE key='list_version'"
            ).fetchone()
        return int(row["value"]) if row else 1

    def _bump_list_version(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT value FROM system_state WHERE key='list_version'").fetchone()
        next_val = (int(row["value"]) if row else 1) + 1
        conn.execute(
            "INSERT OR REPLACE INTO system_state(key, value) VALUES('list_version', ?)",
            (str(next_val),),
        )
        return next_val

    def add_rule(
        self,
        rule_type: str,
        match_type: str,
        pattern: str,
        note: str = "",
        created_by: str = "admin",
    ) -> dict[str, Any]:
        if rule_type not in ("allow", "block"):
            raise ValueError("rule_type must be 'allow' or 'block'")
        if match_type not in ("domain", "url"):
            raise ValueError("match_type must be 'domain' or 'url'")
        norm_pattern = (
            validate_domain_pattern(pattern)
            if match_type == "domain"
            else canonicalize_url(pattern)
        )
        now = _utc_now()
        with self.connect(immediate=True) as conn:
            conn.execute(
                """INSERT INTO lists(rule_type, match_type, pattern, note, created_by, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(match_type, pattern) DO UPDATE SET
                       rule_type = excluded.rule_type,
                       note = excluded.note,
                       created_by = excluded.created_by,
                       created_at = excluded.created_at""",
                (rule_type, match_type, norm_pattern, note.strip(), created_by, now),
            )
            self._bump_list_version(conn)
            row = conn.execute(
                "SELECT * FROM lists WHERE match_type = ? AND pattern = ?",
                (match_type, norm_pattern),
            ).fetchone()
        return dict(row)

    def delete_rule(self, rule_id: int) -> bool:
        with self.connect(immediate=True) as conn:
            cur = conn.execute("DELETE FROM lists WHERE id = ?", (rule_id,))
            if cur.rowcount > 0:
                self._bump_list_version(conn)
                return True
        return False

    def list_rules(self, rule_type: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if rule_type in ("allow", "block"):
                rows = conn.execute(
                    "SELECT * FROM lists WHERE rule_type = ? ORDER BY created_at DESC, id DESC",
                    (rule_type,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM lists ORDER BY created_at DESC, id DESC"
                ).fetchall()
        return [dict(r) for r in rows]

    def match_rule(self, raw_url: str, canonical_url: str, domain: str) -> dict[str, Any] | None:
        """Return most specific matching rule: exact URL first, then longest matching domain suffix."""
        norm_domain = domain.strip().lower().rstrip(".")
        candidates = []
        parts = [p for p in norm_domain.split(".") if p]
        for i in range(len(parts)):
            candidates.append(".".join(parts[i:]))

        with self.connect() as conn:
            url_row = conn.execute(
                "SELECT * FROM lists WHERE match_type='url' AND pattern IN (?, ?) LIMIT 1",
                (canonical_url, raw_url.strip()),
            ).fetchone()
            if url_row:
                return dict(url_row)

            for dom in candidates:
                dom_row = conn.execute(
                    "SELECT * FROM lists WHERE match_type='domain' AND pattern = ? LIMIT 1",
                    (dom,),
                ).fetchone()
                if dom_row:
                    return dict(dom_row)
        return None

    def _upsert_url(
        self, conn: sqlite3.Connection, canonical_url: str, domain: str, registered_domain: str, now: str
    ) -> int:
        row = conn.execute(
            """INSERT INTO urls(canonical_url, domain, registered_domain, first_seen_at, last_seen_at, hit_count)
               VALUES (?, ?, ?, ?, ?, 1)
               ON CONFLICT(canonical_url) DO UPDATE SET
                   last_seen_at = excluded.last_seen_at,
                   hit_count = hit_count + 1
               RETURNING id""",
            (canonical_url, domain, registered_domain, now, now),
        ).fetchone()
        return int(row["id"])

    def record_verdict(
        self,
        *,
        url: str,
        canonical_url: str,
        domain: str,
        registered_domain: str,
        verdict: str,
        score: float,
        verdict_source: str,
        model_version: str | None,
        reasons: list[dict[str, Any]],
        sandbox: dict[str, Any] | None,
        client_source: str,
        api_key_id: str | None,
        actor: str | None = None,
    ) -> str:
        verdict_id = str(uuid.uuid4())
        now = _utc_now()
        with self.connect(immediate=True) as conn:
            url_id = self._upsert_url(conn, canonical_url, domain, registered_domain, now)
            conn.execute(
                """INSERT INTO verdicts(
                       id, url_id, created_at, url, canonical_url, domain, registered_domain,
                       verdict, score, verdict_source, model_version, reasons_json,
                       sandbox_json, client_source, api_key_id, actor
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    verdict_id,
                    url_id,
                    now,
                    url,
                    canonical_url,
                    domain,
                    registered_domain,
                    verdict,
                    float(score),
                    verdict_source,
                    model_version,
                    json.dumps(reasons),
                    json.dumps(sandbox) if sandbox is not None else None,
                    client_source,
                    api_key_id,
                    actor,
                ),
            )
        return verdict_id

    def get_verdict(self, verdict_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """SELECT v.*, k.name AS api_key_name
                   FROM verdicts v
                   LEFT JOIN api_keys k ON v.api_key_id = k.id
                   WHERE v.id = ?""",
                (verdict_id,),
            ).fetchone()
        if not row:
            return None
        return self._hydrate_verdict(row)

    @staticmethod
    def _hydrate_verdict(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["reasons"] = json.loads(item.pop("reasons_json") or "[]")
        raw_sbx = item.pop("sandbox_json", None)
        item["sandbox"] = json.loads(raw_sbx) if raw_sbx else None
        key_name = item.pop("api_key_name", None)
        actor = item.get("actor")
        item["checked_by"] = actor or key_name or item.get("client_source") or "api"
        return item

    def query_verdicts(
        self,
        *,
        verdict_filter: str | None = None,
        search: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if verdict_filter in ("safe", "suspicious", "phishing"):
            clauses.append("v.verdict = ?")
            params.append(verdict_filter)
        if search and search.strip():
            like = f"%{search.strip()}%"
            clauses.append("(v.url LIKE ? OR v.domain LIKE ?)")
            params.extend([like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""SELECT v.*, k.name AS api_key_name
                  FROM verdicts v
                  LEFT JOIN api_keys k ON v.api_key_id = k.id
                  {where}
                  ORDER BY v.created_at DESC
                  LIMIT ?"""
        params.append(max(1, min(limit, 500)))
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._hydrate_verdict(r) for r in rows]

    def summary_counts(self) -> dict[str, int]:
        with self.connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0]
            phishing = conn.execute("SELECT COUNT(*) FROM verdicts WHERE verdict='phishing'").fetchone()[0]
            suspicious = conn.execute("SELECT COUNT(*) FROM verdicts WHERE verdict='suspicious'").fetchone()[0]
            safe = conn.execute("SELECT COUNT(*) FROM verdicts WHERE verdict='safe'").fetchone()[0]
            open_reports = conn.execute("SELECT COUNT(*) FROM reports WHERE status='open'").fetchone()[0]
            rules = conn.execute("SELECT COUNT(*) FROM lists").fetchone()[0]
        return {
            "total_checks": total,
            "phishing_count": phishing,
            "suspicious_count": suspicious,
            "safe_count": safe,
            "open_reports": open_reports,
            "list_rules": rules,
        }

    def top_flagged_domains(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """SELECT
                       domain,
                       COUNT(*) AS flagged_count,
                       ROUND(AVG(score), 3) AS avg_score,
                       MAX(score) AS max_score,
                       MAX(created_at) AS last_seen_at,
                       MAX(CASE WHEN verdict='phishing' THEN 1 ELSE 0 END) AS has_phishing
                   FROM verdicts
                   WHERE verdict IN ('phishing', 'suspicious')
                   GROUP BY domain
                   ORDER BY flagged_count DESC, max_score DESC
                   LIMIT ?""",
                (max(1, min(limit, 100)),),
            ).fetchall()
        return [dict(r) for r in rows]

    def create_report(
        self,
        *,
        verdict_id: str | None,
        url: str,
        domain: str,
        reported_verdict: str,
        user_note: str = "",
    ) -> str:
        report_id = str(uuid.uuid4())
        now = _utc_now()
        with self.connect(immediate=True) as conn:
            url_id = None
            safe_verdict_id = None
            if verdict_id:
                vrow = conn.execute(
                    "SELECT id, url_id FROM verdicts WHERE id = ?", (verdict_id,)
                ).fetchone()
                if vrow:
                    safe_verdict_id = str(vrow["id"])
                    url_id = vrow["url_id"]
            conn.execute(
                """INSERT INTO reports(
                       id, verdict_id, url_id, url, domain, reported_verdict, user_note, status, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)""",
                (
                    report_id,
                    safe_verdict_id,
                    url_id,
                    url.strip(),
                    domain.strip().lower(),
                    reported_verdict,
                    user_note.strip(),
                    now,
                ),
            )
        return report_id

    def list_reports(self, status: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if status in ("open", "approved_allowlist", "confirmed_phishing"):
                rows = conn.execute(
                    "SELECT * FROM reports WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM reports ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END, created_at DESC"
                ).fetchall()
        return [dict(r) for r in rows]

    def resolve_report(
        self,
        report_id: str,
        *,
        action: str,
        note: str = "",
        resolved_by: str = "admin",
        allow_domain: bool = True,
    ) -> dict[str, Any] | None:
        if action not in ("approve_allowlist", "confirm_phishing"):
            raise ValueError("action must be 'approve_allowlist' or 'confirm_phishing'")
        status = "approved_allowlist" if action == "approve_allowlist" else "confirmed_phishing"
        now = _utc_now()
        with self.connect(immediate=True) as conn:
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
            if not row:
                return None
            cur = conn.execute(
                """UPDATE reports
                   SET status = ?, resolution_note = ?, resolved_at = ?, resolved_by = ?
                   WHERE id = ? AND status = 'open'""",
                (status, note.strip(), now, resolved_by, report_id),
            )
            if cur.rowcount == 0:
                existing = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
                return dict(existing) if existing else None
            if action == "approve_allowlist":
                match_type = "domain" if allow_domain and row["domain"] else "url"
                pattern = row["domain"] if match_type == "domain" else row["url"]
                conn.execute(
                    """INSERT INTO lists(rule_type, match_type, pattern, note, created_by, created_at)
                       VALUES ('allow', ?, ?, ?, ?, ?)
                       ON CONFLICT(match_type, pattern) DO UPDATE SET
                           rule_type='allow', note=excluded.note, created_by=excluded.created_by, created_at=excluded.created_at""",
                    (match_type, pattern, note.strip() or "Approved staff false-positive report", resolved_by, now),
                )
                self._bump_list_version(conn)
            updated = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        return dict(updated)

    def record_model_version(
        self,
        *,
        version: str,
        status: str,
        artifact_path: str,
        training_samples: int,
        phishing_samples: int,
        benign_samples: int,
        source_summary: dict[str, Any],
        metrics: dict[str, Any],
    ) -> dict[str, Any]:
        now = _utc_now()
        activated_at = now if status == "active" else None
        with self.connect(immediate=True) as conn:
            if status == "active":
                conn.execute("UPDATE model_versions SET status='archived' WHERE status='active'")
            conn.execute(
                """INSERT OR REPLACE INTO model_versions(
                       version, status, created_at, activated_at, artifact_path,
                       training_samples, phishing_samples, benign_samples,
                       source_summary_json, metrics_json
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    version,
                    status,
                    now,
                    activated_at,
                    artifact_path,
                    training_samples,
                    phishing_samples,
                    benign_samples,
                    json.dumps(source_summary),
                    json.dumps(metrics),
                ),
            )
            if status == "active":
                conn.execute(
                    "INSERT OR REPLACE INTO system_state(key, value) VALUES('active_model_version', ?)",
                    (version,),
                )
        return self.get_model_version(version)  # type: ignore[return-value]

    def update_model_artifact_path(self, version: str, artifact_path: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE model_versions SET artifact_path = ? WHERE version = ?",
                (artifact_path, version),
            )

    def activate_model_version(self, version: str) -> dict[str, Any]:
        now = _utc_now()
        with self.connect(immediate=True) as conn:
            target = conn.execute(
                "SELECT * FROM model_versions WHERE version = ?", (version,)
            ).fetchone()
            if not target:
                raise KeyError(f"Unknown model version: {version}")
            conn.execute("UPDATE model_versions SET status='archived' WHERE status='active'")
            conn.execute(
                "UPDATE model_versions SET status='active', activated_at=? WHERE version=?",
                (now, version),
            )
            conn.execute(
                "INSERT OR REPLACE INTO system_state(key, value) VALUES('active_model_version', ?)",
                (version,),
            )
        return self.get_model_version(version)  # type: ignore[return-value]

    def get_model_version(self, version: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM model_versions WHERE version = ?", (version,)
            ).fetchone()
        return self._hydrate_model(row) if row else None

    def get_active_model_record(self) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM model_versions WHERE status='active' ORDER BY activated_at DESC LIMIT 1"
            ).fetchone()
        return self._hydrate_model(row) if row else None

    def list_model_versions(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM model_versions ORDER BY created_at DESC"
            ).fetchall()
        return [self._hydrate_model(r) for r in rows]

    @staticmethod
    def _hydrate_model(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["source_summary"] = json.loads(item.pop("source_summary_json") or "{}")
        item["metrics"] = json.loads(item.pop("metrics_json") or "{}")
        return item

    def get_training_feedback(self) -> list[tuple[str, int, str]]:
        """Return labeled (url, label, origin) tuples derived from admin lists & resolved reports."""
        samples: list[tuple[str, int, str]] = []
        with self.connect() as conn:
            rep_rows = conn.execute(
                "SELECT url, status FROM reports WHERE status IN ('approved_allowlist', 'confirmed_phishing')"
            ).fetchall()
            for r in rep_rows:
                label = 0 if r["status"] == "approved_allowlist" else 1
                samples.append((r["url"], label, "console_report"))

            rule_rows = conn.execute("SELECT rule_type, match_type, pattern FROM lists").fetchall()
            for r in rule_rows:
                label = 0 if r["rule_type"] == "allow" else 1
                url = r["pattern"] if r["match_type"] == "url" else f"https://{r['pattern']}/"
                samples.append((url, label, "console_list"))
        return samples
