"""
Dual-engine Database Layer supporting PostgreSQL (Docker Compose) and SQLite WAL (native mode).
Automatically adapts placeholders, schema DDL, and handles startup task recovery.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from app.config import DATABASE_URL, DB_PATH, ensure_data_directories

try:
    import psycopg
    from psycopg.rows import dict_row
    HAS_PSYCOPG = True
except ImportError:
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]
    HAS_PSYCOPG = False


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_schema_statements(is_postgres: bool) -> List[str]:
    auto_pk = "SERIAL PRIMARY KEY" if is_postgres else "INTEGER PRIMARY KEY AUTOINCREMENT"
    return [
        """
        CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS scopes (
            project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
            authorized_ips TEXT NOT NULL DEFAULT '[]',
            authorized_cidrs TEXT NOT NULL DEFAULT '[]',
            authorized_domains TEXT NOT NULL DEFAULT '[]',
            excluded_ips TEXT NOT NULL DEFAULT '[]',
            excluded_domains TEXT NOT NULL DEFAULT '[]',
            permitted_categories TEXT NOT NULL DEFAULT '["port_scan","service_enum","web_assessment","directory_discovery","subdomain_passive","cloud_passive","container_scan","auth_posture","network_audit","dns_tls_audit"]',
            testing_window_enabled INTEGER NOT NULL DEFAULT 0,
            testing_window_start TEXT NOT NULL DEFAULT '00:00',
            testing_window_end TEXT NOT NULL DEFAULT '23:59',
            rate_limit_rps REAL NOT NULL DEFAULT 2.0,
            max_concurrent_targets INTEGER NOT NULL DEFAULT 1,
            authorization_notes TEXT DEFAULT '',
            contact_info TEXT DEFAULT '',
            updated_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS assets (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            asset_type TEXT NOT NULL,
            value TEXT NOT NULL,
            normalized_value TEXT NOT NULL,
            ip_address TEXT DEFAULT '',
            domain TEXT DEFAULT '',
            port INTEGER,
            protocol TEXT DEFAULT '',
            service_name TEXT DEFAULT '',
            service_version TEXT DEFAULT '',
            url TEXT DEFAULT '',
            verification_status TEXT NOT NULL DEFAULT 'verified',
            discovery_source TEXT DEFAULT '',
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(project_id, asset_type, normalized_value)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS asset_edges (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            source_asset_id TEXT NOT NULL,
            target_asset_id TEXT NOT NULL,
            relation TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(project_id, source_asset_id, target_asset_id, relation)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS tasks (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            parent_task_id TEXT,
            mode TEXT NOT NULL,
            phase TEXT NOT NULL DEFAULT 'initializing',
            target TEXT NOT NULL,
            tool TEXT NOT NULL,
            operation TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            progress REAL,
            progress_indeterminate INTEGER NOT NULL DEFAULT 1,
            current_rate REAL NOT NULL DEFAULT 0.0,
            ports_discovered INTEGER NOT NULL DEFAULT 0,
            urls_discovered INTEGER NOT NULL DEFAULT 0,
            findings_discovered INTEGER NOT NULL DEFAULT 0,
            executed_command TEXT DEFAULT '',
            working_directory TEXT DEFAULT '',
            tool_version TEXT DEFAULT '',
            exit_code INTEGER,
            scan_config_json TEXT NOT NULL DEFAULT '{}',
            results_json TEXT NOT NULL DEFAULT '{}',
            stdout_tail TEXT DEFAULT '',
            stderr_tail TEXT DEFAULT '',
            error_message TEXT DEFAULT '',
            log_file_path TEXT DEFAULT '',
            checkpoint_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS task_logs (
            id {auto_pk},
            task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
            timestamp TEXT NOT NULL,
            level TEXT NOT NULL DEFAULT 'INFO',
            message TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            fingerprint TEXT NOT NULL,
            asset TEXT NOT NULL,
            ip_address TEXT DEFAULT '',
            domain TEXT DEFAULT '',
            port INTEGER,
            service TEXT DEFAULT '',
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            technical_impact TEXT DEFAULT '',
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL DEFAULT 'medium',
            cve TEXT DEFAULT '',
            cwe TEXT DEFAULT '',
            owasp_category TEXT DEFAULT '',
            cvss REAL,
            evidence TEXT DEFAULT '',
            raw_output TEXT DEFAULT '',
            screenshot_path TEXT DEFAULT '',
            affected_endpoint TEXT DEFAULT '',
            detection_tool TEXT NOT NULL,
            tool_version TEXT DEFAULT '',
            detection_timestamp TEXT NOT NULL,
            assessment_method TEXT DEFAULT '',
            recommended_fix TEXT DEFAULT '',
            references_json TEXT NOT NULL DEFAULT '[]',
            verification_status TEXT NOT NULL DEFAULT 'new',
            assigned_to TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            assessment_run_id TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(project_id, fingerprint)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS assessment_runs (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            mode TEXT NOT NULL,
            summary TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'running',
            targets_count INTEGER NOT NULL DEFAULT 0,
            findings_count INTEGER NOT NULL DEFAULT 0,
            started_at TEXT NOT NULL,
            finished_at TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS evidence_artifacts (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            task_id TEXT DEFAULT '',
            artifact_type TEXT NOT NULL,
            tool TEXT NOT NULL,
            tool_version TEXT DEFAULT '',
            target TEXT NOT NULL,
            executed_command TEXT DEFAULT '',
            file_path TEXT DEFAULT '',
            summary TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS scan_profiles (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            description TEXT DEFAULT '',
            profile_type TEXT NOT NULL DEFAULT 'custom',
            config_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id {auto_pk},
            project_id TEXT DEFAULT '',
            task_id TEXT DEFAULT '',
            event_type TEXT NOT NULL,
            actor TEXT NOT NULL DEFAULT 'system',
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS discovered_ports (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            assessment_run_id TEXT DEFAULT '',
            ip_address TEXT NOT NULL,
            port INTEGER NOT NULL,
            protocol TEXT NOT NULL DEFAULT 'tcp',
            state TEXT NOT NULL DEFAULT 'open',
            nmap_service TEXT DEFAULT '',
            nmap_version TEXT DEFAULT '',
            web_status TEXT NOT NULL DEFAULT 'pending',
            web_scheme TEXT DEFAULT '',
            web_url TEXT DEFAULT '',
            web_server TEXT DEFAULT '',
            web_title TEXT DEFAULT '',
            web_confidence TEXT DEFAULT 'low',
            manual_verified INTEGER NOT NULL DEFAULT 0,
            error_detail TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(project_id, ip_address, port, protocol)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS tool_states (
            tool_name TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL DEFAULT 1,
            custom_args_json TEXT NOT NULL DEFAULT '{}',
            last_execution TEXT DEFAULT '',
            last_status TEXT DEFAULT '',
            last_error TEXT DEFAULT '',
            last_duration_sec REAL DEFAULT 0.0,
            updated_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS tool_help_cache (
            cache_key TEXT PRIMARY KEY,
            tool_name TEXT NOT NULL,
            subcommand TEXT NOT NULL DEFAULT '',
            version TEXT DEFAULT '',
            executable_path TEXT DEFAULT '',
            help_source TEXT DEFAULT '',
            raw_output TEXT NOT NULL DEFAULT '',
            cached_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS cve_intel_cache (
            cache_key TEXT PRIMARY KEY,
            vendor TEXT DEFAULT '',
            product TEXT DEFAULT '',
            version TEXT DEFAULT '',
            cpe TEXT DEFAULT '',
            confidence TEXT DEFAULT 'not_enough_information',
            cves_json TEXT NOT NULL DEFAULT '[]',
            sources_json TEXT NOT NULL DEFAULT '[]',
            fetched_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS burp_http_history (
            id TEXT PRIMARY KEY,
            project_id TEXT DEFAULT '',
            method TEXT NOT NULL,
            url TEXT NOT NULL,
            status_code INTEGER DEFAULT 0,
            request_raw TEXT DEFAULT '',
            response_raw TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS api_assessments (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            assessment_run_id TEXT DEFAULT '',
            spec_type TEXT DEFAULT 'openapi',
            base_url TEXT NOT NULL,
            auth_mode TEXT DEFAULT 'none',
            endpoints_count INTEGER NOT NULL DEFAULT 0,
            endpoints_json TEXT NOT NULL DEFAULT '[]',
            findings_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS scheduled_scans (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            module TEXT NOT NULL,
            interval_minutes INTEGER NOT NULL DEFAULT 1440,
            risk_level TEXT NOT NULL DEFAULT 'medium',
            config_json TEXT NOT NULL DEFAULT '{}',
            enabled INTEGER NOT NULL DEFAULT 1,
            last_run_at TEXT DEFAULT '',
            next_run_at TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS ai_chat_sessions (
            id TEXT PRIMARY KEY,
            project_id TEXT DEFAULT '',
            title TEXT NOT NULL,
            task_type TEXT DEFAULT 'chat',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS ai_chat_messages (
            id {auto_pk},
            session_id TEXT NOT NULL REFERENCES ai_chat_sessions(id) ON DELETE CASCADE,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            provider TEXT DEFAULT '',
            model TEXT DEFAULT '',
            task_type TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_ai_chat_messages_session ON ai_chat_messages(session_id, id)",
        """
        CREATE TABLE IF NOT EXISTS discovered_endpoints (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            assessment_run_id TEXT DEFAULT '',
            url TEXT NOT NULL,
            method TEXT NOT NULL DEFAULT 'GET',
            source TEXT NOT NULL DEFAULT 'web_assessor',
            status_code INTEGER,
            parameters_json TEXT NOT NULL DEFAULT '[]',
            suspected_categories_json TEXT NOT NULL DEFAULT '[]',
            param_hints_json TEXT NOT NULL DEFAULT '{}',
            notes TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(project_id, url, method, source)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_discovered_endpoints_project ON discovered_endpoints(project_id, updated_at)",
    ]


class _DBSession:
    """Thin uniform query wrapper normalizing `?` placeholders across SQLite and PostgreSQL."""

    def __init__(self, raw_conn: Any, is_postgres: bool) -> None:
        self._conn = raw_conn
        self.is_postgres = is_postgres

    def _adapt_sql(self, sql: str) -> str:
        if not self.is_postgres:
            return sql
        # Adapt SQLite INSERT OR IGNORE to PostgreSQL ON CONFLICT DO NOTHING
        adapted = sql.replace("?", "%s")
        if "INSERT OR IGNORE INTO" in adapted:
            adapted = adapted.replace("INSERT OR IGNORE INTO", "INSERT INTO")
            if "VALUES" in adapted and "ON CONFLICT" not in adapted:
                adapted = adapted.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        return adapted

    def execute(self, sql: str, params: Any = ()) -> Any:
        q = self._adapt_sql(sql)
        return self._conn.execute(q, params or ())

    def executescript(self, script: str) -> None:
        if self.is_postgres:
            for stmt in script.split(";"):
                s = stmt.strip()
                if s:
                    self._conn.execute(s)
        else:
            self._conn.executescript(script)


class Database:
    """Unified thread-safe database manager supporting PostgreSQL and SQLite WAL."""

    def __init__(self, db_path: Optional[Path] = None, database_url: Optional[str] = None) -> None:
        self.database_url = (database_url if database_url is not None else DATABASE_URL).strip()
        self.is_postgres = self.database_url.startswith("postgres") and db_path is None
        if self.is_postgres and not HAS_PSYCOPG:
            raise RuntimeError("FLAWHAWK_DATABASE_URL points to PostgreSQL, but psycopg is not installed.")
        self.db_path = Path(db_path) if db_path else DB_PATH
        self._lock = threading.RLock()
        self.init_schema()

    @contextmanager
    def connection(self) -> Iterator[_DBSession]:
        with self._lock:
            if self.is_postgres:
                conn = psycopg.connect(self.database_url, row_factory=dict_row)  # type: ignore[union-attr]
                session = _DBSession(conn, is_postgres=True)
                try:
                    yield session
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()
            else:
                self.db_path.parent.mkdir(parents=True, exist_ok=True)
                conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute("PRAGMA foreign_keys = ON;")
                session = _DBSession(conn, is_postgres=False)
                try:
                    yield session
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()

    def init_schema(self) -> None:
        ensure_data_directories()
        stmts = _build_schema_statements(self.is_postgres)
        with self.connection() as conn:
            for stmt in stmts:
                conn.execute(stmt)
            self._migrate_sqlite_columns(conn)
            self._migrate_postgres_columns(conn)
            self._seed_default_profiles(conn)

    def _migrate_postgres_columns(self, conn: _DBSession) -> None:
        if not self.is_postgres:
            return
        pg_migrations = [
            ("tasks", "risk_level", "TEXT NOT NULL DEFAULT 'medium'"),
            ("tasks", "module", "TEXT DEFAULT ''"),
            ("tasks", "pid", "INTEGER"),
            ("tasks", "memory_mb", "REAL DEFAULT 0.0"),
            ("tasks", "cpu_percent", "REAL DEFAULT 0.0"),
            ("assessment_runs", "risk_level", "TEXT NOT NULL DEFAULT 'medium'"),
            ("findings", "likelihood", "TEXT DEFAULT 'medium'"),
            ("findings", "reproduction_summary", "TEXT DEFAULT ''"),
            ("findings", "evidence_source_type", "TEXT NOT NULL DEFAULT 'scanner_detected'"),
            ("findings", "http_request_excerpt", "TEXT DEFAULT ''"),
            ("findings", "http_response_excerpt", "TEXT DEFAULT ''"),
            ("findings", "finding_category", "TEXT DEFAULT ''"),
        ]
        for tbl, col, col_def in pg_migrations:
            conn.execute(f"ALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS {col} {col_def}")

    def _migrate_sqlite_columns(self, conn: _DBSession) -> None:
        if self.is_postgres:
            return
        # Safe additive migrations for pre-existing FlawHawk/legacy databases
        migrations = [
            ("tasks", "checkpoint_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("tasks", "risk_level", "TEXT NOT NULL DEFAULT 'medium'"),
            ("tasks", "module", "TEXT DEFAULT ''"),
            ("tasks", "pid", "INTEGER"),
            ("tasks", "memory_mb", "REAL DEFAULT 0.0"),
            ("tasks", "cpu_percent", "REAL DEFAULT 0.0"),
            ("assessment_runs", "risk_level", "TEXT NOT NULL DEFAULT 'medium'"),
            ("findings", "technical_impact", "TEXT DEFAULT ''"),
            ("findings", "owasp_category", "TEXT DEFAULT ''"),
            ("findings", "raw_output", "TEXT DEFAULT ''"),
            ("findings", "screenshot_path", "TEXT DEFAULT ''"),
            ("findings", "tool_version", "TEXT DEFAULT ''"),
            ("findings", "likelihood", "TEXT DEFAULT 'medium'"),
            ("findings", "reproduction_summary", "TEXT DEFAULT ''"),
            ("findings", "evidence_source_type", "TEXT NOT NULL DEFAULT 'scanner_detected'"),
            ("findings", "http_request_excerpt", "TEXT DEFAULT ''"),
            ("findings", "http_response_excerpt", "TEXT DEFAULT ''"),
            ("findings", "finding_category", "TEXT DEFAULT ''"),
        ]
        for tbl, col, col_def in migrations:
            cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()]
            if col not in cols:
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {col_def}")

    def _seed_default_profiles(self, conn: _DBSession) -> None:
        defaults = [
            ("prof-passive", "Passive Reconnaissance", "Zero active packets; passive CT, DNS metadata, and EndpointGalaxy passive lookup.", "passive", {"mode": "enterprise", "active": False}),
            ("prof-network", "Network Assessment", "Conservative Nmap Profile A + non-destructive SSH/SMB/LDAP/SNMP/FTP/NFS posture checks.", "network", {"nmap_profile": "default_ports", "network_audit": True}),
            ("prof-web", "Web Assessment", "Protocol-aware HTTP/TLS/Headers/CORS/Nuclei safe tags + PathPlunderer common.txt discovery.", "web", {"dir_discovery": True, "nuclei_safe": True}),
            ("prof-cloud", "Cloud Assessment", "Cloud DNS/CNAME correlation, scoped storage metadata checks, and Trivy IaC/container scan.", "cloud", {"trivy": True, "metadata_only": True}),
            ("prof-full", "Full Authorised Assessment", "Profile B Nmap + network service posture + web/TLS + safe directory discovery.", "full", {"nmap_profile": "all_ports", "web": True, "network_audit": True}),
            ("prof-redteam", "Red Team Reconnaissance", "9-stage passive-first organization discovery, EndpointGalaxy, cloud, and consolidated review.", "redteam", {"endpoint_galaxy": True, "require_active_approval": True}),
        ]
        now = utcnow_iso()
        for pid, name, desc, ptype, cfg in defaults:
            conn.execute(
                """
                INSERT OR IGNORE INTO scan_profiles (id, name, description, profile_type, config_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (pid, name, desc, ptype, json.dumps(cfg), now, now),
            )

    def recover_stale_tasks(self) -> int:
        now = utcnow_iso()
        with self.connection() as conn:
            cur = conn.execute(
                """
                UPDATE tasks
                SET status = 'failed',
                    finished_at = COALESCE(finished_at, ?),
                    error_message = CASE
                        WHEN error_message = '' THEN 'Task interrupted by unexpected application or worker restart.'
                        ELSE error_message || ' | Interrupted by restart.'
                    END
                WHERE status IN ('running', 'validating', 'paused')
                """,
                (now,),
            )
            count = cur.rowcount or 0
            if count > 0:
                conn.execute(
                    """
                    INSERT INTO activity_logs (project_id, task_id, event_type, actor, detail, created_at)
                    VALUES ('', '', 'startup_recovery', 'system', ?, ?)
                    """,
                    (f"Recovered {count} stale task(s) from prior shutdown.", now),
                )
            return count

    def log_activity(self, event_type: str, detail: str, project_id: str = "", task_id: str = "", actor: str = "system") -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO activity_logs (project_id, task_id, event_type, actor, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (project_id, task_id, event_type, actor, detail, utcnow_iso()),
            )

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self.connection() as conn:
            row = conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
            if not row:
                return default
            try:
                return json.loads(row["value_json"])
            except Exception:
                return default

    def set_setting(self, key: str, value: Any) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO settings (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
                """,
                (key, json.dumps(value), utcnow_iso()),
            )

    def upsert_discovered_port(
        self,
        *,
        project_id: str,
        assessment_run_id: str = "",
        ip_address: str,
        port: int,
        protocol: str = "tcp",
        state: str = "open",
        nmap_service: str = "",
        nmap_version: str = "",
        web_status: str = "pending",
        web_scheme: str = "",
        web_url: str = "",
        web_server: str = "",
        web_title: str = "",
        web_confidence: str = "low",
        manual_verified: Optional[int] = None,
        error_detail: str = "",
    ) -> str:
        import uuid

        now = utcnow_iso()
        pid = f"port-{uuid.uuid4().hex[:12]}"
        mv = 0 if manual_verified is None else int(manual_verified)
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO discovered_ports (
                    id, project_id, assessment_run_id, ip_address, port, protocol, state,
                    nmap_service, nmap_version, web_status, web_scheme, web_url,
                    web_server, web_title, web_confidence, manual_verified, error_detail,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, ip_address, port, protocol) DO UPDATE SET
                    assessment_run_id = CASE WHEN excluded.assessment_run_id <> '' THEN excluded.assessment_run_id ELSE discovered_ports.assessment_run_id END,
                    state = excluded.state,
                    nmap_service = CASE WHEN excluded.nmap_service <> '' THEN excluded.nmap_service ELSE discovered_ports.nmap_service END,
                    nmap_version = CASE WHEN excluded.nmap_version <> '' THEN excluded.nmap_version ELSE discovered_ports.nmap_version END,
                    web_status = CASE WHEN discovered_ports.manual_verified = 1 AND excluded.manual_verified = 0 THEN discovered_ports.web_status ELSE excluded.web_status END,
                    web_scheme = CASE WHEN excluded.web_scheme <> '' THEN excluded.web_scheme ELSE discovered_ports.web_scheme END,
                    web_url = CASE WHEN excluded.web_url <> '' THEN excluded.web_url ELSE discovered_ports.web_url END,
                    web_server = CASE WHEN excluded.web_server <> '' THEN excluded.web_server ELSE discovered_ports.web_server END,
                    web_title = CASE WHEN excluded.web_title <> '' THEN excluded.web_title ELSE discovered_ports.web_title END,
                    web_confidence = excluded.web_confidence,
                    manual_verified = CASE WHEN excluded.manual_verified = 1 THEN 1 ELSE discovered_ports.manual_verified END,
                    error_detail = excluded.error_detail,
                    updated_at = excluded.updated_at
                """,
                (
                    pid, project_id, assessment_run_id, ip_address, int(port), protocol, state,
                    nmap_service, nmap_version, web_status, web_scheme, web_url,
                    web_server, web_title, web_confidence, mv, error_detail, now, now,
                ),
            )
            row = conn.execute(
                "SELECT id FROM discovered_ports WHERE project_id = ? AND ip_address = ? AND port = ? AND protocol = ?",
                (project_id, ip_address, int(port), protocol),
            ).fetchone()
            return str(row["id"]) if row else pid

    def list_discovered_ports(self, project_id: str, filter_mode: str = "all") -> List[Dict[str, Any]]:
        sql = "SELECT * FROM discovered_ports WHERE project_id = ?"
        params: List[Any] = [project_id]
        if filter_mode == "web":
            sql += " AND web_status = 'yes'"
        elif filter_mode == "unidentified":
            sql += " AND (web_status IN ('pending', 'unknown') OR nmap_service IN ('', 'unknown'))"
        elif filter_mode == "errors":
            sql += " AND (web_status = 'error' OR error_detail <> '')"
        elif filter_mode == "manual_web":
            sql += " AND manual_verified = 1 AND web_status = 'yes'"
        sql += " ORDER BY ip_address ASC, port ASC"
        with self.connection() as conn:
            return rows_to_dicts(conn.execute(sql, tuple(params)).fetchall())

    def record_tool_execution(
        self,
        tool_name: str,
        *,
        status: str,
        error: str = "",
        duration_sec: float = 0.0,
    ) -> None:
        now = utcnow_iso()
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO tool_states (tool_name, enabled, last_execution, last_status, last_error, last_duration_sec, updated_at)
                VALUES (?, 1, ?, ?, ?, ?, ?)
                ON CONFLICT(tool_name) DO UPDATE SET
                    last_execution = excluded.last_execution,
                    last_status = excluded.last_status,
                    last_error = excluded.last_error,
                    last_duration_sec = excluded.last_duration_sec,
                    updated_at = excluded.updated_at
                """,
                (tool_name, now, status, (error or "")[:800], float(duration_sec), now),
            )

    def set_tool_enabled(self, tool_name: str, enabled: bool) -> None:
        now = utcnow_iso()
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO tool_states (tool_name, enabled, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(tool_name) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at
                """,
                (tool_name, 1 if enabled else 0, now),
            )

    def get_tool_states(self) -> Dict[str, Dict[str, Any]]:
        with self.connection() as conn:
            rows = rows_to_dicts(conn.execute("SELECT * FROM tool_states").fetchall())
        out: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            try:
                r["custom_args"] = json.loads(r.get("custom_args_json") or "{}")
            except Exception:
                r["custom_args"] = {}
            r["enabled"] = bool(r.get("enabled", 1))
            out[r["tool_name"]] = r
        return out

    def get_cached_tool_help(self, cache_key: str) -> Optional[Dict[str, Any]]:
        with self.connection() as conn:
            return row_to_dict(conn.execute("SELECT * FROM tool_help_cache WHERE cache_key = ?", (cache_key,)).fetchone())

    def save_cached_tool_help(
        self,
        *,
        cache_key: str,
        tool_name: str,
        subcommand: str,
        version: str,
        executable_path: str,
        help_source: str,
        raw_output: str,
    ) -> Dict[str, Any]:
        now = utcnow_iso()
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO tool_help_cache (cache_key, tool_name, subcommand, version, executable_path, help_source, raw_output, cached_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    version = excluded.version,
                    executable_path = excluded.executable_path,
                    help_source = excluded.help_source,
                    raw_output = excluded.raw_output,
                    cached_at = excluded.cached_at
                """,
                (cache_key, tool_name, subcommand, version, executable_path, help_source, raw_output, now),
            )
        return {
            "cache_key": cache_key,
            "tool_name": tool_name,
            "subcommand": subcommand,
            "version": version,
            "executable_path": executable_path,
            "help_source": help_source,
            "raw_output": raw_output,
            "cached_at": now,
        }

    def save_api_assessment(
        self,
        *,
        project_id: str,
        assessment_run_id: str = "",
        spec_type: str = "openapi",
        base_url: str,
        auth_mode: str = "none",
        endpoints: List[Dict[str, Any]],
        findings_count: int = 0,
    ) -> Dict[str, Any]:
        aid = f"api-{uuid.uuid4().hex[:12]}"
        now = utcnow_iso()
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO api_assessments (
                    id, project_id, assessment_run_id, spec_type, base_url,
                    auth_mode, endpoints_count, endpoints_json, findings_count, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    project_id,
                    assessment_run_id,
                    spec_type,
                    base_url,
                    auth_mode,
                    len(endpoints),
                    json.dumps(endpoints),
                    int(findings_count),
                    now,
                ),
            )
            row = row_to_dict(conn.execute("SELECT * FROM api_assessments WHERE id = ?", (aid,)).fetchone())
        if row:
            row["endpoints"] = json.loads(row.pop("endpoints_json", "[]"))
        return row or {"id": aid}

    def list_api_assessments(self, project_id: str) -> List[Dict[str, Any]]:
        with self.connection() as conn:
            rows = rows_to_dicts(
                conn.execute(
                    "SELECT * FROM api_assessments WHERE project_id = ? ORDER BY created_at DESC",
                    (project_id,),
                ).fetchall()
            )
        for r in rows:
            try:
                r["endpoints"] = json.loads(r.pop("endpoints_json", "[]"))
            except Exception:
                r["endpoints"] = []
        return rows

    def create_schedule(
        self,
        *,
        project_id: str,
        name: str,
        module: str,
        interval_minutes: int = 1440,
        risk_level: str = "medium",
        config: Optional[Dict[str, Any]] = None,
        enabled: bool = True,
    ) -> Dict[str, Any]:
        sid = f"sch-{uuid.uuid4().hex[:12]}"
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        next_dt = (now_dt + timedelta(minutes=max(5, int(interval_minutes)))).isoformat()
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO scheduled_scans (
                    id, project_id, name, module, interval_minutes, risk_level,
                    config_json, enabled, last_run_at, next_run_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)
                """,
                (
                    sid,
                    project_id,
                    name.strip(),
                    module.strip(),
                    max(5, int(interval_minutes)),
                    risk_level or "medium",
                    json.dumps(config or {}),
                    1 if enabled else 0,
                    next_dt,
                    now,
                ),
            )
            row = row_to_dict(conn.execute("SELECT * FROM scheduled_scans WHERE id = ?", (sid,)).fetchone())
        if row:
            row["enabled"] = bool(row.get("enabled", 1))
            row["config"] = json.loads(row.pop("config_json", "{}"))
        return row or {"id": sid}

    def list_schedules(self, project_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.connection() as conn:
            if project_id:
                rows = rows_to_dicts(
                    conn.execute(
                        "SELECT * FROM scheduled_scans WHERE project_id = ? ORDER BY created_at DESC",
                        (project_id,),
                    ).fetchall()
                )
            else:
                rows = rows_to_dicts(
                    conn.execute("SELECT * FROM scheduled_scans ORDER BY created_at DESC").fetchall()
                )
        for r in rows:
            r["enabled"] = bool(r.get("enabled", 1))
            try:
                r["config"] = json.loads(r.pop("config_json", "{}"))
            except Exception:
                r["config"] = {}
        return rows

    def get_schedule(self, schedule_id: str) -> Optional[Dict[str, Any]]:
        with self.connection() as conn:
            row = row_to_dict(conn.execute("SELECT * FROM scheduled_scans WHERE id = ?", (schedule_id,)).fetchone())
        if row:
            row["enabled"] = bool(row.get("enabled", 1))
            try:
                row["config"] = json.loads(row.pop("config_json", "{}"))
            except Exception:
                row["config"] = {}
        return row

    def delete_schedule(self, schedule_id: str) -> bool:
        with self.connection() as conn:
            cur = conn.execute("DELETE FROM scheduled_scans WHERE id = ?", (schedule_id,))
            return (cur.rowcount or 0) > 0

    def toggle_schedule(self, schedule_id: str, enabled: bool) -> Optional[Dict[str, Any]]:
        with self.connection() as conn:
            conn.execute("UPDATE scheduled_scans SET enabled = ? WHERE id = ?", (1 if enabled else 0, schedule_id))
        return self.get_schedule(schedule_id)

    def mark_schedule_triggered(self, schedule_id: str) -> Optional[Dict[str, Any]]:
        sched = self.get_schedule(schedule_id)
        if not sched:
            return None
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        next_dt = (now_dt + timedelta(minutes=max(5, int(sched.get("interval_minutes") or 1440)))).isoformat()
        with self.connection() as conn:
            conn.execute(
                "UPDATE scheduled_scans SET last_run_at = ?, next_run_at = ? WHERE id = ?",
                (now, next_dt, schedule_id),
            )
        return self.get_schedule(schedule_id)

    def compute_scan_diff(self, project_id: str, run_a: str, run_b: str) -> Dict[str, Any]:
        with self.connection() as conn:
            run_a_row = row_to_dict(
                conn.execute("SELECT * FROM assessment_runs WHERE project_id = ? AND id = ?", (project_id, run_a)).fetchone()
            )
            run_b_row = row_to_dict(
                conn.execute("SELECT * FROM assessment_runs WHERE project_id = ? AND id = ?", (project_id, run_b)).fetchone()
            )
            f_a = rows_to_dicts(
                conn.execute("SELECT * FROM findings WHERE project_id = ? AND assessment_run_id = ?", (project_id, run_a)).fetchall()
            )
            f_b = rows_to_dicts(
                conn.execute("SELECT * FROM findings WHERE project_id = ? AND assessment_run_id = ?", (project_id, run_b)).fetchall()
            )
            p_a = rows_to_dicts(
                conn.execute("SELECT ip_address, port, protocol, nmap_service, web_url FROM discovered_ports WHERE project_id = ? AND assessment_run_id = ?", (project_id, run_a)).fetchall()
            )
            p_b = rows_to_dicts(
                conn.execute("SELECT ip_address, port, protocol, nmap_service, web_url FROM discovered_ports WHERE project_id = ? AND assessment_run_id = ?", (project_id, run_b)).fetchall()
            )

        map_a = {r["fingerprint"]: r for r in f_a}
        map_b = {r["fingerprint"]: r for r in f_b}
        new_findings = [map_b[k] for k in sorted(set(map_b) - set(map_a))]
        resolved_findings = [map_a[k] for k in sorted(set(map_a) - set(map_b))]
        persisting_findings = [map_b[k] for k in sorted(set(map_a) & set(map_b))]

        ports_a = {(r["ip_address"], r["port"], r["protocol"]): r for r in p_a}
        ports_b = {(r["ip_address"], r["port"], r["protocol"]): r for r in p_b}
        new_ports = [ports_b[k] for k in sorted(set(ports_b) - set(ports_a))]
        closed_ports = [ports_a[k] for k in sorted(set(ports_a) - set(ports_b))]

        assets_a = {r.get("asset", "") for r in f_a if r.get("asset")}
        assets_b = {r.get("asset", "") for r in f_b if r.get("asset")}
        new_assets = sorted(assets_b - assets_a)

        return {
            "project_id": project_id,
            "run_a": run_a_row or {"id": run_a},
            "run_b": run_b_row or {"id": run_b},
            "new_findings_count": len(new_findings),
            "resolved_findings_count": len(resolved_findings),
            "persisting_findings_count": len(persisting_findings),
            "new_ports_count": len(new_ports),
            "closed_ports_count": len(closed_ports),
            "new_findings": new_findings,
            "resolved_findings": resolved_findings,
            "persisting_findings": persisting_findings,
            "new_ports": new_ports,
            "closed_ports": closed_ports,
            "new_assets": new_assets,
        }

    def create_ai_chat_session(
        self,
        *,
        title: str = "New Chat",
        project_id: str = "",
        task_type: str = "chat",
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        sid = session_id or f"chat-{uuid.uuid4().hex[:12]}"
        now = utcnow_iso()
        clean_title = (title or "New Chat").strip()[:80] or "New Chat"
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO ai_chat_sessions (id, project_id, title, task_type, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (sid, project_id or "", clean_title, task_type or "chat", now, now),
            )
            row = row_to_dict(conn.execute("SELECT * FROM ai_chat_sessions WHERE id = ?", (sid,)).fetchone())
        if row is not None:
            row["message_count"] = 0
            row["messages"] = []
        return row or {
            "id": sid,
            "project_id": project_id or "",
            "title": clean_title,
            "task_type": task_type or "chat",
            "created_at": now,
            "updated_at": now,
            "message_count": 0,
            "messages": [],
        }

    def list_ai_chat_sessions(self, project_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        with self.connection() as conn:
            if project_id:
                rows = rows_to_dicts(
                    conn.execute(
                        """
                        SELECT s.id, s.project_id, s.title, s.task_type, s.created_at, s.updated_at,
                               COUNT(m.id) AS message_count
                        FROM ai_chat_sessions s
                        LEFT JOIN ai_chat_messages m ON m.session_id = s.id
                        WHERE s.project_id = ?
                        GROUP BY s.id, s.project_id, s.title, s.task_type, s.created_at, s.updated_at
                        ORDER BY s.updated_at DESC
                        LIMIT ?
                        """,
                        (project_id, safe_limit),
                    ).fetchall()
                )
            else:
                rows = rows_to_dicts(
                    conn.execute(
                        """
                        SELECT s.id, s.project_id, s.title, s.task_type, s.created_at, s.updated_at,
                               COUNT(m.id) AS message_count
                        FROM ai_chat_sessions s
                        LEFT JOIN ai_chat_messages m ON m.session_id = s.id
                        GROUP BY s.id, s.project_id, s.title, s.task_type, s.created_at, s.updated_at
                        ORDER BY s.updated_at DESC
                        LIMIT ?
                        """,
                        (safe_limit,),
                    ).fetchall()
                )
        for r in rows:
            r["message_count"] = int(r.get("message_count") or 0)
        return rows

    def get_ai_chat_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self.connection() as conn:
            session = row_to_dict(conn.execute("SELECT * FROM ai_chat_sessions WHERE id = ?", (session_id,)).fetchone())
            if not session:
                return None
            msgs = rows_to_dicts(
                conn.execute(
                    "SELECT * FROM ai_chat_messages WHERE session_id = ? ORDER BY id ASC",
                    (session_id,),
                ).fetchall()
            )
        session["messages"] = msgs
        session["message_count"] = len(msgs)
        return session

    def append_ai_chat_message(
        self,
        *,
        session_id: str,
        role: str,
        content: str,
        provider: str = "",
        model: str = "",
        task_type: str = "",
    ) -> Dict[str, Any]:
        now = utcnow_iso()
        safe_role = role if role in ("user", "assistant") else "assistant"
        with self.connection() as conn:
            if conn.is_postgres:
                cur = conn.execute(
                    """
                    INSERT INTO ai_chat_messages (session_id, role, content, provider, model, task_type, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    RETURNING id
                    """,
                    (session_id, safe_role, content, provider or "", model or "", task_type or "", now),
                )
                inserted = cur.fetchone()
                msg_id = int(inserted["id"]) if inserted else 0
            else:
                cur = conn.execute(
                    """
                    INSERT INTO ai_chat_messages (session_id, role, content, provider, model, task_type, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (session_id, safe_role, content, provider or "", model or "", task_type or "", now),
                )
                msg_id = int(cur.lastrowid or 0)
            conn.execute("UPDATE ai_chat_sessions SET updated_at = ? WHERE id = ?", (now, session_id))
        return {
            "id": msg_id,
            "session_id": session_id,
            "role": safe_role,
            "content": content,
            "provider": provider or "",
            "model": model or "",
            "task_type": task_type or "",
            "created_at": now,
        }

    def delete_ai_chat_session(self, session_id: str) -> bool:
        with self.connection() as conn:
            cur = conn.execute("DELETE FROM ai_chat_sessions WHERE id = ?", (session_id,))
            return (cur.rowcount or 0) > 0

    def clear_ai_chat_sessions(self, project_id: Optional[str] = None) -> int:
        with self.connection() as conn:
            if project_id:
                cur = conn.execute("DELETE FROM ai_chat_sessions WHERE project_id = ?", (project_id,))
            else:
                cur = conn.execute("DELETE FROM ai_chat_sessions")
            return int(cur.rowcount or 0)

    def upsert_discovered_endpoint(
        self,
        *,
        project_id: str,
        assessment_run_id: str = "",
        url: str,
        method: str = "GET",
        source: str = "web_assessor",
        status_code: Optional[int] = None,
        parameters: Optional[List[str]] = None,
        suspected_categories: Optional[List[str]] = None,
        param_hints: Optional[Dict[str, List[str]]] = None,
        notes: str = "",
    ) -> str:
        eid = f"ep-{uuid.uuid4().hex[:12]}"
        now = utcnow_iso()
        clean_url = (url or "").strip()
        clean_method = (method or "GET").upper().strip()
        clean_source = (source or "web_assessor").strip()
        params_json = json.dumps(sorted({str(p).strip() for p in (parameters or []) if str(p).strip()}))
        cats_json = json.dumps(sorted({str(c).strip() for c in (suspected_categories or []) if str(c).strip()}))
        hints_json = json.dumps(param_hints or {})
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO discovered_endpoints (
                    id, project_id, assessment_run_id, url, method, source, status_code,
                    parameters_json, suspected_categories_json, param_hints_json, notes, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, url, method, source) DO UPDATE SET
                    assessment_run_id = COALESCE(NULLIF(excluded.assessment_run_id, ''), discovered_endpoints.assessment_run_id),
                    status_code = COALESCE(excluded.status_code, discovered_endpoints.status_code),
                    parameters_json = CASE WHEN excluded.parameters_json <> '[]' THEN excluded.parameters_json ELSE discovered_endpoints.parameters_json END,
                    suspected_categories_json = CASE WHEN excluded.suspected_categories_json <> '[]' THEN excluded.suspected_categories_json ELSE discovered_endpoints.suspected_categories_json END,
                    param_hints_json = CASE WHEN excluded.param_hints_json <> '{}' THEN excluded.param_hints_json ELSE discovered_endpoints.param_hints_json END,
                    notes = CASE WHEN excluded.notes <> '' THEN excluded.notes ELSE discovered_endpoints.notes END,
                    updated_at = excluded.updated_at
                """,
                (eid, project_id, assessment_run_id, clean_url, clean_method, clean_source, status_code, params_json, cats_json, hints_json, notes, now, now),
            )
            row = conn.execute(
                "SELECT id FROM discovered_endpoints WHERE project_id = ? AND url = ? AND method = ? AND source = ?",
                (project_id, clean_url, clean_method, clean_source),
            ).fetchone()
            return str(row["id"]) if row else eid

    def list_discovered_endpoints(
        self,
        project_id: str,
        *,
        source: str = "",
        category: str = "",
        q: str = "",
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM discovered_endpoints WHERE project_id = ?"
        params: List[Any] = [project_id]
        if source.strip():
            src_clean = source.strip()
            sql += " AND (source = ? OR source LIKE ?)"
            params.extend([src_clean, f"{src_clean}%"])
        sql += " ORDER BY updated_at DESC, url ASC LIMIT ?"
        params.append(max(1, min(int(limit), 2000)))
        with self.connection() as conn:
            rows = rows_to_dicts(conn.execute(sql, tuple(params)).fetchall())
        out: List[Dict[str, Any]] = []
        cat_filter = category.strip().lower()
        q_filter = q.strip().lower()
        for r in rows:
            try:
                r["parameters"] = json.loads(r.pop("parameters_json", "[]"))
            except Exception:
                r["parameters"] = []
            try:
                r["suspected_categories"] = json.loads(r.pop("suspected_categories_json", "[]"))
            except Exception:
                r["suspected_categories"] = []
            try:
                r["param_hints"] = json.loads(r.pop("param_hints_json", "{}"))
            except Exception:
                r["param_hints"] = {}
            if cat_filter and cat_filter not in [c.lower() for c in r["suspected_categories"]]:
                continue
            if q_filter:
                blob = f"{r['url']} {r['source']} {' '.join(r['parameters'])} {' '.join(r['suspected_categories'])}".lower()
                if q_filter not in blob:
                    continue
            out.append(r)
        return out

    def clear_discovered_endpoints(self, project_id: str) -> int:
        with self.connection() as conn:
            cur = conn.execute("DELETE FROM discovered_endpoints WHERE project_id = ?", (project_id,))
            return int(cur.rowcount or 0)


def row_to_dict(row: Any) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    return dict(row)


def rows_to_dicts(rows: List[Any]) -> List[Dict[str, Any]]:
    return [dict(r) for r in rows]


def build_cve_cache_key(vendor: str, product: str, version: str, cpe: str = "") -> str:
    return "|".join([vendor.lower().strip(), product.lower().strip(), version.lower().strip(), cpe.lower().strip()])
