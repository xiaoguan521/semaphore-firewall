import base64
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import sqlite3
import threading
import time
import zlib
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from cryptography.fernet import Fernet, InvalidToken

DATA_DIR = Path(os.environ.get("FW_DATA_DIR", "/app/data"))
DB_PATH = DATA_DIR / "fw_console.db"
ANSIBLE_SRC_DIR = Path(os.environ.get("FW_ANSIBLE_DIR", "/app/ansible-firewall"))

_WRITE_SEQ_LOCK = threading.Lock()
_WRITE_SEQ = 0


def get_write_seq() -> int:
    with _WRITE_SEQ_LOCK:
        return _WRITE_SEQ


def _bump_write_seq() -> int:
    global _WRITE_SEQ
    with _WRITE_SEQ_LOCK:
        _WRITE_SEQ += 1
        return _WRITE_SEQ


def _get_fernet() -> Fernet:
    raw = os.environ.get("FW_SECRET_KEY") or os.environ.get("SEMAPHORE_ACCESS_KEY_ENCRYPTION") or "dev-fallback-key"
    digest = hashlib.sha256(raw.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(value: str) -> str:
    if not value:
        return ""
    return _get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt_secret(token: str) -> str:
    if not token:
        return ""
    try:
        return _get_fernet().decrypt(token.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        raise ValueError("密钥不匹配，无法解密主机凭据，请检查 .env 中的 SEMAPHORE_ACCESS_KEY_ENCRYPTION / FW_SECRET_KEY")


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return f"pbkdf2${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or not stored_hash.startswith("pbkdf2$"):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    _, salt, expected_hex = parts
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return hmac.compare_digest(dk.hex(), expected_hex)


@contextmanager
def get_conn():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        changed = conn.total_changes
        conn.commit()
        if changed > 0:
            _bump_write_seq()
    finally:
        conn.close()


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    return column in cols


def init_db():
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS environments (
                code TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                color TEXT NOT NULL DEFAULT '#165dff',
                cidrs_json TEXT NOT NULL DEFAULT '[]',
                intra_allow_all INTEGER NOT NULL DEFAULT 1,
                description TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                ip TEXT NOT NULL,
                ssh_port INTEGER NOT NULL DEFAULT 22,
                ssh_user TEXT NOT NULL DEFAULT 'root',
                auth_type TEXT NOT NULL DEFAULT 'password',
                secret_enc TEXT NOT NULL DEFAULT '',
                env_code TEXT NOT NULL DEFAULT 'prod',
                tags_json TEXT NOT NULL DEFAULT '[]',
                groups_json TEXT NOT NULL DEFAULT '[]',
                host_rules_json TEXT NOT NULL DEFAULT '[]',
                notes TEXT NOT NULL DEFAULT '',
                last_info TEXT NOT NULL DEFAULT '',
                health_status TEXT NOT NULL DEFAULT 'unknown',
                drift_detail TEXT NOT NULL DEFAULT '',
                last_check_at INTEGER,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS policies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                priority INTEGER NOT NULL DEFAULT 100,
                action TEXT NOT NULL DEFAULT 'allow',
                name TEXT NOT NULL,
                direction TEXT NOT NULL DEFAULT 'oneway',
                src_type TEXT NOT NULL,
                src_value TEXT NOT NULL DEFAULT '',
                dst_type TEXT NOT NULL,
                dst_value TEXT NOT NULL DEFAULT '',
                same_env_only INTEGER NOT NULL DEFAULT 0,
                proto TEXT NOT NULL DEFAULT 'tcp',
                ports_json TEXT NOT NULL DEFAULT '[]',
                enabled INTEGER NOT NULL DEFAULT 1,
                hit_count INTEGER NOT NULL DEFAULT 0,
                last_hit_at INTEGER,
                description TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS zones (
                name TEXT PRIMARY KEY,
                label TEXT NOT NULL DEFAULT '',
                cidrs_json TEXT NOT NULL DEFAULT '[]',
                description TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT 'all',
                params_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL DEFAULT 'running',
                summary TEXT NOT NULL DEFAULT '',
                output TEXT NOT NULL DEFAULT '',
                triggered_by TEXT NOT NULL DEFAULT 'manual',
                created_at INTEGER NOT NULL,
                finished_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS verification_plans (
                host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
                endpoint_version INTEGER NOT NULL,
                task_id INTEGER,
                plan_sha TEXT NOT NULL,
                current_json TEXT NOT NULL,
                previous_json TEXT
            );

            CREATE TABLE IF NOT EXISTS verification_reports (
                task_id INTEGER PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
                payload BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS block_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                hours INTEGER NOT NULL,
                target TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                task_id INTEGER,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT 'system',
                policy_count INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL DEFAULT '',
                data_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS change_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                target TEXT NOT NULL DEFAULT 'all',
                status TEXT NOT NULL DEFAULT 'pending',
                created_by TEXT NOT NULL,
                reviewed_by TEXT NOT NULL DEFAULT '',
                review_note TEXT NOT NULL DEFAULT '',
                diff_summary_json TEXT NOT NULL DEFAULT '{}',
                applied_task_id INTEGER,
                created_at INTEGER NOT NULL,
                reviewed_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS drop_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_name TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL DEFAULT '',
                dst_port INTEGER NOT NULL DEFAULT 0,
                proto TEXT NOT NULL DEFAULT 'tcp',
                reason TEXT NOT NULL DEFAULT 'default_drop',
                log_hash TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'viewer',
                allowed_envs_json TEXT NOT NULL DEFAULT '["*"]',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT '',
                before_json TEXT NOT NULL DEFAULT '',
                after_json TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS discovered_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_host TEXT NOT NULL,
                dst_host TEXT NOT NULL,
                proto TEXT NOT NULL DEFAULT 'tcp',
                port INTEGER NOT NULL,
                source TEXT NOT NULL DEFAULT 'tcp_probe', -- active_conn | tcp_probe
                status TEXT NOT NULL DEFAULT 'suggested', -- suggested | accepted | ignored
                discovered_at INTEGER NOT NULL,
                UNIQUE(src_host, dst_host, proto, port)
            );

            CREATE TABLE IF NOT EXISTS policy_host_hits (
                policy_id INTEGER NOT NULL,
                host_name TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (policy_id, host_name)
            );
            """
        )

        # Schema migrations for existing DBs
        migrations = [
            ("hosts", "env_code", "TEXT NOT NULL DEFAULT 'prod'"),
            ("hosts", "tags_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("hosts", "health_status", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("hosts", "drift_detail", "TEXT NOT NULL DEFAULT ''"),
            ("hosts", "last_check_at", "INTEGER"),
            ("policies", "priority", "INTEGER NOT NULL DEFAULT 100"),
            ("policies", "action", "TEXT NOT NULL DEFAULT 'allow'"),
            ("policies", "hit_count", "INTEGER NOT NULL DEFAULT 0"),
            ("policies", "last_hit_at", "INTEGER"),
            ("drop_logs", "log_hash", "TEXT NOT NULL DEFAULT ''"),
            ("tasks", "summary", "TEXT NOT NULL DEFAULT ''"),
            ("tasks", "diagnosis_json", "TEXT"),
            ("hosts", "applied_cfg_sha", "TEXT NOT NULL DEFAULT ''"),
            ("hosts", "applied_plan_sha", "TEXT NOT NULL DEFAULT ''"),
            ("hosts", "applied_policies_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("hosts", "applied_at", "INTEGER"),
            ("hosts", "applied_task_id", "INTEGER"),
            ("hosts", "endpoint_version", "INTEGER NOT NULL DEFAULT 0"),
            ("hosts", "ssh_status", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("hosts", "block_reset_task_id", "INTEGER NOT NULL DEFAULT 0"),
            ("change_requests", "snapshot_id", "INTEGER"),
        ]
        for tbl, col, ddl in migrations:
            if not _column_exists(conn, tbl, col):
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {ddl}")
                if tbl == "hosts" and col == "ssh_status":
                    conn.execute("UPDATE hosts SET ssh_status=health_status WHERE health_status IN ('online','offline')")
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_drop_logs_hash ON drop_logs(log_hash) WHERE log_hash != ''"
        )

        # Normalize existing policy priorities sequentially if all are 100
        rows = conn.execute("SELECT id, priority FROM policies ORDER BY priority ASC, id ASC").fetchall()
        if rows and len({r["priority"] for r in rows}) == 1 and len(rows) > 1:
            for idx, r in enumerate(rows, start=1):
                conn.execute("UPDATE policies SET priority = ? WHERE id = ?", (idx * 10, r["id"]))

        _seed_defaults(conn)


def _seed_defaults(conn: sqlite3.Connection):
    now = int(time.time())

    default_settings = {
        "fw_ssh_port": "22",
        "fw_rollback_seconds": "180",
        "fw_log_drops": "true",
        "fw_default_policy": "accept",
        "fw_serial": "1",
        "schedule_enabled": "false",
        "schedule_hour": "3",
        "schedule_minute": "0",
        "last_schedule_date": "",
        "alert_enabled": "false",
        "alert_webhook_url": "",
        "require_approval_prod": "false",
        "forbid_self_approve": "false",
        "ssh_host_key_checking": "false",
        "audit_interval_enabled": "false",
        "audit_interval_minutes": "15",
        "last_audit_ts": "0",
        "probe_ports": "22,80,443,3306,5432,6379,5672,8080,8443,9000,9092,9100,9200,6443,2379",
        "probe_active_scan": "true",
    }
    for k, v in default_settings.items():
        conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (k, v))

    # Seed admin user from .env
    admin_user = os.environ.get("SEMAPHORE_ADMIN", "admin")
    admin_pass = os.environ.get("SEMAPHORE_ADMIN_PASSWORD", "admin123456")
    u_row = conn.execute("SELECT id FROM users WHERE username = ?", (admin_user,)).fetchone()
    if not u_row:
        conn.execute(
            """
            INSERT INTO users(username, display_name, password_hash, role, allowed_envs_json, enabled, created_at)
            VALUES (?, ?, ?, 'admin', '["*"]', 1, ?)
            """,
            (admin_user, "超级管理员", hash_password(admin_pass), now),
        )

    # Seed environments
    ecount = conn.execute("SELECT COUNT(*) FROM environments").fetchone()[0]
    if ecount == 0:
        default_envs = [
            ("prod", "生产环境", "#dc2626", [], 1, "核心生产业务，默认同环境互通、跨环境严格隔离，仅按策略最小化放行"),
            ("qa", "质检/预发环境", "#d97706", [], 1, "质检与回归测试环境，默认同环境互通、与生产/测试隔离"),
            ("test", "测试环境", "#2563eb", [], 1, "日常开发测试环境，默认同环境互通、与生产/质检隔离"),
            ("infra", "公共基础设施", "#7c3aed", [], 1, "Harbor、Jenkins、GitLab、监控等跨环境公共服务所在域，默认同环境互通"),
        ]
        for code, name, color, cidrs, intra, desc in default_envs:
            conn.execute(
                """
                INSERT OR IGNORE INTO environments(code, name, color, cidrs_json, intra_allow_all, description, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (code, name, color, json.dumps(cidrs), intra, desc, now),
            )

    # Seed external zones
    zcount = conn.execute("SELECT COUNT(*) FROM zones").fetchone()[0]
    if zcount == 0:
        zone_meta = [
            ("mgmt_net", "管理入口网段（必填）", ["203.0.113.0/24"], "允许 SSH 登录的源网段，必须包含当前控制台/跳板机出口 IP"),
            ("pod_cidr", "K8s Pod 网段", ["10.244.0.0/16"], "如使用 K8s，填集群 Pod CIDR"),
            ("service_cidr", "K8s Service 网段", ["10.96.0.0/12"], "如使用 K8s，填集群 Service CIDR"),
        ]
        all_yml = ANSIBLE_SRC_DIR / "playbooks" / "group_vars" / "all.yml"
        yml_zones: Dict[str, List[str]] = {}
        if all_yml.exists():
            try:
                loaded = yaml.safe_load(all_yml.read_text(encoding="utf-8")) or {}
                if isinstance(loaded.get("fw_zones"), dict):
                    yml_zones = loaded["fw_zones"]
            except Exception:
                pass
        for name, label, default_cidrs, desc in zone_meta:
            cidrs = yml_zones.get(name, default_cidrs)
            conn.execute(
                "INSERT OR IGNORE INTO zones(name, label, cidrs_json, description, updated_at) VALUES (?, ?, ?, ?, ?)",
                (name, label, json.dumps(cidrs or [], ensure_ascii=False), desc, now),
            )

    # Seed default toggleable cross-environment isolation rules (infra stays reachable)
    pcount = conn.execute("SELECT COUNT(*) FROM policies").fetchone()[0]
    if pcount == 0:
        default_policies = [
            (50, "deny", "生产 ↔ 质检 默认隔离", "bidirectional", "env", "prod", "env", "qa", 0, "any", "[]", 1,
             "跨环境默认隔离（公共基础设施 infra 不受影响，可随时停用或修改）"),
            (60, "deny", "生产 ↔ 测试 默认隔离", "bidirectional", "env", "prod", "env", "test", 0, "any", "[]", 1,
             "跨环境默认隔离（公共基础设施 infra 不受影响，可随时停用或修改）"),
            (70, "deny", "质检 ↔ 测试 默认隔离", "bidirectional", "env", "qa", "env", "test", 0, "any", "[]", 1,
             "跨环境默认隔离（公共基础设施 infra 不受影响，可随时停用或修改）"),
        ]
        for prio, act, name, direction, st, sv, dt, dv, same_env, proto, ports_json, enabled, desc in default_policies:
            conn.execute(
                """
                INSERT INTO policies(priority, action, name, direction, src_type, src_value, dst_type, dst_value,
                    same_env_only, proto, ports_json, enabled, description, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (prio, act, name, direction, st, sv, dt, dv, same_env, proto, ports_json, enabled, desc, now, now),
            )


# --- Audit Logs ---
def add_audit_log(
    username: str,
    role: str,
    action: str,
    resource_type: str,
    resource_id: str = "",
    detail: str = "",
    before_obj: Any = None,
    after_obj: Any = None,
):
    now = int(time.time())
    b_str = json.dumps(before_obj, ensure_ascii=False) if before_obj is not None else ""
    a_str = json.dumps(after_obj, ensure_ascii=False) if after_obj is not None else ""
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs(username, role, action, resource_type, resource_id, detail, before_json, after_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (username, role, action, resource_type, str(resource_id), detail, b_str, a_str, now),
        )


def list_audit_logs(limit: int = 100) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


# --- Users (RBAC) ---
def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        r = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["allowed_envs"] = json.loads(d.pop("allowed_envs_json") or '["*"]')
    d["enabled"] = bool(d["enabled"])
    return d


def list_users() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, username, display_name, role, allowed_envs_json, enabled, created_at FROM users ORDER BY id ASC"
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["allowed_envs"] = json.loads(d.pop("allowed_envs_json") or '["*"]')
        d["enabled"] = bool(d["enabled"])
        out.append(d)
    return out


def create_user(username: str, display_name: str, password: str, role: str, allowed_envs: List[str]) -> int:
    now = int(time.time())
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO users(username, display_name, password_hash, role, allowed_envs_json, enabled, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            """,
            (username.strip(), display_name.strip() or username.strip(), hash_password(password), role, json.dumps(allowed_envs or ["*"]), now),
        )
        return cur.lastrowid


def update_user(user_id: int, display_name: str, role: str, allowed_envs: List[str], enabled: bool, password: Optional[str] = None):
    with get_conn() as conn:
        if password:
            conn.execute(
                """
                UPDATE users SET display_name=?, role=?, allowed_envs_json=?, enabled=?, password_hash=?
                WHERE id=?
                """,
                (display_name.strip(), role, json.dumps(allowed_envs or ["*"]), 1 if enabled else 0, hash_password(password), user_id),
            )
        else:
            conn.execute(
                """
                UPDATE users SET display_name=?, role=?, allowed_envs_json=?, enabled=?
                WHERE id=?
                """,
                (display_name.strip(), role, json.dumps(allowed_envs or ["*"]), 1 if enabled else 0, user_id),
            )


def delete_user(user_id: int):
    with get_conn() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


# --- Settings ---
def get_all_settings() -> Dict[str, str]:
    with get_conn() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        return {r["key"]: r["value"] for r in rows}


def set_settings(updates: Dict[str, str]):
    with get_conn() as conn:
        for k, v in updates.items():
            conn.execute(
                "INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (k, str(v)),
            )


# --- Environments ---
def list_environments() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM environments ORDER BY rowid ASC").fetchall()
        host_counts = {
            r["env_code"]: r["cnt"]
            for r in conn.execute("SELECT env_code, COUNT(*) AS cnt FROM hosts GROUP BY env_code").fetchall()
        }
    return [
        {
            "code": r["code"],
            "name": r["name"],
            "color": r["color"],
            "cidrs": json.loads(r["cidrs_json"] or "[]"),
            "intra_allow_all": bool(r["intra_allow_all"]),
            "description": r["description"],
            "host_count": host_counts.get(r["code"], 0),
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def upsert_environment(code: str, name: str, color: str, cidrs: List[str], intra_allow_all: bool, description: str):
    now = int(time.time())
    clean_cidrs = [c.strip() for c in cidrs if c and c.strip()]
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO environments(code, name, color, cidrs_json, intra_allow_all, description, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(code) DO UPDATE SET
                name=excluded.name,
                color=excluded.color,
                cidrs_json=excluded.cidrs_json,
                intra_allow_all=excluded.intra_allow_all,
                description=excluded.description,
                updated_at=excluded.updated_at
            """,
            (code.strip(), name.strip(), color.strip() or "#165dff", json.dumps(clean_cidrs), 1 if intra_allow_all else 0, description.strip(), now),
        )


def delete_environment(code: str):
    with get_conn() as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM hosts WHERE env_code = ?", (code,)).fetchone()[0]
        if cnt > 0:
            raise ValueError(f"该环境下还有 {cnt} 台服务器，请先迁移或删除主机后再删环境")
        conn.execute("DELETE FROM environments WHERE code = ?", (code,))


# --- Hosts ---
def host_endpoint(host: Dict[str, Any]) -> Dict[str, Any]:
    """Identity captured for authorization, inventory and conditional write-back."""
    return {key: host[key] for key in ("id", "ip", "ssh_port", "env_code", "endpoint_version")}


def _parse_json_obj(raw: Optional[str]) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def list_hosts(include_secret: bool = False) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM hosts ORDER BY env_code ASC, id ASC").fetchall()
    result = []
    for r in rows:
        keys = set(r.keys())
        item = {
            "id": r["id"],
            "name": r["name"],
            "ip": r["ip"],
            "ssh_port": r["ssh_port"],
            "ssh_user": r["ssh_user"],
            "auth_type": r["auth_type"],
            "has_secret": bool(r["secret_enc"]),
            "env_code": r["env_code"] or "prod",
            "tags": json.loads(r["tags_json"] or "[]"),
            "notes": r["notes"],
            "last_info": r["last_info"],
            "health_status": r["health_status"] or "unknown",
            "ssh_status": r["ssh_status"],
            "endpoint_version": r["endpoint_version"],
            "drift_detail": r["drift_detail"] or "",
            "applied_cfg_sha": r["applied_cfg_sha"] if "applied_cfg_sha" in keys else "",
            "applied_plan_sha": r["applied_plan_sha"] if "applied_plan_sha" in keys else "",
            "applied_policies": _parse_json_obj(r["applied_policies_json"]) if "applied_policies_json" in keys else {},
            "applied_at": r["applied_at"] if "applied_at" in keys else None,
            "applied_task_id": r["applied_task_id"] if "applied_task_id" in keys else None,
            "last_check_at": r["last_check_at"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        if include_secret:
            item["secret"] = decrypt_secret(r["secret_enc"])
        result.append(item)
    return result


def get_host(host_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        r = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not r:
        return None
    keys = set(r.keys())
    return {
        "id": r["id"],
        "name": r["name"],
        "ip": r["ip"],
        "ssh_port": r["ssh_port"],
        "ssh_user": r["ssh_user"],
        "auth_type": r["auth_type"],
        "has_secret": bool(r["secret_enc"]),
        "env_code": r["env_code"] or "prod",
        "tags": json.loads(r["tags_json"] or "[]"),
        "notes": r["notes"],
        "last_info": r["last_info"],
        "health_status": r["health_status"] or "unknown",
        "ssh_status": r["ssh_status"],
        "endpoint_version": r["endpoint_version"],
        "drift_detail": r["drift_detail"] or "",
        "applied_cfg_sha": r["applied_cfg_sha"] if "applied_cfg_sha" in keys else "",
        "applied_plan_sha": r["applied_plan_sha"] if "applied_plan_sha" in keys else "",
        "applied_policies": _parse_json_obj(r["applied_policies_json"]) if "applied_policies_json" in keys else {},
        "applied_at": r["applied_at"] if "applied_at" in keys else None,
        "applied_task_id": r["applied_task_id"] if "applied_task_id" in keys else None,
        "last_check_at": r["last_check_at"],
    }


def upsert_host(data: Dict[str, Any], host_id: Optional[int] = None) -> int:
    now = int(time.time())
    name = data["name"].strip()
    if name == "all":
        raise ValueError("all 是全量操作的保留字，请使用其他主机名")
    ip = data["ip"].strip()
    ssh_port = int(data.get("ssh_port", 22))
    ssh_user = data.get("ssh_user", "root").strip() or "root"
    auth_type = data.get("auth_type", "password")
    env_code = (data.get("env_code") or "prod").strip()
    tags = [t.strip() for t in data.get("tags", []) if t and t.strip()]
    tags_json = json.dumps(tags, ensure_ascii=False)
    notes = (data.get("notes") or "").strip()
    secret = data.get("secret")

    with get_conn() as conn:
        if host_id is None:
            secret_enc = encrypt_secret(secret or "")
            cur = conn.execute(
                """
                INSERT INTO hosts(name, ip, ssh_port, ssh_user, auth_type, secret_enc, env_code, tags_json, notes, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (name, ip, ssh_port, ssh_user, auth_type, secret_enc, env_code, tags_json, notes, now, now),
            )
            return cur.lastrowid
        else:
            # Serialize the read and edit. A -> B -> A must also invalidate an in-flight job.
            conn.execute("BEGIN IMMEDIATE")
            prev = conn.execute("SELECT name, ip, ssh_port, env_code FROM hosts WHERE id=?", (host_id,)).fetchone()
            if prev and tuple(prev) != (name, ip, ssh_port, env_code):
                conn.execute("UPDATE hosts SET endpoint_version=endpoint_version+1 WHERE id=?", (host_id,))
                conn.execute("DELETE FROM verification_plans WHERE host_id=?", (host_id,))
            if secret:
                secret_enc = encrypt_secret(secret)
                conn.execute(
                    """
                    UPDATE hosts SET name=?, ip=?, ssh_port=?, ssh_user=?, auth_type=?, secret_enc=?,
                        env_code=?, tags_json=?, notes=?, updated_at=?
                    WHERE id=?
                    """,
                    (name, ip, ssh_port, ssh_user, auth_type, secret_enc, env_code, tags_json, notes, now, host_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE hosts SET name=?, ip=?, ssh_port=?, ssh_user=?, auth_type=?,
                        env_code=?, tags_json=?, notes=?, updated_at=?
                    WHERE id=?
                    """,
                    (name, ip, ssh_port, ssh_user, auth_type, env_code, tags_json, notes, now, host_id),
                )
            if prev and prev["ip"] != ip:
                conn.execute(
                    """
                    UPDATE hosts
                    SET applied_cfg_sha='', applied_plan_sha='', applied_policies_json='{}',
                        applied_at=NULL, applied_task_id=NULL, health_status='unknown',
                        drift_detail='', ssh_status='unknown', last_info='', last_check_at=NULL,
                        block_reset_task_id=(SELECT COALESCE(MAX(id), 0) FROM tasks), updated_at=?
                    WHERE id=?
                    """,
                    (now, host_id),
                )
            return host_id


def update_host_applied_sha(name: str, cfg_sha: str):
    now = int(time.time())
    with get_conn() as conn:
        conn.execute(
            "UPDATE hosts SET applied_cfg_sha=?, updated_at=? WHERE name=?",
            ((cfg_sha or "").strip(), now, name),
        )


def update_host_applied_state(
    name: str,
    cfg_sha: str,
    plan_sha: str = "",
    applied_policies: Optional[Dict[str, Any]] = None,
    task_id: Optional[int] = None,
    clear: bool = False,
    *,
    expected_endpoint: Optional[Dict[str, Any]] = None,
    drift_detail: str = "",
    table_created: bool = False,
    verification_plan: Optional[Dict[str, Any]] = None,
) -> bool:
    """Write the snapshot and its health in one transaction, only to the original endpoint."""
    now = int(time.time())
    status = "unknown" if clear else ("drift" if drift_detail else "online")
    where = "name=?"
    identity = [name]
    if expected_endpoint is not None:
        where += " AND id=? AND ip=? AND ssh_port=? AND env_code=? AND endpoint_version=?"
        identity.extend(expected_endpoint[k] for k in ("id", "ip", "ssh_port", "env_code", "endpoint_version"))
    with get_conn() as conn:
        cur = conn.execute(
            f"""
            UPDATE hosts
            SET applied_cfg_sha=?, applied_plan_sha=?, applied_policies_json=?,
                applied_at=?, applied_task_id=?, updated_at=?, last_check_at=?,
                health_status=?, drift_detail=?, ssh_status='online',
                block_reset_task_id=MAX(block_reset_task_id, ?)
            WHERE {where}
            """,
            (
                "" if clear else cfg_sha.strip(), "" if clear else plan_sha.strip(),
                json.dumps({} if clear else (applied_policies or {}), ensure_ascii=False),
                None if clear else now, None if clear else task_id, now, now, status,
                "已一键撤回 fw_managed 规则表" if clear else drift_detail,
                (task_id or 0) if clear or table_created else 0, *identity,
            ),
        )
        if cur.rowcount != 1:
            return False
        # Rotate only on an acknowledged write, in the same transaction as the sync baseline.
        if clear or not verification_plan:
            conn.execute("DELETE FROM verification_plans WHERE host_id=(SELECT id FROM hosts WHERE name=?)", (name,))
        else:
            conn.execute(
                """INSERT INTO verification_plans
                   (host_id,endpoint_version,task_id,plan_sha,current_json,previous_json)
                   SELECT id,endpoint_version,applied_task_id,applied_plan_sha,?,? FROM hosts WHERE name=?
                   ON CONFLICT(host_id) DO UPDATE SET
                     previous_json=CASE WHEN excluded.previous_json IS NOT NULL THEN excluded.previous_json
                                        WHEN endpoint_version=excluded.endpoint_version THEN current_json END,
                     current_json=excluded.current_json, endpoint_version=excluded.endpoint_version,
                     task_id=excluded.task_id, plan_sha=excluded.plan_sha""",
                (json.dumps(verification_plan, ensure_ascii=False), "{}" if table_created else None, name))
        return True


def seed_verification_plans(meta):
    """Upgrades can recover a matching current plan, never invent its predecessor."""
    with get_conn() as conn:
        for name, item in meta.items():
            ep = item["endpoint"]
            conn.execute(
                """INSERT OR IGNORE INTO verification_plans
                   (host_id,endpoint_version,task_id,plan_sha,current_json)
                   SELECT id,endpoint_version,applied_task_id,applied_plan_sha,? FROM hosts
                   WHERE id=? AND name=? AND endpoint_version=? AND applied_plan_sha=?""",
                (json.dumps(item["verification_plan"], ensure_ascii=False), ep["id"], name,
                 ep["endpoint_version"], item["desired_plan_sha"]))


def verification_plans():
    with get_conn() as conn:
        return {r["host_id"]: dict(r) for r in conn.execute("SELECT * FROM verification_plans")}


def update_host_health(name: str, status: str, drift_detail: str = "", last_info: Optional[str] = None):
    """An audit can confirm or clear drift. Connectivity probes cannot."""
    now = int(time.time())
    with get_conn() as conn:
        conn.execute(
            """UPDATE hosts SET health_status=?, drift_detail=?, ssh_status=?,
                   last_info=COALESCE(?, last_info), last_check_at=?, updated_at=? WHERE name=?""",
            (status, drift_detail, "offline" if status == "offline" else "online", last_info, now, now, name),
        )


def update_host_connectivity(name: str, online: bool, info: Optional[str] = None):
    now = int(time.time())
    status = "online" if online else "offline"
    with get_conn() as conn:
        conn.execute(
            """UPDATE hosts SET ssh_status=?, last_info=COALESCE(?, last_info),
                   health_status=CASE WHEN health_status='drift' THEN 'drift' ELSE ? END,
                   drift_detail=CASE WHEN health_status='drift' THEN drift_detail ELSE ? END,
                   last_check_at=?, updated_at=? WHERE name=?""",
            (status, info, status, "" if online else "SSH 不可达", now, now, name),
        )


def update_host_last_info(name: str, info: str):
    update_host_connectivity(name, True, info)


def batch_import_hosts_csv(csv_text: str, overwrite: bool = True) -> Dict[str, Any]:
    text = csv_text.lstrip("\ufeff").strip()
    if not text:
        return {"created": 0, "updated": 0, "skipped": 0, "errors": ["导入内容为空"]}

    reader = csv.reader(io.StringIO(text))
    rows = list(reader)
    if not rows:
        return {"created": 0, "updated": 0, "skipped": 0, "errors": ["未解析到任何行"]}

    start_idx = 0
    if rows[0][0].strip().lower() in ("name", "hostname", "主机名", "主机名称", "名称"):
        start_idx = 1

    valid_envs = {e["code"] for e in list_environments()}
    existing_by_name = {h["name"]: h["id"] for h in list_hosts()}
    created = updated = skipped = 0
    errors: List[str] = []

    import ipaddress, re as _re
    host_name_re = _re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

    for idx, cols in enumerate(rows[start_idx:], start=start_idx + 1):
        if not cols or all(not c.strip() for c in cols):
            continue
        while len(cols) < 9:
            cols.append("")
        name, ip, port_s, user, auth_type, secret, env_code, tags_s, notes = [c.strip() for c in cols[:9]]
        if not name or not ip:
            errors.append(f"第 {idx} 行：主机名和 IP 不能为空")
            continue
        if not host_name_re.match(name):
            errors.append(f"第 {idx} 行（{name}）：主机名仅支持英文/数字/短横线/下划线/点，中文请填到备注")
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            errors.append(f"第 {idx} 行（{name}）：IP '{ip}' 格式不合法")
            continue
        try:
            ssh_port = int(port_s) if port_s else 22
            if not (1 <= ssh_port <= 65535):
                raise ValueError("out of range")
        except ValueError:
            errors.append(f"第 {idx} 行（{name}）：端口 '{port_s}' 不是合法端口 (1-65535)")
            continue
        user = user or "root"
        auth_type = auth_type if auth_type in ("password", "ssh_key") else "password"
        env_code = env_code or "prod"
        if env_code not in valid_envs:
            upsert_environment(env_code, env_code, "#64748b", [], True, "批量导入自动创建")
            valid_envs.add(env_code)
        tags = [t.strip() for t in tags_s.replace("；", ";").replace("，", ";").replace(",", ";").split(";") if t.strip()]
        payload = {
            "name": name, "ip": ip, "ssh_port": ssh_port, "ssh_user": user,
            "auth_type": auth_type, "secret": secret or None, "env_code": env_code,
            "tags": tags, "notes": notes,
        }
        try:
            if name in existing_by_name:
                if overwrite:
                    upsert_host(payload, host_id=existing_by_name[name])
                    updated += 1
                else:
                    skipped += 1
            else:
                existing_by_name[name] = upsert_host(payload)
                created += 1
        except Exception as exc:
            errors.append(f"第 {idx} 行（{name}）：{exc}")

    return {"created": created, "updated": updated, "skipped": skipped, "errors": errors}


def export_hosts_csv(include_secret: bool = False) -> str:
    hosts = list_hosts(include_secret=include_secret)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["主机名", "IP地址", "SSH端口", "用户名", "认证方式", "密码或私钥", "所属环境", "业务标签(分号分隔)", "备注"])
    for h in hosts:
        writer.writerow([
            h["name"], h["ip"], h["ssh_port"], h["ssh_user"], h["auth_type"],
            h.get("secret", "") if include_secret else "",
            h["env_code"], ";".join(h.get("tags", [])), h.get("notes", ""),
        ])
    return "\ufeff" + buf.getvalue()


def delete_host(host_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT name FROM hosts WHERE id=?", (host_id,)).fetchone()
        conn.execute("DELETE FROM hosts WHERE id=?", (host_id,))
        if row:
            conn.execute("DELETE FROM policy_host_hits WHERE host_name=?", (row["name"],))


# --- Policies ---
def list_policies() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM policies ORDER BY priority ASC, id ASC").fetchall()
    return [
        {
            "id": r["id"],
            "priority": r["priority"],
            "action": r["action"] or "allow",
            "name": r["name"],
            "direction": r["direction"],
            "src_type": r["src_type"],
            "src_value": r["src_value"],
            "dst_type": r["dst_type"],
            "dst_value": r["dst_value"],
            "same_env_only": bool(r["same_env_only"]),
            "proto": r["proto"],
            "ports": json.loads(r["ports_json"] or "[]"),
            "enabled": bool(r["enabled"]),
            "hit_count": r["hit_count"] or 0,
            "last_hit_at": r["last_hit_at"],
            "description": r["description"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def get_policy(policy_id: int) -> Optional[Dict[str, Any]]:
    for p in list_policies():
        if p["id"] == policy_id:
            return p
    return None


def upsert_policy(data: Dict[str, Any], policy_id: Optional[int] = None) -> int:
    now = int(time.time())
    action = data.get("action", "allow")
    if action not in ("allow", "deny"):
        action = "allow"
    name = data["name"].strip()
    direction = data.get("direction", "oneway")
    src_type = data["src_type"]
    src_value = (data.get("src_value") or "").strip()
    dst_type = data["dst_type"]
    dst_value = (data.get("dst_value") or "").strip()
    same_env_only = 1 if data.get("same_env_only") else 0
    proto = data.get("proto", "tcp")
    ports = data.get("ports", []) if proto != "any" else []
    enabled = 1 if data.get("enabled", True) else 0
    description = (data.get("description") or "").strip()

    with get_conn() as conn:
        if policy_id is None:
            prio = data.get("priority")
            if prio is None:
                mx = conn.execute("SELECT COALESCE(MAX(priority), 0) FROM policies").fetchone()[0]
                prio = mx + 10
            cur = conn.execute(
                """
                INSERT INTO policies(priority, action, name, direction, src_type, src_value, dst_type, dst_value,
                    same_env_only, proto, ports_json, enabled, description, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (int(prio), action, name, direction, src_type, src_value, dst_type, dst_value,
                 same_env_only, proto, json.dumps(ports, ensure_ascii=False), enabled, description, now, now),
            )
            return cur.lastrowid
        else:
            existing = conn.execute("SELECT priority FROM policies WHERE id=?", (policy_id,)).fetchone()
            prio = data.get("priority") if data.get("priority") is not None else (existing["priority"] if existing else 100)
            conn.execute(
                """
                UPDATE policies SET priority=?, action=?, name=?, direction=?, src_type=?, src_value=?, dst_type=?, dst_value=?,
                    same_env_only=?, proto=?, ports_json=?, enabled=?, description=?, updated_at=?
                WHERE id=?
                """,
                (int(prio), action, name, direction, src_type, src_value, dst_type, dst_value,
                 same_env_only, proto, json.dumps(ports, ensure_ascii=False), enabled, description, now, policy_id),
            )
            return policy_id


def reorder_policies(ordered_ids: List[int]):
    with get_conn() as conn:
        for idx, pid in enumerate(ordered_ids, start=1):
            conn.execute("UPDATE policies SET priority=? WHERE id=?", (idx * 10, int(pid)))


def update_policy_hits(hits_by_id: Dict[int, int]):
    now = int(time.time())
    with get_conn() as conn:
        for pid, count in hits_by_id.items():
            conn.execute(
                "UPDATE policies SET hit_count=?, last_hit_at=? WHERE id=?",
                (int(count), now if count > 0 else None, int(pid)),
            )


def update_policy_host_hits(hits_by_host: Dict[str, Dict[int, int]]):
    """Update per-host hit counters and re-aggregate total hit_count per policy.
    Partial/single-host audits only refresh that host's slice without clobbering other hosts.
    """
    if not hits_by_host:
        return
    now = int(time.time())
    with get_conn() as conn:
        for hname, pid_map in hits_by_host.items():
            conn.execute("DELETE FROM policy_host_hits WHERE host_name=?", (hname,))
            for pid, cnt in pid_map.items():
                conn.execute(
                    """
                    INSERT INTO policy_host_hits(policy_id, host_name, hit_count, updated_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (int(pid), hname, int(cnt), now),
                )
        rows = conn.execute(
            "SELECT policy_id, SUM(hit_count) AS total_hits FROM policy_host_hits GROUP BY policy_id"
        ).fetchall()
        totals = {int(r["policy_id"]): int(r["total_hits"]) for r in rows}
        all_pids = [int(r["id"]) for r in conn.execute("SELECT id FROM policies").fetchall()]
        for pid in all_pids:
            total = totals.get(pid, 0)
            if total > 0:
                conn.execute("UPDATE policies SET hit_count=?, last_hit_at=? WHERE id=?", (total, now, pid))
            else:
                conn.execute("UPDATE policies SET hit_count=0 WHERE id=?", (pid,))


def delete_policy(policy_id: int):
    with get_conn() as conn:
        conn.execute("DELETE FROM policies WHERE id=?", (policy_id,))
        conn.execute("DELETE FROM policy_host_hits WHERE policy_id=?", (policy_id,))


# --- Zones ---
def list_zones() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM zones ORDER BY CASE WHEN name='mgmt_net' THEN 0 ELSE 1 END, name ASC").fetchall()
    return [
        {
            "name": r["name"],
            "label": r["label"] or r["name"],
            "cidrs": json.loads(r["cidrs_json"] or "[]"),
            "description": r["description"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def upsert_zone(name: str, label: str, cidrs: List[str], description: str = ""):
    now = int(time.time())
    clean_cidrs = [c.strip() for c in cidrs if c and c.strip()]
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO zones(name, label, cidrs_json, description, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                label=excluded.label, cidrs_json=excluded.cidrs_json,
                description=excluded.description, updated_at=excluded.updated_at
            """,
            (name.strip(), label.strip() or name.strip(), json.dumps(clean_cidrs, ensure_ascii=False), description.strip(), now),
        )


def delete_zone(name: str):
    with get_conn() as conn:
        conn.execute("DELETE FROM zones WHERE name=?", (name,))


# --- Snapshots ---
def export_config_state() -> Dict[str, Any]:
    return {
        "environments": list_environments(),
        "zones": list_zones(),
        "policies": list_policies(),
        "fw_default_policy": get_all_settings().get("fw_default_policy", "accept"),
    }


def create_snapshot(label: str, created_by: str, summary: str = "", *, targets: Optional[Dict[str, Any]] = None) -> int:
    now = int(time.time())
    state = export_config_state()
    if targets is not None:
        state["targets"] = targets
    pcount = len(state["policies"])
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO snapshots(label, created_by, policy_count, summary, data_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (label, created_by, pcount, summary, json.dumps(state, ensure_ascii=False), now),
        )
        return cur.lastrowid


def list_snapshots(limit: int = 30) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, label, created_by, policy_count, summary, created_at FROM snapshots ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_snapshot(snapshot_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        r = conn.execute("SELECT * FROM snapshots WHERE id=?", (snapshot_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["data"] = json.loads(d.pop("data_json") or "{}")
    return d


def restore_snapshot(snapshot_id: int):
    snap = get_snapshot(snapshot_id)
    if not snap:
        raise ValueError("快照不存在")
    data = snap["data"]
    now = int(time.time())
    with get_conn() as conn:
        conn.execute("DELETE FROM policies")
        for p in data.get("policies", []):
            conn.execute(
                """
                INSERT INTO policies(id, priority, action, name, direction, src_type, src_value, dst_type, dst_value,
                    same_env_only, proto, ports_json, enabled, hit_count, last_hit_at, description, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    p.get("id"), p.get("priority", 100), p.get("action", "allow"), p["name"],
                    p.get("direction", "oneway"), p["src_type"], p.get("src_value", ""),
                    p["dst_type"], p.get("dst_value", ""), 1 if p.get("same_env_only") else 0,
                    p.get("proto", "tcp"), json.dumps(p.get("ports", []), ensure_ascii=False),
                    1 if p.get("enabled", True) else 0, p.get("hit_count", 0), p.get("last_hit_at"),
                    p.get("description", ""), p.get("created_at", now), now,
                ),
            )
        # Restore environments (upsert snapshot envs so intra_allow_all & cidrs are restored)
        for e in data.get("environments", []):
            conn.execute(
                """
                INSERT INTO environments(code, name, color, cidrs_json, intra_allow_all, description, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(code) DO UPDATE SET
                    name=excluded.name, color=excluded.color, cidrs_json=excluded.cidrs_json,
                    intra_allow_all=excluded.intra_allow_all, description=excluded.description,
                    updated_at=excluded.updated_at
                """,
                (
                    e["code"], e.get("name", e["code"]), e.get("color", "#165dff"),
                    json.dumps(e.get("cidrs", []), ensure_ascii=False),
                    1 if e.get("intra_allow_all", True) else 0, e.get("description", ""), now,
                ),
            )
        # Restore zones (upsert snapshot zones and remove non-mgmt_net zones added after snapshot)
        snap_zone_names = {z["name"] for z in data.get("zones", [])}
        if snap_zone_names:
            existing_zones = [r["name"] for r in conn.execute("SELECT name FROM zones").fetchall()]
            for zn in existing_zones:
                if zn != "mgmt_net" and zn not in snap_zone_names:
                    conn.execute("DELETE FROM zones WHERE name=?", (zn,))
        for z in data.get("zones", []):
            conn.execute(
                """
                INSERT INTO zones(name, label, cidrs_json, description, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET label=excluded.label, cidrs_json=excluded.cidrs_json,
                    description=excluded.description, updated_at=excluded.updated_at
                """,
                (z["name"], z.get("label", z["name"]), json.dumps(z.get("cidrs", []), ensure_ascii=False), z.get("description", ""), now),
            )
        if data.get("fw_default_policy") in ("accept", "drop"):
            conn.execute(
                "INSERT INTO settings(key, value) VALUES ('fw_default_policy', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (data["fw_default_policy"],),
            )


def diff_states(old_state: Dict[str, Any], new_state: Dict[str, Any]) -> Dict[str, Any]:
    old_p = {str(p["id"]): p for p in old_state.get("policies", [])}
    new_p = {str(p["id"]): p for p in new_state.get("policies", [])}
    added = [new_p[k] for k in new_p if k not in old_p]
    removed = [old_p[k] for k in old_p if k not in new_p]
    modified = []
    compare_keys = ("priority", "action", "name", "direction", "src_type", "src_value", "dst_type", "dst_value", "same_env_only", "proto", "ports", "enabled")
    for k in set(old_p) & set(new_p):
        changes = {}
        for ck in compare_keys:
            if old_p[k].get(ck) != new_p[k].get(ck):
                changes[ck] = {"before": old_p[k].get(ck), "after": new_p[k].get(ck)}
        if changes:
            modified.append({"id": new_p[k]["id"], "name": new_p[k]["name"], "changes": changes})

    # Zones diff
    old_z = {z["name"]: z.get("cidrs", []) for z in old_state.get("zones", [])}
    new_z = {z["name"]: z.get("cidrs", []) for z in new_state.get("zones", [])}
    zones_changed = []
    for zn in sorted(set(old_z) | set(new_z)):
        if old_z.get(zn) != new_z.get(zn):
            zones_changed.append({"name": zn, "before": old_z.get(zn), "after": new_z.get(zn)})

    # Environments diff
    old_e = {e["code"]: {"cidrs": e.get("cidrs", []), "intra_allow_all": bool(e.get("intra_allow_all", True))} for e in old_state.get("environments", [])}
    new_e = {e["code"]: {"cidrs": e.get("cidrs", []), "intra_allow_all": bool(e.get("intra_allow_all", True))} for e in new_state.get("environments", [])}
    envs_changed = []
    for ec in sorted(set(old_e) | set(new_e)):
        if old_e.get(ec) != new_e.get(ec):
            envs_changed.append({"code": ec, "before": old_e.get(ec), "after": new_e.get(ec)})

    # Default policy diff
    old_dp = old_state.get("fw_default_policy", "accept")
    new_dp = new_state.get("fw_default_policy", "accept")
    default_policy_changed = {"before": old_dp, "after": new_dp} if old_dp != new_dp else None

    return {
        "added": added,
        "removed": removed,
        "modified": modified,
        "zones_changed": zones_changed,
        "envs_changed": envs_changed,
        "default_policy_changed": default_policy_changed,
    }


def config_state_fingerprint(state: Dict[str, Any]) -> str:
    """Stable SHA256 fingerprint of firewall-effective configuration (ignores hit_count / timestamps)."""
    norm = {
        "fw_default_policy": state.get("fw_default_policy", "accept"),
        "environments": [
            {"code": e["code"], "cidrs": sorted(e.get("cidrs", [])), "intra_allow_all": bool(e.get("intra_allow_all", True))}
            for e in sorted(state.get("environments", []), key=lambda x: x["code"])
        ],
        "zones": [
            {"name": z["name"], "cidrs": sorted(z.get("cidrs", []))}
            for z in sorted(state.get("zones", []), key=lambda x: x["name"])
        ],
        "policies": [
            {
                "id": p.get("id"), "priority": p.get("priority", 100), "action": p.get("action", "allow"),
                "name": p.get("name"), "direction": p.get("direction", "oneway"),
                "src_type": p.get("src_type"), "src_value": p.get("src_value", ""),
                "dst_type": p.get("dst_type"), "dst_value": p.get("dst_value", ""),
                "same_env_only": bool(p.get("same_env_only")), "proto": p.get("proto", "tcp"),
                "ports": p.get("ports", []), "enabled": bool(p.get("enabled", True)),
            }
            for p in sorted(state.get("policies", []), key=lambda x: (x.get("priority", 100), x.get("id", 0)))
        ],
    }
    raw = json.dumps(norm, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# --- Change Requests (Approval Workflow) ---
def create_change_request(
    title: str,
    description: str,
    target: str,
    created_by: str,
    diff_summary: Dict[str, Any],
    snapshot_id: Optional[int] = None,
) -> int:
    now = int(time.time())
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO change_requests(title, description, target, status, created_by, diff_summary_json, snapshot_id, created_at)
            VALUES (?, ?, ?, 'pending', ?, ?, ?, ?)
            """,
            (title, description, target, created_by, json.dumps(diff_summary, ensure_ascii=False), snapshot_id, now),
        )
        return cur.lastrowid


def list_change_requests(limit: int = 50) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM change_requests ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["diff_summary"] = json.loads(d.pop("diff_summary_json") or "{}")
        out.append(d)
    return out


def get_change_request(cr_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        r = conn.execute("SELECT * FROM change_requests WHERE id=?", (cr_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["diff_summary"] = json.loads(d.pop("diff_summary_json") or "{}")
    return d


def update_change_status(cr_id: int, status: str, reviewed_by: str = "", review_note: str = "", applied_task_id: Optional[int] = None):
    now = int(time.time())
    with get_conn() as conn:
        if applied_task_id is not None:
            conn.execute(
                "UPDATE change_requests SET status=?, applied_task_id=? WHERE id=?",
                (status, applied_task_id, cr_id),
            )
        else:
            conn.execute(
                "UPDATE change_requests SET status=?, reviewed_by=?, review_note=?, reviewed_at=? WHERE id=?",
                (status, reviewed_by, review_note, now, cr_id),
            )


# --- Drop Logs & Dashboard ---
def add_drop_logs(entries: List[Dict[str, Any]]):
    if not entries:
        return
    now = int(time.time())
    with get_conn() as conn:
        conn.executemany(
            """
            INSERT OR IGNORE INTO drop_logs(host_name, src_ip, dst_ip, dst_port, proto, reason, log_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    e.get("host_name", ""), e.get("src_ip", ""), e.get("dst_ip", ""),
                    int(e.get("dst_port", 0)), e.get("proto", "tcp"), e.get("reason", "default_drop"),
                    str(e.get("log_hash", "")), int(e.get("created_at") or now),
                )
                for e in entries
            ],
        )


def get_drop_stats(hours: int = 24, host_names: Optional[List[str]] = None) -> Dict[str, Any]:
    since = int(time.time()) - hours * 3600
    if host_names is not None and len(host_names) == 0:
        return {"total": 0, "top_ips": [], "top_ports": [], "recent": []}
    with get_conn() as conn:
        if host_names is None:
            total = conn.execute("SELECT COUNT(*) FROM drop_logs WHERE created_at >= ?", (since,)).fetchone()[0]
            top_ips = [
                dict(r) for r in conn.execute(
                    "SELECT src_ip, COUNT(*) AS cnt FROM drop_logs WHERE created_at >= ? GROUP BY src_ip ORDER BY cnt DESC LIMIT 10",
                    (since,),
                ).fetchall()
            ]
            top_ports = [
                dict(r) for r in conn.execute(
                    "SELECT dst_port, proto, COUNT(*) AS cnt FROM drop_logs WHERE created_at >= ? GROUP BY dst_port, proto ORDER BY cnt DESC LIMIT 10",
                    (since,),
                ).fetchall()
            ]
            recent = [
                dict(r) for r in conn.execute(
                    "SELECT * FROM drop_logs ORDER BY id DESC LIMIT 30"
                ).fetchall()
            ]
        else:
            placeholders = ",".join("?" for _ in host_names)
            args_since = [since, *host_names]
            total = conn.execute(
                f"SELECT COUNT(*) FROM drop_logs WHERE created_at >= ? AND host_name IN ({placeholders})",
                args_since,
            ).fetchone()[0]
            top_ips = [
                dict(r) for r in conn.execute(
                    f"SELECT src_ip, COUNT(*) AS cnt FROM drop_logs WHERE created_at >= ? AND host_name IN ({placeholders}) GROUP BY src_ip ORDER BY cnt DESC LIMIT 10",
                    args_since,
                ).fetchall()
            ]
            top_ports = [
                dict(r) for r in conn.execute(
                    f"SELECT dst_port, proto, COUNT(*) AS cnt FROM drop_logs WHERE created_at >= ? AND host_name IN ({placeholders}) GROUP BY dst_port, proto ORDER BY cnt DESC LIMIT 10",
                    args_since,
                ).fetchall()
            ]
            recent = [
                dict(r) for r in conn.execute(
                    f"SELECT * FROM drop_logs WHERE host_name IN ({placeholders}) ORDER BY id DESC LIMIT 30",
                    list(host_names),
                ).fetchall()
            ]
    return {"total": total, "top_ips": top_ips, "top_ports": top_ports, "recent": recent}


# --- Tasks & Block History ---
def create_task(action: str, target: str, params: Dict[str, Any], triggered_by: str = "manual") -> int:
    now = int(time.time())
    with get_conn() as conn:
        if action == "verify":
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM tasks WHERE action='verify' AND status='running'").fetchone():
                raise ValueError("已有验证任务正在执行，请稍后重试")
        cur = conn.execute(
            """
            INSERT INTO tasks(action, target, params_json, status, output, triggered_by, created_at)
            VALUES (?, ?, ?, 'running', '', ?, ?)
            """,
            (action, target, json.dumps(params, ensure_ascii=False), triggered_by, now),
        )
        return cur.lastrowid


def append_task_output(task_id: int, chunk: str):
    with get_conn() as conn:
        conn.execute("UPDATE tasks SET output = output || ? WHERE id = ?", (chunk, task_id))


def finish_task(task_id: int, status: str, summary: str = ""):
    now = int(time.time())
    with get_conn() as conn:
        conn.execute("UPDATE tasks SET status=?, summary=?, finished_at=? WHERE id=?", (status, summary[:300], now, task_id))


def finish_diagnosis(task_id: int, endpoint: Dict[str, Any], report: Dict[str, Any]) -> bool:
    """Publish the result atomically only while its original target and task still match."""
    payload = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
    if len(payload.encode()) > 256 * 1024:
        raise ValueError("诊断报告过大")
    warnings = sum(c["status"] == "warn" for c in report["checks"])
    unknown = sum(c["status"] == "unknown" for c in report["checks"])
    summary = f"报告已生成，需核对 {warnings} 项，无法核实 {unknown} 项"
    with get_conn() as conn:
        cur = conn.execute(
            """UPDATE tasks SET status='success', summary=?, output=output || ?, finished_at=?, diagnosis_json=?
               WHERE id=? AND action='diagnose' AND status='running' AND EXISTS (
                 SELECT 1 FROM hosts h WHERE h.name=tasks.target AND h.id=? AND h.ip=? AND h.ssh_port=?
                    AND h.env_code=? AND h.endpoint_version=?)""",
            (summary, summary + "\n", int(time.time()), payload, task_id, endpoint["id"], endpoint["ip"],
             endpoint["ssh_port"], endpoint["env_code"], endpoint["endpoint_version"]),
        )
        return cur.rowcount == 1


def diagnosis_json(task_id: int) -> Optional[str]:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT diagnosis_json FROM tasks WHERE id=? AND action='diagnose' AND status='success'",
            (task_id,),
        ).fetchone()
    return row[0] if row else None


def finish_verification(task_id, report, endpoints):
    counts = report["counts"]
    summary = f"通过 {counts['pass']} 项，异常 {counts['fail']} 项，无法确认 {counts['unknown']} 项"
    blob = zlib.compress(json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode(), 3)
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        for name, ep in endpoints.items():
            row = conn.execute("SELECT * FROM hosts WHERE name=?", (name,)).fetchone()
            if not row or any(row[k] != v for k, v in ep.items()):
                raise ValueError("主机或下发记录已变化，请重新验证")
        cur = conn.execute(
            """UPDATE tasks SET status='success',summary=?,output=output || ?,finished_at=?
               WHERE id=? AND action='verify' AND status='running'""",
            (summary, summary + "\n", int(time.time()), task_id))
        if cur.rowcount:
            conn.execute("INSERT INTO verification_reports(task_id,payload) VALUES (?,?)", (task_id, blob))


def verification_json(task_id):
    with get_conn() as conn:
        row = conn.execute("SELECT payload FROM verification_reports WHERE task_id=?", (task_id,)).fetchone()
    return zlib.decompress(row[0]) if row else None


def cleanup_stale_running_tasks() -> int:
    now = int(time.time())
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE tasks SET status='failed', summary='容器重启中断', finished_at=? WHERE status='running'",
            (now,),
        )
        return cur.rowcount


def has_running_task(action: Optional[str] = None) -> bool:
    with get_conn() as conn:
        if action:
            cnt = conn.execute("SELECT COUNT(*) FROM tasks WHERE status='running' AND action=?", (action,)).fetchone()[0]
        else:
            cnt = conn.execute("SELECT COUNT(*) FROM tasks WHERE status='running'").fetchone()[0]
    return cnt > 0


def cleanup_old_records(keep_tasks: int = 300, log_days: int = 30):
    cutoff = int(time.time()) - log_days * 86400
    with get_conn() as conn:
        conn.execute("DELETE FROM drop_logs WHERE created_at < ?", (cutoff,))
        conn.execute("DELETE FROM audit_logs WHERE created_at < ?", (cutoff,))
        conn.execute(
            """
            DELETE FROM tasks WHERE status != 'running' AND id NOT IN (
                SELECT id FROM tasks ORDER BY id DESC LIMIT ?
            )
            """,
            (keep_tasks,),
        )


def _active_blocks_by_host(hosts: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Only a confirmed table creation/removal invalidates earlier temporary blocks.

    Task IDs distinguish concurrent block jobs even within the same second. Reloading
    the existing table preserves its named sets. Do not infer resets from task success.
    """
    result: Dict[str, List[Dict[str, Any]]] = {h["name"]: [] for h in hosts}
    if not hosts:
        return result
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT b.* FROM block_history b
            LEFT JOIN tasks t ON b.task_id=t.id
            WHERE b.expires_at > ? AND (t.status IS NULL OR t.status='success')
            ORDER BY b.id DESC
            """,
            (int(time.time()),),
        ).fetchall()
        if not rows:
            return result
        resets = {r["name"]: r["block_reset_task_id"] for r in conn.execute(
            "SELECT name, block_reset_task_id FROM hosts WHERE block_reset_task_id>0"
        )}
    for row in rows:
        entry = dict(row)
        target = (row["target"] or "all").strip()
        names = {x.strip() for x in target.split(",")}
        for h in hosts:
            name = h["name"]
            if target != "all" and target != f"env:{h['env_code']}" and name not in names:
                continue
            if name in resets and (row["task_id"] or 0) <= resets[name]:
                continue
            result[name].append(entry)
    return result


def get_active_blocked_entries(host_name: Optional[str] = None, host_env: Optional[str] = None) -> List[Dict[str, Any]]:
    if host_name is not None:
        return _active_blocks_by_host([{"name": host_name, "env_code": host_env}])[host_name]
    by_host = _active_blocks_by_host(list_hosts())
    entries = {row["id"]: row for rows in by_host.values() for row in rows}
    return [entries[k] for k in sorted(entries, reverse=True)]


def get_block_expirations_by_host(hosts: List[Dict[str, Any]]) -> Dict[str, Dict[str, int]]:
    result = {}
    for name, entries in _active_blocks_by_host(hosts).items():
        expires: Dict[str, int] = {}
        for row in entries:
            ip = row["ip"].strip()
            if ip:
                expires[ip] = max(expires.get(ip, 0), row["expires_at"])
        result[name] = expires
    return result


def get_active_blocked_ips_by_host(hosts: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    return {name: list(ips) for name, ips in get_block_expirations_by_host(hosts).items()}


def list_tasks(limit: int = 50) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, action, target, params_json, status, summary, triggered_by, created_at, finished_at FROM tasks ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "id": r["id"], "action": r["action"], "target": r["target"],
            "params": json.loads(r["params_json"] or "{}"), "status": r["status"],
            "summary": r["summary"] or "",
            "triggered_by": r["triggered_by"], "created_at": r["created_at"], "finished_at": r["finished_at"],
        }
        for r in rows
    ]


def get_task(task_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        r = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if not r:
        return None
    return {
        "id": r["id"], "action": r["action"], "target": r["target"],
        "params": json.loads(r["params_json"] or "{}"), "status": r["status"],
        "summary": r["summary"] or "",
        "output": r["output"], "triggered_by": r["triggered_by"],
        "created_at": r["created_at"], "finished_at": r["finished_at"],
    }


def add_block_history(ip: str, hours: int, target: str, reason: str, task_id: int):
    now = int(time.time())
    expires_at = now + hours * 3600
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO block_history(ip, hours, target, reason, task_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (ip, hours, target, reason, task_id, now, expires_at),
        )


def list_block_history(limit: int = 50) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT b.*, t.status AS task_status
            FROM block_history b
            LEFT JOIN tasks t ON b.task_id = t.id
            ORDER BY b.id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_offline_readiness(hosts: Dict[str, Dict[str, Any]], *, restricted: bool) -> Dict[str, Any]:
    # Host counters must come from the same scoped snapshot. Stopping the console
    # affects every job, so the two process-wide activity counts remain global.
    total_hosts = len(hosts)
    online_hosts = sum(h["ssh_status"] == "online" for h in hosts.values())
    pending_hosts = sum(h["needs_apply"] for h in hosts.values())
    with get_conn() as conn:
        running_tasks = conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'running'").fetchone()[0]
        pending_changes = conn.execute("SELECT COUNT(*) FROM change_requests WHERE status IN ('pending', 'approved')").fetchone()[0]
        last_apply = conn.execute(
            "SELECT id, target, status, finished_at FROM tasks WHERE action IN ('apply', 'reconcile') ORDER BY id DESC LIMIT 1"
        ).fetchone()
    warnings: List[str] = []
    if restricted:
        warnings.append("主机统计仅覆盖授权环境，无法确认全局同步状态。请由具备全环境权限的账号核对后再下线。")
    if running_tasks > 0:
        warnings.append(f"当前仍有 {running_tasks} 个任务正在执行，请等待完成后再下线！")
    if pending_changes > 0:
        warnings.append(f"仍有 {pending_changes} 张待审批/待下发变更单尚未执行。")
    if total_hosts == 0:
        warnings.append("当前范围内尚未纳管任何服务器。")
    if pending_hosts:
        warnings.append(f"当前仍有 {pending_hosts} 台服务器的策略变更尚未下发到主机，建议先完成下发再下线！")
    return {
        "safe_to_stop": not warnings,
        "restricted": restricted,
        "pending_hosts": pending_hosts,
        "running_tasks": running_tasks,
        "pending_changes": pending_changes,
        "total_hosts": total_hosts,
        "online_hosts": online_hosts,
        "last_apply": dict(last_apply) if last_apply and not restricted else None,
        "warnings": warnings,
    }


def create_sqlite_backup_bytes() -> bytes:
    """Create a consistent SQLite online backup without stopping the server."""
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
        tmp_path = Path(tf.name)
    try:
        src = sqlite3.connect(str(DB_PATH), timeout=30)
        dst = sqlite3.connect(str(tmp_path), timeout=30)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        return tmp_path.read_bytes()
    finally:
        tmp_path.unlink(missing_ok=True)


# --- Discovered Links (Auto-Probe) ---
def save_discovered_links(links: List[Dict[str, Any]]):
    if not links:
        return
    now = int(time.time())
    with get_conn() as conn:
        for l in links:
            conn.execute(
                """
                INSERT INTO discovered_links(src_host, dst_host, proto, port, source, status, discovered_at)
                VALUES (?, ?, ?, ?, ?, 'suggested', ?)
                ON CONFLICT(src_host, dst_host, proto, port) DO UPDATE SET
                    source = CASE WHEN excluded.source = 'active_conn' THEN 'active_conn' ELSE discovered_links.source END,
                    discovered_at = excluded.discovered_at
                """,
                (l["src_host"], l["dst_host"], l.get("proto", "tcp"), int(l["port"]), l.get("source", "tcp_probe"), now),
            )


def list_discovered_links(status: Optional[str] = None) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        if status:
            rows = conn.execute(
                "SELECT * FROM discovered_links WHERE status = ? ORDER BY src_host ASC, dst_host ASC, port ASC",
                (status,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM discovered_links ORDER BY CASE WHEN status='suggested' THEN 0 ELSE 1 END, src_host ASC, dst_host ASC, port ASC"
            ).fetchall()
    return [dict(r) for r in rows]


def clear_discovered_links():
    with get_conn() as conn:
        conn.execute("DELETE FROM discovered_links")


def promote_discovered_links(link_ids: List[int]) -> int:
    if not link_ids:
        return 0
    created = 0
    with get_conn() as conn:
        placeholders = ",".join("?" for _ in link_ids)
        rows = conn.execute(
            f"SELECT * FROM discovered_links WHERE id IN ({placeholders})",
            tuple(link_ids),
        ).fetchall()
    # Group by (src_host, dst_host, proto) to keep policies clean
    grouped: Dict[tuple, List[int]] = {}
    matched_ids: List[int] = []
    for r in rows:
        key = (r["src_host"], r["dst_host"], r["proto"])
        grouped.setdefault(key, []).append(int(r["port"]))
        matched_ids.append(r["id"])

    for (src, dst, proto), ports in grouped.items():
        sorted_ports = sorted(set(ports))
        upsert_policy({
            "action": "allow",
            "name": f"自探测放行 {src}→{dst}",
            "direction": "oneway",
            "src_type": "host",
            "src_value": src,
            "dst_type": "host",
            "dst_value": dst,
            "same_env_only": False,
            "proto": proto,
            "ports": sorted_ports,
            "enabled": True,
            "description": "由互通关系自探测一键转化生成",
        })
        created += 1

    if matched_ids:
        with get_conn() as conn:
            ph = ",".join("?" for _ in matched_ids)
            conn.execute(f"UPDATE discovered_links SET status = 'accepted' WHERE id IN ({ph})", tuple(matched_ids))
    return created

