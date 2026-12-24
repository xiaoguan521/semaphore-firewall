import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import sys
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import Cookie, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import db
import runner
import troubleshoot
import verification

APP_DIR = Path(__file__).parent
STATIC_DIR = APP_DIR / "static"
_RAW_SECRET = os.environ.get("FW_SECRET_KEY") or os.environ.get("SEMAPHORE_ACCESS_KEY_ENCRYPTION")
SESSION_SECRET = _RAW_SECRET or "fw-session-secret"


@asynccontextmanager
async def lifespan(_: FastAPI):
    if not _RAW_SECRET:
        print(
            "[WARNING] 未配置 FW_SECRET_KEY / SEMAPHORE_ACCESS_KEY_ENCRYPTION，当前正使用默认弱密钥，生产环境请务必在 .env 中设置！",
            file=sys.stderr,
        )
    db.init_db()
    db.cleanup_stale_running_tasks()
    db.cleanup_old_records()
    verification.seed_baselines()
    runner.cleanup_stale_workdirs()
    threading.Thread(target=_scheduler_loop, daemon=True).start()
    yield


app = FastAPI(title="防火墙集中管理控制台", docs_url=None, redoc_url=None, lifespan=lifespan)


def _sign_token(username: str, role: str) -> str:
    ts = str(int(time.time()))
    payload = f"{username}:{role}:{ts}"
    sig = hmac.new(SESSION_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def _verify_token(token: Optional[str]) -> Optional[Dict[str, str]]:
    if not token:
        return None
    parts = token.split(":")
    if len(parts) != 4:
        return None
    username, role, ts, sig = parts
    expected = hmac.new(SESSION_SECRET.encode(), f"{username}:{role}:{ts}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        if int(time.time()) - int(ts) > 7 * 86400:
            return None
    except ValueError:
        return None
    u = db.get_user_by_username(username)
    if not u or not u["enabled"]:
        return None
    return {"username": u["username"], "role": u["role"], "display_name": u["display_name"], "allowed_envs": u["allowed_envs"]}


def require_auth(fw_session: Optional[str] = Cookie(default=None)) -> Dict[str, Any]:
    user = _verify_token(fw_session)
    if not user:
        raise HTTPException(status_code=401, detail="未登录或登录已过期")
    return user


def require_roles(*allowed: str):
    def _dep(user: Dict[str, Any] = Depends(require_auth)) -> Dict[str, Any]:
        if user["role"] not in allowed:
            raise HTTPException(status_code=403, detail=f"当前角色 ({user['role']}) 无权执行此操作")
        return user
    return _dep


def _env_allowed(user: Dict[str, Any], env_code: str) -> bool:
    allowed = user.get("allowed_envs") or ["*"]
    return "*" in allowed or env_code in allowed


def _assert_env_allowed(user: Dict[str, Any], env_code: str):
    if not _env_allowed(user, env_code):
        raise HTTPException(status_code=403, detail=f"当前账号无权操作环境 {env_code}")


def _authorized_targets(user: Dict[str, Any], target: str) -> Dict[str, Dict[str, Any]]:
    """Resolve only inventory selectors supported by the console, before launching any job."""
    allowed = set(user.get("allowed_envs") or [])
    unrestricted = "*" in allowed
    hosts = db.list_hosts()
    if target == "all":
        if not unrestricted:
            raise HTTPException(status_code=403, detail="全量操作需要全环境权限，请指定授权范围内的主机或环境")
        selected = hosts
    elif target.startswith("env:"):
        code = target[4:]
        if not unrestricted and code not in allowed:
            raise HTTPException(status_code=403, detail="当前账号无权操作该环境")
        selected = [h for h in hosts if h["env_code"] == code]
    else:
        names = {x.strip() for x in target.split(",")}
        if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", n) for n in names):
            raise HTTPException(status_code=400, detail="请指定有效的主机清单")
        selected = [h for h in hosts if h["name"] in names]
        if len(selected) != len(names):
            raise HTTPException(status_code=400, detail="目标主机不存在或已改名，请刷新后重试")
    if not selected:
        raise HTTPException(status_code=400, detail="没有匹配的目标主机")
    if not unrestricted and any(h["env_code"] not in allowed for h in selected):
        raise HTTPException(status_code=403, detail="目标中包含未授权环境的主机")
    if any(h["name"] == "all" for h in selected):
        raise HTTPException(status_code=400, detail="主机名 all 与全量操作冲突，请先重命名该主机")
    return {h["name"]: db.host_endpoint(h) for h in selected}


def _assert_policy_envs_allowed(user: Dict[str, Any], policy_data: Dict[str, Any]):
    allowed = user.get("allowed_envs") or ["*"]
    if "*" in allowed:
        return
    hosts = db.list_hosts(include_secret=False)
    host_env_map = {h["name"]: h["env_code"] for h in hosts}
    touched_envs = set()
    for t_key, v_key in (("src_type", "src_value"), ("dst_type", "dst_value")):
        otype = policy_data.get(t_key)
        oval = policy_data.get(v_key) or ""
        vals = [x.strip() for x in re.split(r"[,，;\s]+", oval) if x.strip()]
        if otype == "env":
            touched_envs.update(vals)
        elif otype == "host":
            for v in vals:
                if v in host_env_map:
                    touched_envs.add(host_env_map[v])
        elif otype == "tag":
            for h in hosts:
                if any(t in h.get("tags", []) for t in vals):
                    touched_envs.add(h["env_code"])
    disallowed = sorted(e for e in touched_envs if e not in allowed)
    if disallowed:
        raise HTTPException(status_code=403, detail=f"当前账号无权操作涉及环境 {', '.join(disallowed)} 的策略")


def _scheduler_loop():
    last_cleanup_date = ""
    while True:
        try:
            settings = db.get_all_settings()
            now_ts = int(time.time())
            now = datetime.now()
            today = now.strftime("%Y-%m-%d")

            # 0. Daily DB retention cleanup
            if last_cleanup_date != today and now.hour == 4:
                last_cleanup_date = today
                db.cleanup_old_records()

            # 1. Daily reconcile
            if settings.get("schedule_enabled", "false").lower() == "true":
                if (
                    now.hour == int(settings.get("schedule_hour", "3"))
                    and now.minute == int(settings.get("schedule_minute", "0"))
                    and settings.get("last_schedule_date") != today
                ):
                    db.set_settings({"last_schedule_date": today})
                    if db.list_hosts() and not db.has_running_task("reconcile"):
                        runner.start_task("reconcile", target="all", triggered_by="schedule")

            # 2. Periodic read-only audit (collect DROP logs, hit counters & drift)
            if settings.get("audit_interval_enabled", "false").lower() == "true":
                interval_min = max(5, int(settings.get("audit_interval_minutes", "15")))
                last_audit = int(settings.get("last_audit_ts", "0") or 0)
                if now_ts - last_audit >= interval_min * 60:
                    db.set_settings({"last_audit_ts": str(now_ts)})
                    if db.list_hosts() and not db.has_running_task("audit"):
                        runner.start_task("audit", target="all", triggered_by="auto-audit")
        except Exception:
            pass
        time.sleep(25)


# --- Schemas ---
class LoginReq(BaseModel):
    username: str
    password: str


class EnvReq(BaseModel):
    code: str = Field(..., min_length=1, max_length=32)
    name: str = Field(..., min_length=1, max_length=64)
    color: str = "#165dff"
    cidrs: List[str] = Field(default_factory=list)
    intra_allow_all: bool = True
    description: str = ""


class HostReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    ip: str = Field(..., min_length=1, max_length=128)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    ssh_user: str = Field(default="root", min_length=1, max_length=64)
    auth_type: str = Field(default="password")
    secret: Optional[str] = None
    env_code: str = Field(default="prod")
    tags: List[str] = Field(default_factory=list)
    notes: str = ""


class BatchImportReq(BaseModel):
    csv_text: str
    overwrite: bool = True


class PolicyReq(BaseModel):
    priority: Optional[int] = None
    action: str = Field(default="allow")
    name: str = Field(..., min_length=1, max_length=80)
    direction: str = Field(default="oneway")
    src_type: str
    src_value: str = ""
    dst_type: str
    dst_value: str = ""
    same_env_only: bool = False
    proto: str = Field(default="tcp")
    ports: List[Any] = Field(default_factory=list)
    enabled: bool = True
    description: str = ""


class ReorderReq(BaseModel):
    ordered_ids: List[int]


class SnapshotReq(BaseModel):
    label: str = Field(..., min_length=1, max_length=100)
    summary: str = ""


class ChangeReq(BaseModel):
    title: str = Field(..., min_length=1, max_length=120)
    description: str = ""
    target: str = "all"


class ReviewReq(BaseModel):
    review_note: str = ""


class TraceReq(BaseModel):
    src_ip: str
    dst_ip: str
    proto: str = "tcp"
    port: int = 80


class ZoneReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    label: str = ""
    cidrs: List[str] = Field(default_factory=list)
    description: str = ""


class RunTaskReq(BaseModel):
    action: str
    target: str = "all"
    params: Dict[str, Any] = Field(default_factory=dict)
    host_id: Optional[int] = None
    endpoint_version: Optional[int] = None


class CommandPreviewReq(BaseModel):
    host_id: Optional[int] = None
    endpoint_version: Optional[int] = None
    env_code: str = ""
    name: str = Field("", max_length=64)
    ip: str = Field("", max_length=45)
    ssh_port: int = Field(22, ge=1, le=65535)
    tags: List[str] = Field(default_factory=list, max_length=64)


class VerificationReq(BaseModel):
    model_config = {"extra": "forbid"}
    mode: Literal["incremental", "environment", "policy", "full"] = "incremental"
    src_env: Optional[str] = None
    dst_env: Optional[str] = None
    both: bool = False
    policy_id: Optional[int] = Field(None, gt=0)
    ports: List[int] = Field(default_factory=list, max_length=128)


class VerificationRunReq(VerificationReq):
    plan_id: str = Field(pattern="^[a-f0-9]{64}$")


class SettingsReq(BaseModel):
    fw_ssh_port: Optional[int] = None
    fw_rollback_seconds: Optional[int] = None
    fw_log_drops: Optional[bool] = None
    fw_default_policy: Optional[str] = None
    fw_serial: Optional[int] = None
    schedule_enabled: Optional[bool] = None
    schedule_hour: Optional[int] = None
    schedule_minute: Optional[int] = None
    alert_enabled: Optional[bool] = None
    alert_webhook_url: Optional[str] = None
    require_approval_prod: Optional[bool] = None
    forbid_self_approve: Optional[bool] = None
    ssh_host_key_checking: Optional[bool] = None
    audit_interval_enabled: Optional[bool] = None
    audit_interval_minutes: Optional[int] = None
    probe_ports: Optional[str] = None
    probe_active_scan: Optional[bool] = None


class PromoteLinksReq(BaseModel):
    link_ids: List[int]


class UserCreateReq(BaseModel):
    username: str = Field(..., min_length=2, max_length=32)
    display_name: str = ""
    password: str = Field(..., min_length=6)
    role: str = Field(default="viewer")
    allowed_envs: List[str] = Field(default_factory=lambda: ["*"])


class UserUpdateReq(BaseModel):
    display_name: str = ""
    role: str = Field(default="viewer")
    allowed_envs: List[str] = Field(default_factory=lambda: ["*"])
    enabled: bool = True
    password: Optional[str] = None


# --- Auth ---
@app.get("/api/ping")
def ping():
    return {"ok": True}


@app.get("/api/troubleshoot/guides")
def api_troubleshoot_guides(_: Dict[str, Any] = Depends(require_auth)):
    try:
        return {"items": troubleshoot.guides()}
    except (OSError, ValueError):
        raise HTTPException(503, "排查指南不完整，请管理员核对镜像版本") from None


@app.get("/api/troubleshoot/bundle")
def api_troubleshoot_bundle(_: Dict[str, Any] = Depends(require_auth)):
    try:
        content = troubleshoot.bundle()
    except OSError:
        raise HTTPException(503, "离线工具包不完整，请管理员核对镜像版本") from None
    return Response(content=content, media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="fw-troubleshoot.zip"'})


# --- Offline / On-Demand Mode (安全下线与冷启动恢复) ---
@app.get("/api/offline/status")
def api_offline_status(user: Dict[str, Any] = Depends(require_auth)):
    allowed = user.get("allowed_envs") or []
    sync = runner.compute_sync_status(allowed_envs=allowed)
    return db.get_offline_readiness(sync["hosts"], restricted="*" not in allowed)


@app.get("/api/sync-status")
def api_sync_status(user: Dict[str, Any] = Depends(require_auth)):
    sync = runner.compute_sync_status(allowed_envs=user.get("allowed_envs") or [])
    sync["policies"] = {k: v for k, v in sync["policies"].items() if v["status"] != "out_of_scope"}
    return sync


@app.get("/api/backup/export")
def api_backup_export(user: Dict[str, Any] = Depends(require_roles("admin"))):
    raw = db.create_sqlite_backup_bytes()
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    db.add_audit_log(user["username"], user["role"], "export_backup", "database", "sqlite", f"导出离场数据库备份 ({len(raw)} bytes)")
    return Response(
        content=raw,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="fw-console-backup-{ts}.db"'},
    )


@app.post("/api/auth/login")
def login(req: LoginReq, response: Response):
    u = db.get_user_by_username(req.username.strip())
    if not u or not u["enabled"] or not db.verify_password(req.password, u["password_hash"]):
        raise HTTPException(status_code=401, detail="用户名或密码错误（或账号已禁用）")
    token = _sign_token(u["username"], u["role"])
    response.set_cookie(
        key="fw_session",
        value=token,
        httponly=True,
        samesite="lax",
        secure=os.environ.get("FW_COOKIE_SECURE", "false").lower() == "true",
        max_age=7 * 86400,
    )
    db.add_audit_log(u["username"], u["role"], "login", "auth", u["username"], "登录控制台")
    return {"ok": True, "username": u["username"], "role": u["role"], "display_name": u["display_name"],
            "allowed_envs": u["allowed_envs"]}


@app.post("/api/auth/logout")
def logout(response: Response, fw_session: Optional[str] = Cookie(default=None)):
    u = _verify_token(fw_session)
    if u:
        db.add_audit_log(u["username"], u["role"], "logout", "auth", u["username"], "退出控制台")
    response.delete_cookie("fw_session")
    return {"ok": True}


@app.get("/api/auth/me")
def me(user: Dict[str, Any] = Depends(require_auth)):
    return user


def _change_in_user_scope(cr: Dict[str, Any], user: Dict[str, Any], allowed_host_names: set) -> bool:
    allowed = user.get("allowed_envs") or ["*"]
    if "*" in allowed:
        return True
    tgt = (cr.get("target") or "all").strip()
    if tgt == "all":
        return True
    if tgt.startswith("env:"):
        return _env_allowed(user, tgt[4:].strip())
    names = {x.strip() for x in tgt.split(",") if x.strip()}
    return bool(names & allowed_host_names)


# --- Dashboard & Monitoring ---
@app.get("/api/dashboard")
def api_dashboard(user: Dict[str, Any] = Depends(require_auth)):
    allowed_envs = user.get("allowed_envs") or ["*"]
    is_restricted = "*" not in allowed_envs
    hosts = [h for h in db.list_hosts(include_secret=False) if _env_allowed(user, h["env_code"])]
    host_name_set = {h["name"] for h in hosts}
    envs = [e for e in db.list_environments() if _env_allowed(user, e["code"])]
    all_policies = db.list_policies()
    analysis = runner.analyze_policies()
    sync = runner.compute_sync_status(allowed_envs=allowed_envs)
    sync_sum = sync["summary"]
    if is_restricted:
        pol_map = sync["policies"]
        policies = [p for p in all_policies if pol_map.get(str(p["id"]), {}).get("status", "out_of_scope") != "out_of_scope"]
        drops = db.get_drop_stats(hours=24, host_names=list(host_name_set))
    else:
        policies = all_policies
        drops = db.get_drop_stats(hours=24)
    pending_changes = sum(
        1 for c in db.list_change_requests(50)
        if c["status"] == "pending" and _change_in_user_scope(c, user, host_name_set)
    )

    health_counts = {"online": 0, "offline": 0, "drift": 0, "unknown": 0}
    for h in hosts:
        st = h.get("health_status", "unknown")
        health_counts[st] = health_counts.get(st, 0) + 1

    env_summary = []
    for e in envs:
        eh = [h for h in hosts if h["env_code"] == e["code"]]
        env_summary.append({
            "code": e["code"], "name": e["name"], "color": e["color"],
            "total": len(eh),
            "online": sum(1 for h in eh if h.get("health_status") == "online"),
            "drift": sum(1 for h in eh if h.get("health_status") == "drift"),
            "offline": sum(1 for h in eh if h.get("health_status") == "offline"),
            "synced": sum(1 for h in eh if (sync["hosts"].get(h["name"]) or {}).get("sync_status") == "synced"),
            "pending": sum(1 for h in eh if (sync["hosts"].get(h["name"]) or {}).get("needs_apply")),
        })

    pending_list = [
        sync["hosts"][h["name"]]
        for h in hosts
        if (sync["hosts"].get(h["name"]) or {}).get("needs_apply")
    ][:30]

    return {
        "kpi": {
            "total_hosts": len(hosts),
            "online_hosts": health_counts["online"],
            "drift_hosts": health_counts["drift"],
            "offline_hosts": health_counts["offline"],
            "synced_hosts": sync_sum["synced_hosts"],
            "pending_hosts": sync_sum["pending_hosts_count"],
            "never_applied_hosts": sync_sum["never_applied_hosts"],
            "outdated_hosts": sync_sum["outdated_hosts"],
            "pending_policies": sync_sum["pending_policies"],
            "total_policies": len(policies),
            "deny_policies": sum(1 for p in policies if p.get("action") == "deny"),
            "conflict_count": analysis["counts"]["conflict"] + analysis["counts"]["duplicate"],
            "orphan_count": analysis["counts"]["orphan"],
            "zombie_count": analysis["counts"]["zombie"],
            "pending_changes": pending_changes,
            "drops_24h": drops["total"],
        },
        "health_counts": health_counts,
        "env_summary": env_summary,
        "drops": drops,
        "analysis_counts": analysis["counts"],
        "drift_list": [h for h in hosts if h.get("health_status") in ("drift", "offline")][:20],
        "sync_summary": sync_sum,
        "pending_list": pending_list,
    }


@app.post("/api/alerts/test")
def api_test_alert(user: Dict[str, Any] = Depends(require_roles("admin"))):
    ok = runner.send_webhook_alert("测试告警", f"由 {user['username']} 手动触发，Webhook 告警通道验证。")
    if not ok:
        raise HTTPException(status_code=400, detail="发送失败，请检查 alert_webhook_url 是否填写正确且可达")
    return {"ok": True}


# --- Environments ---
@app.get("/api/environments")
def api_list_envs(user: Dict[str, Any] = Depends(require_auth)):
    items = [e for e in db.list_environments() if _env_allowed(user, e["code"])]
    return {"items": items}


def _validate_cidrs(cidrs: List[str], *, forbid_all_zero: bool = False, require_non_empty: bool = False, label: str = "地址簿") -> List[str]:
    clean = [c.strip() for c in (cidrs or []) if c and c.strip()]
    if require_non_empty and not clean:
        raise HTTPException(
            status_code=400,
            detail=f"{label} 不能为空，请至少填写一个真实管理网段或管理机 IP（如 192.168.1.10/32、10.0.0.0/8）",
        )
    for c in clean:
        try:
            net = ipaddress.ip_network(c, strict=False)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"{label} 包含非法网段/IP 格式：{c}")
        if forbid_all_zero and net.prefixlen == 0:
            raise HTTPException(
                status_code=400,
                detail="mgmt_net 禁止填写 0.0.0.0/0 或 ::/0（避免 SSH 对全网开放）。请改为真实管理网段，如管理机 IP/32，或内网私网段（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16）",
            )
    return clean


@app.post("/api/environments")
def api_upsert_env(req: EnvReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    _assert_env_allowed(user, req.code.strip())
    clean_cidrs = _validate_cidrs(req.cidrs, label=f"环境 {req.code}")
    db.upsert_environment(req.code, req.name, req.color, clean_cidrs, req.intra_allow_all, req.description)
    db.add_audit_log(user["username"], user["role"], "upsert_env", "environment", req.code, f"保存环境 {req.name}", after_obj=req.model_dump())
    return {"ok": True}


@app.delete("/api/environments/{code}")
def api_delete_env(code: str, user: Dict[str, Any] = Depends(require_roles("admin"))):
    try:
        db.delete_environment(code)
        db.add_audit_log(user["username"], user["role"], "delete_env", "environment", code, f"删除环境 {code}")
        return {"ok": True}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# --- Hosts ---
@app.get("/api/hosts")
def api_list_hosts(user: Dict[str, Any] = Depends(require_auth)):
    allowed_envs = user.get("allowed_envs") or ["*"]
    items = [h for h in db.list_hosts(include_secret=False) if _env_allowed(user, h["env_code"])]
    sync = runner.compute_sync_status(allowed_envs=allowed_envs)
    host_sync_map = sync["hosts"]
    for h in items:
        hs = host_sync_map.get(h["name"]) or {}
        h["sync_status"] = hs.get("sync_status", "never_applied")
        h["needs_apply"] = hs.get("needs_apply", True)
        h["sync_diff_summary"] = hs.get("diff_summary", "")
        h["sync_diff"] = hs.get("diff") or {}
        h["desired_rule_count"] = hs.get("desired_rule_count", 0)
    return {"items": items}


@app.post("/api/hosts")
def api_create_host(req: HostReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    _assert_env_allowed(user, req.env_code.strip())
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", req.name.strip()):
        raise HTTPException(
            status_code=400,
            detail="主机名请使用英文字母、数字、短横线、下划线或点（如 code-scan、mgmt-local），中文请填到「备注」字段",
        )
    try:
        hid = db.upsert_host(req.model_dump())
        safe_after = {k: v for k, v in req.model_dump().items() if k != "secret"}
        db.add_audit_log(user["username"], user["role"], "create_host", "host", str(hid), f"新增主机 {req.name} ({req.ip})", after_obj=safe_after)
        return {"id": hid}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"保存失败（主机名不能重复）: {exc}")


@app.put("/api/hosts/{host_id}")
def api_update_host(host_id: int, req: HostReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", req.name.strip()):
        raise HTTPException(
            status_code=400,
            detail="主机名请使用英文字母、数字、短横线、下划线或点（如 code-scan、mgmt-local），中文请填到「备注」字段",
        )
    before = db.get_host(host_id)
    if not before:
        raise HTTPException(status_code=404, detail="主机不存在")
    _assert_env_allowed(user, before["env_code"])
    _assert_env_allowed(user, req.env_code.strip())
    try:
        db.upsert_host(req.model_dump(), host_id=host_id)
        safe_after = {k: v for k, v in req.model_dump().items() if k != "secret"}
        db.add_audit_log(user["username"], user["role"], "update_host", "host", str(host_id), f"修改主机 {req.name}", before_obj=before, after_obj=safe_after)
        return {"ok": True}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"更新失败: {exc}")


@app.delete("/api/hosts/{host_id}")
def api_delete_host(host_id: int, user: Dict[str, Any] = Depends(require_roles("admin"))):
    before = db.get_host(host_id)
    db.delete_host(host_id)
    db.add_audit_log(user["username"], user["role"], "delete_host", "host", str(host_id), f"删除主机 {before['name'] if before else host_id}", before_obj=before)
    return {"ok": True}


@app.get("/api/hosts/template")
def api_hosts_template(_: Dict[str, Any] = Depends(require_auth)):
    content = (
        "\ufeff主机名,IP地址,SSH端口,用户名,认证方式,密码或私钥,所属环境,业务标签(分号分隔),备注\n"
        "prod-web-01,10.10.1.11,22,root,password,YourPass123,prod,web,生产Web节点\n"
        "prod-db-01,10.10.1.21,22,root,password,YourPass123,prod,db,生产数据库\n"
        "qa-app-01,10.20.1.11,22,root,password,YourPass123,qa,web,质检环境节点\n"
        "test-app-01,10.30.1.11,22,root,password,YourPass123,test,web,测试环境节点\n"
        "infra-harbor,10.99.1.10,22,root,password,YourPass123,infra,harbor,公共镜像仓库\n"
        "infra-jenkins,10.99.1.11,22,root,password,YourPass123,infra,jenkins,公共CI/CD发布机\n"
    )
    return PlainTextResponse(content=content, media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="hosts-template.csv"'})


@app.get("/api/hosts/export")
def api_hosts_export(include_secret: bool = False, user: Dict[str, Any] = Depends(require_auth)):
    content = db.export_hosts_csv(include_secret=include_secret and user["role"] == "admin")
    db.add_audit_log(user["username"], user["role"], "export_hosts", "host", "csv", "导出服务器清单 CSV")
    return PlainTextResponse(content=content, media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="hosts-export.csv"'})


@app.post("/api/hosts/import")
def api_hosts_import(req: BatchImportReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    allowed = user.get("allowed_envs") or ["*"]
    if "*" not in allowed:
        existing_host_envs = {h["name"]: h["env_code"] for h in db.list_hosts(include_secret=False)}
        text = req.csv_text.lstrip("\ufeff").strip()
        rows = list(csv.reader(io.StringIO(text))) if text else []
        start_idx = 1 if rows and rows[0] and rows[0][0].strip().lower() in ("name", "hostname", "主机名", "主机名称", "名称") else 0
        for cols in rows[start_idx:]:
            if not cols or all(not c.strip() for c in cols):
                continue
            hname = cols[0].strip() if cols else ""
            env_code = (cols[6].strip() if len(cols) > 6 and cols[6].strip() else "prod")
            _assert_env_allowed(user, env_code)
            if req.overwrite and hname in existing_host_envs:
                _assert_env_allowed(user, existing_host_envs[hname])
    res = db.batch_import_hosts_csv(req.csv_text, overwrite=req.overwrite)
    db.add_audit_log(user["username"], user["role"], "import_hosts", "host", "csv", f"批量导入: 新增{res['created']} 更新{res['updated']} 跳过{res['skipped']}")
    return res


# --- Policies, Reorder & Conflict Analysis ---
@app.get("/api/policies")
def api_list_policies(user: Dict[str, Any] = Depends(require_auth)):
    allowed_envs = user.get("allowed_envs") or ["*"]
    is_restricted = "*" not in allowed_envs
    items = db.list_policies()
    sync = runner.compute_sync_status(allowed_envs=allowed_envs)
    pol_sync_map = sync["policies"]
    filtered_items = []
    for p in items:
        ds = pol_sync_map.get(str(p["id"])) or {}
        if is_restricted and ds.get("status", "out_of_scope") == "out_of_scope":
            continue
        p["deploy_status"] = ds
        filtered_items.append(p)
    return {"items": filtered_items, "baseline_ssh": sync["baseline_ssh"], "sync_summary": sync["summary"]}


@app.get("/api/policies/analyze")
def api_analyze_policies(_: Dict[str, Any] = Depends(require_auth)):
    return runner.analyze_policies()


@app.post("/api/policies/commands")
def api_policy_commands(req: CommandPreviewReq, response: Response, user: Dict[str, Any] = Depends(require_auth)):
    response.headers["Cache-Control"] = "no-store"
    hosts = db.list_hosts(include_secret=False)
    envs = db.list_environments()
    if req.host_id is not None:
        host = next((h for h in hosts if h["id"] == req.host_id), None)
        if not host:
            raise HTTPException(404, "目标主机不存在，请刷新后重试")
        _assert_env_allowed(user, host["env_code"])
        if req.endpoint_version is not None and host["endpoint_version"] != req.endpoint_version:
            raise HTTPException(409, "主机信息已变化，请刷新后重新预览")
    else:
        _assert_env_allowed(user, req.env_code)
        if not any(e["code"] == req.env_code for e in envs):
            raise HTTPException(400, "请选择有效的授权环境")
        try:
            ip = str(ipaddress.ip_address(req.ip.strip()))
            if "%" in ip:
                raise ValueError
        except ValueError:
            raise HTTPException(400, "请填写该主机的单个 IPv4 或 IPv6 地址") from None
        name = req.name.strip() or "offline-" + ip.replace(":", "-")
        if name == "all" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
            raise HTTPException(400, "主机名格式无效或使用了保留字")
        if any(runner._slug(h["name"]) == runner._slug(name) for h in hosts):
            raise HTTPException(400, "主机名与现有主机重复，请直接选择已录入主机或换一个名称")
        host = dict(name=name, ip=ip, ssh_port=req.ssh_port, env_code=req.env_code,
                    tags=[t.strip() for t in req.tags if t.strip()])
        hosts.append(host)
    try:
        preview = runner.render_nft_preview(host, hosts, envs)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    except OSError:
        raise HTTPException(503, "未找到防火墙模板，请管理员检查控制台镜像") from None
    return {**preview, "temporary": req.host_id is None,
            "target": {k: host[k] for k in ("name", "ip", "env_code", "ssh_port", "tags")}}


@app.post("/api/policies/reorder")
def api_reorder_policies(req: ReorderReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    if "*" not in (user.get("allowed_envs") or ["*"]):
        raise HTTPException(status_code=403, detail="仅拥有全环境权限的账号可调整全局策略优先级顺序")
    db.reorder_policies(req.ordered_ids)
    db.add_audit_log(user["username"], user["role"], "reorder_policies", "policy", "batch", f"调整策略优先级顺序 ({len(req.ordered_ids)} 条)")
    return {"ok": True}


@app.post("/api/policies")
def api_create_policy(req: PolicyReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    _assert_policy_envs_allowed(user, req.model_dump())
    pid = db.upsert_policy(req.model_dump())
    db.add_audit_log(user["username"], user["role"], "create_policy", "policy", str(pid), f"新增策略 {req.name} ({req.action})", after_obj=req.model_dump())
    return {"id": pid}


@app.put("/api/policies/{policy_id}")
def api_update_policy(policy_id: int, req: PolicyReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    before = db.get_policy(policy_id)
    if before:
        _assert_policy_envs_allowed(user, before)
    _assert_policy_envs_allowed(user, req.model_dump())
    db.upsert_policy(req.model_dump(), policy_id=policy_id)
    db.add_audit_log(user["username"], user["role"], "update_policy", "policy", str(policy_id), f"修改策略 {req.name}", before_obj=before, after_obj=req.model_dump())
    return {"ok": True}


@app.delete("/api/policies/{policy_id}")
def api_delete_policy(policy_id: int, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    before = db.get_policy(policy_id)
    if before:
        _assert_policy_envs_allowed(user, before)
    db.delete_policy(policy_id)
    db.add_audit_log(user["username"], user["role"], "delete_policy", "policy", str(policy_id), f"删除策略 {before['name'] if before else policy_id}", before_obj=before)
    return {"ok": True}


@app.get("/api/matrix")
def api_matrix(user: Dict[str, Any] = Depends(require_auth)):
    plan = runner.compile_firewall_plan()
    allowed_envs = user.get("allowed_envs") or ["*"]
    sync = runner.compute_sync_status(allowed_envs=allowed_envs)
    if "*" in allowed_envs:
        return {
            "envs": plan["envs"],
            "matrix": plan["matrix"],
            "matrix_deny": plan["matrix_deny"],
            "default_policy": plan["default_policy"],
            "host_preview": plan["host_preview"],
            "host_sync": sync["hosts"],
            "sync_summary": sync["summary"],
            "topology": plan["topology"],
        }
    envs_f = [e for e in plan["envs"] if e["code"] in allowed_envs]
    nodes_f = [n for n in plan["topology"]["nodes"] if n["env_code"] in allowed_envs]
    node_ids = {n["id"] for n in nodes_f}
    edges_f = [e for e in plan["topology"]["edges"] if e["src"] in node_ids or e["dst"] in node_ids]
    hp_f = {k: v for k, v in plan["host_preview"].items() if k in node_ids}
    return {
        "envs": envs_f,
        "matrix": plan["matrix"],
        "matrix_deny": plan["matrix_deny"],
        "default_policy": plan["default_policy"],
        "host_preview": hp_f,
        "host_sync": sync["hosts"],
        "sync_summary": sync["summary"],
        "topology": {"envs": envs_f, "nodes": nodes_f, "edges": edges_f},
    }


# --- Packet Tracer ---
@app.post("/api/trace")
def api_trace(req: TraceReq, _: Dict[str, Any] = Depends(require_auth)):
    return runner.trace_packet(req.src_ip, req.dst_ip, req.proto, req.port)


# --- Snapshots & Diff & Rollback ---
@app.get("/api/snapshots")
def api_list_snapshots(_: Dict[str, Any] = Depends(require_auth)):
    return {"items": db.list_snapshots()}


@app.post("/api/snapshots")
def api_create_snapshot(req: SnapshotReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    sid = db.create_snapshot(req.label, user["username"], req.summary)
    db.add_audit_log(user["username"], user["role"], "create_snapshot", "snapshot", str(sid), f"创建快照 {req.label}")
    return {"id": sid}


@app.get("/api/snapshots/diff")
def api_diff_snapshots(a: int, b: str = "current", _: Dict[str, Any] = Depends(require_auth)):
    sa = db.get_snapshot(a)
    if not sa:
        raise HTTPException(status_code=404, detail="源快照不存在")
    if b == "current":
        sb_data = db.export_config_state()
        sb_label = "当前生效草稿"
    else:
        sb = db.get_snapshot(int(b))
        if not sb:
            raise HTTPException(status_code=404, detail="目标快照不存在")
        sb_data = sb["data"]
        sb_label = sb["label"]
    return {"a_label": sa["label"], "b_label": sb_label, "diff": db.diff_states(sa["data"], sb_data)}


@app.post("/api/snapshots/{snapshot_id}/rollback")
def api_rollback_snapshot(snapshot_id: int, user: Dict[str, Any] = Depends(require_roles("admin"))):
    snap = db.get_snapshot(snapshot_id)
    if not snap:
        raise HTTPException(status_code=404, detail="快照不存在")
    db.create_snapshot(f"回滚前自动备份（回滚至 #{snapshot_id}）", user["username"])
    db.restore_snapshot(snapshot_id)
    db.add_audit_log(user["username"], user["role"], "rollback_snapshot", "snapshot", str(snapshot_id), f"回滚配置至快照 #{snapshot_id} ({snap['label']})")
    return {"ok": True}


# --- Change Requests (Approval Workflow) ---
@app.get("/api/changes")
def api_list_changes(_: Dict[str, Any] = Depends(require_auth)):
    return {"items": db.list_change_requests()}


@app.post("/api/changes")
def api_create_change(req: ChangeReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    req.target = req.target.strip()
    targets = _authorized_targets(user, req.target)
    snaps = db.list_snapshots(1)
    current_state = db.export_config_state()
    if snaps:
        last_snap = db.get_snapshot(snaps[0]["id"])
        diff_summary = db.diff_states(last_snap["data"], current_state) if last_snap else {}
    else:
        diff_summary = {"added": db.list_policies(), "removed": [], "modified": [], "zones_changed": [], "envs_changed": [], "default_policy_changed": None}
    # Freeze the exact submitted config state as a snapshot to prevent TOCTOU drift before apply
    snap_id = db.create_snapshot(f"变更单提交快照：{req.title}", user["username"], summary=f"目标: {req.target}", targets=targets)
    cid = db.create_change_request(req.title, req.description, req.target, user["username"], diff_summary, snapshot_id=snap_id)
    db.add_audit_log(user["username"], user["role"], "submit_change", "change", str(cid), f"提交变更申请：{req.title}（绑定快照 #{snap_id}）")
    return {"id": cid, "snapshot_id": snap_id}


@app.post("/api/changes/{cr_id}/approve")
def api_approve_change(cr_id: int, req: ReviewReq, user: Dict[str, Any] = Depends(require_roles("admin"))):
    cr = db.get_change_request(cr_id)
    if not cr or cr["status"] != "pending":
        raise HTTPException(status_code=400, detail="变更单不存在或状态不可审批")
    _authorized_targets(user, cr["target"])
    if db.get_all_settings().get("forbid_self_approve", "false").lower() == "true" and cr["created_by"] == user["username"]:
        raise HTTPException(status_code=403, detail="已开启「禁止自提自批」，请由另一位管理员复核审批")
    db.update_change_status(cr_id, "approved", user["username"], req.review_note)
    db.add_audit_log(user["username"], user["role"], "approve_change", "change", str(cr_id), f"审批通过变更单 #{cr_id}: {cr['title']}")
    return {"ok": True}


@app.post("/api/changes/{cr_id}/reject")
def api_reject_change(cr_id: int, req: ReviewReq, user: Dict[str, Any] = Depends(require_roles("admin"))):
    cr = db.get_change_request(cr_id)
    if not cr or cr["status"] != "pending":
        raise HTTPException(status_code=400, detail="变更单不存在或状态不可驳回")
    db.update_change_status(cr_id, "rejected", user["username"], req.review_note)
    db.add_audit_log(user["username"], user["role"], "reject_change", "change", str(cr_id), f"驳回变更单 #{cr_id}: {req.review_note}")
    return {"ok": True}


@app.post("/api/changes/{cr_id}/apply")
def api_apply_change(cr_id: int, user: Dict[str, Any] = Depends(require_roles("admin"))):
    cr = db.get_change_request(cr_id)
    if not cr or cr["status"] != "approved":
        raise HTTPException(status_code=400, detail="请先审批通过后再下发执行")
    targets = _authorized_targets(user, cr["target"])
    author = db.get_user_by_username(cr["created_by"])
    if not author or not author["enabled"] or author["role"] not in ("admin", "operator"):
        raise HTTPException(status_code=403, detail="提交人已无下发权限，请重新提交变更单")
    if _authorized_targets(author, cr["target"]) != targets:
        raise HTTPException(status_code=409, detail="目标主机已变化，请重新提交变更单")
    snap_id = cr.get("snapshot_id")
    if snap_id:
        snap = db.get_snapshot(int(snap_id))
        if snap:
            if snap["data"].get("targets", targets) != targets:
                raise HTTPException(status_code=409, detail="目标主机或连接信息已变化，请重新提交变更单")
            approved_fp = db.config_state_fingerprint(snap["data"])
            current_fp = db.config_state_fingerprint(db.export_config_state())
            if approved_fp != current_fp:
                raise HTTPException(
                    status_code=409,
                    detail=f"当前配置草稿已相对变更单提交时（快照 #{snap_id}）发生修改！为保证审批一致性，请先回滚至快照 #{snap_id}，或重新提交变更单。",
                )
    db.create_snapshot(f"变更 #{cr_id} 下发快照：{cr['title']}", user["username"])
    tid = runner.start_task("apply", target=cr["target"], triggered_by=f"change:{cr_id}", expected_targets=targets)
    db.update_change_status(cr_id, "applied", applied_task_id=tid)
    db.add_audit_log(user["username"], user["role"], "apply_change", "change", str(cr_id), f"执行已审批变更 #{cr_id}，任务 #{tid}")
    return {"task_id": tid}


# --- External Zones ---
@app.get("/api/zones")
def api_list_zones(_: Dict[str, Any] = Depends(require_auth)):
    return {"items": db.list_zones()}


@app.post("/api/zones")
def api_upsert_zone(req: ZoneReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    zname = req.name.strip()
    is_mgmt = zname == "mgmt_net"
    clean_cidrs = _validate_cidrs(
        req.cidrs,
        forbid_all_zero=is_mgmt,
        require_non_empty=is_mgmt,
        label=f"地址簿 {zname}",
    )
    db.upsert_zone(zname, req.label, clean_cidrs, req.description)
    db.add_audit_log(user["username"], user["role"], "upsert_zone", "zone", zname, f"保存外部地址簿 {zname}", after_obj=req.model_dump())
    return {"ok": True}


@app.delete("/api/zones/{name}")
def api_delete_zone(name: str, user: Dict[str, Any] = Depends(require_roles("admin"))):
    if name == "mgmt_net":
        raise HTTPException(status_code=400, detail="mgmt_net 为必选管理网段，不可删除")
    db.delete_zone(name)
    db.add_audit_log(user["username"], user["role"], "delete_zone", "zone", name, f"删除外部地址簿 {name}")
    return {"ok": True}


@app.get("/api/my-ip")
def api_my_ip(request: Request, _: Dict[str, Any] = Depends(require_auth)):
    xff = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    client_ip = xff or (request.client.host if request.client else "")
    if client_ip and client_ip not in ("127.0.0.1", "::1", "localhost"):
        return {"ip": client_ip}
    return {"ip": client_ip or ""}


# --- Tasks & Block IP ---
@app.post("/api/tasks/run")
def api_run_task(req: RunTaskReq, user: Dict[str, Any] = Depends(require_auth)):
    if req.action in ("apply", "reconcile", "block_ip", "discover", "check", "audit", "probe_topo", "diagnose") and user["role"] not in ("admin", "operator"):
        raise HTTPException(status_code=403, detail="当前角色无权执行下发、探测或封禁操作")
    if req.action == "remove" and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="仅管理员可执行一键撤回防火墙规则表操作")
    req.target = req.target.strip()
    if req.action == "diagnose" and (req.target == "all" or req.target.startswith("env:") or "," in req.target):
        raise HTTPException(status_code=400, detail="只读诊断每次请选择一台主机")
    targets = _authorized_targets(user, req.target)
    if req.action == "diagnose":
        endpoint = targets[req.target]
        if ((req.host_id is not None and req.host_id != endpoint["id"]) or
                (req.endpoint_version is not None and req.endpoint_version != endpoint["endpoint_version"])):
            raise HTTPException(status_code=409, detail="所选主机已变化，请刷新并确认目标后重试")
    # Production approval gate (admin can directly apply/reconcile without approval)
    settings = db.get_all_settings()
    if (
        user["role"] != "admin"
        and req.action in ("apply", "reconcile")
        and settings.get("require_approval_prod", "false").lower() == "true"
    ):
        hits_prod = (
            req.target == "all"
            or req.target == "env:prod"
            or any(h["env_code"] == "prod" for h in targets.values())
        )
        if hits_prod:
            raise HTTPException(
                status_code=403,
                detail="已开启「生产环境强制审批」，普通运维人员请到「变更审批与快照」提交变更单，审批通过后再由管理员下发（管理员可直接下发）。",
            )
    try:
        if req.action == "apply":
            db.create_snapshot(f"下发前自动快照（{req.target}）", user["username"])
        tid = runner.start_task(req.action, target=req.target, params=req.params, triggered_by=user["username"],
                                expected_targets=targets, allowed_envs=user.get("allowed_envs") or [])
        db.add_audit_log(user["username"], user["role"], f"run_{req.action}", "task", str(tid), f"触发任务 {req.action} 目标 {req.target}")
        return {"task_id": tid}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# --- Discovered Links (Auto-Probe) ---
@app.get("/api/discovered-links")
def api_list_discovered_links(_: Dict[str, Any] = Depends(require_auth)):
    return {"items": db.list_discovered_links()}


@app.post("/api/discovered-links/promote")
def api_promote_discovered_links(req: PromoteLinksReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    count = db.promote_discovered_links(req.link_ids)
    db.add_audit_log(user["username"], user["role"], "promote_links", "policy", "batch", f"将 {len(req.link_ids)} 条自探测连接转为 {count} 条放行策略")
    return {"created_policies": count}


@app.post("/api/discovered-links/clear")
def api_clear_discovered_links(user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    db.clear_discovered_links()
    db.add_audit_log(user["username"], user["role"], "clear_links", "discovered_links", "all", "清空自探测记录")
    return {"ok": True}


def _verification_plan(req: VerificationReq, user):
    if any(not 1 <= port <= 65535 for port in req.ports):
        raise HTTPException(400, "端口必须在 1–65535 之间")
    options = req.model_dump(exclude={"plan_id"}, exclude_none=True)
    if req.mode == "environment":
        for code in (req.src_env, req.dst_env):
            if code:
                _assert_env_allowed(user, code)
    elif req.src_env or req.dst_env or req.both:
        raise HTTPException(400, "只有环境验证可指定来源和目标环境")
    if req.mode != "policy" and req.policy_id is not None:
        raise HTTPException(400, "只有单策略验证可指定策略")
    try:
        return verification.build(options, user.get("allowed_envs") or [])
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


@app.post("/api/verification/preview")
def api_verification_preview(req: VerificationReq, user: Dict[str, Any] = Depends(require_auth)):
    return _verification_plan(req, user)["preview"]


@app.post("/api/verification/run")
def api_verification_run(req: VerificationRunReq, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    plan = _verification_plan(req, user)
    if req.plan_id != plan["preview"]["plan_id"]:
        raise HTTPException(409, "验证范围、主机或策略已变化，请重新预览")
    if not plan["rows"]:
        raise HTTPException(400, "没有可以验证的主机对和端口")
    try:
        task_id = runner.start_verification(plan, user)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    db.add_audit_log(user["username"], user["role"], "run_verify", "task", str(task_id),
                     f"{verification.MODES[req.mode]}，共 {len(plan['rows'])} 项")
    return {"task_id": task_id}


def _task_in_scope(task: Dict[str, Any], user: Dict[str, Any]) -> bool:
    # Bind access to the environment recorded by the server, even after a host moves.
    if task["action"] == "verify":
        codes = task["params"].get("env_codes")
        scope = user.get("allowed_envs") or []
        return bool(codes) and ("*" in scope or set(codes).issubset(scope))
    return task["action"] != "diagnose" or _env_allowed(user, task["params"].get("env_code", ""))


@app.get("/api/tasks")
def api_list_tasks(limit: int = 50, user: Dict[str, Any] = Depends(require_auth)):
    return {"items": [t for t in db.list_tasks(limit=min(limit, 200)) if _task_in_scope(t, user)]}


@app.get("/api/tasks/{task_id}")
def api_get_task(task_id: int, user: Dict[str, Any] = Depends(require_auth)):
    t = db.get_task(task_id)
    if not t or not _task_in_scope(t, user):
        raise HTTPException(status_code=404, detail="任务不存在")
    return t


@app.get("/api/tasks/{task_id}/report")
def api_diagnosis_report(task_id: int, user: Dict[str, Any] = Depends(require_auth),
                         format: Literal["json", "csv"] = "json"):
    task = api_get_task(task_id, user)
    verify = task["action"] == "verify"
    report = db.verification_json(task_id) if verify else db.diagnosis_json(task_id)
    if not report:
        raise HTTPException(status_code=404, detail="该任务没有可用的报告")
    if format == "csv":
        if not verify:
            raise HTTPException(400, "诊断报告仅提供 JSON 格式")
        report = verification.as_csv(json.loads(report))
    filename = (f"fw-verification-{task_id}.{format}" if verify
                else f"fw-diagnose-{task['params']['mode']}-{task_id}.json")
    return Response(content=report, media_type="text/csv" if format == "csv" else "application/json",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"',
                             "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"})


@app.post("/api/tasks/{task_id}/stop")
def api_stop_task(task_id: int, user: Dict[str, Any] = Depends(require_roles("admin", "operator"))):
    t = api_get_task(task_id, user)
    ok = runner.stop_task(task_id)
    db.add_audit_log(user["username"], user["role"], "stop_task", "task", str(task_id), f"手动停止任务 #{task_id} ({t['action']} {t['target']})")
    return {"ok": ok}


@app.get("/api/block-history")
def api_block_history(_: Dict[str, Any] = Depends(require_auth)):
    return {"items": db.list_block_history()}


# --- Users (RBAC) & Audit Logs ---
@app.get("/api/users")
def api_list_users(_: Dict[str, Any] = Depends(require_roles("admin", "auditor"))):
    return {"items": db.list_users()}


@app.post("/api/users")
def api_create_user(req: UserCreateReq, user: Dict[str, Any] = Depends(require_roles("admin"))):
    if req.role not in ("admin", "operator", "viewer", "auditor"):
        raise HTTPException(status_code=400, detail="非法角色")
    try:
        uid = db.create_user(req.username, req.display_name, req.password, req.role, req.allowed_envs)
        db.add_audit_log(user["username"], user["role"], "create_user", "user", str(uid), f"创建用户 {req.username} (角色: {req.role})")
        return {"id": uid}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"创建失败: {exc}")


@app.put("/api/users/{user_id}")
def api_update_user(user_id: int, req: UserUpdateReq, user: Dict[str, Any] = Depends(require_roles("admin"))):
    if req.role not in ("admin", "operator", "viewer", "auditor"):
        raise HTTPException(status_code=400, detail="非法角色")
    all_users = db.list_users()
    target_u = next((x for x in all_users if x["id"] == user_id), None)
    if not target_u:
        raise HTTPException(status_code=404, detail="用户不存在")
    other_active_admins = [x for x in all_users if x["id"] != user_id and x["role"] == "admin" and x["enabled"]]
    if target_u["role"] == "admin" and (req.role != "admin" or not req.enabled) and not other_active_admins:
        raise HTTPException(status_code=400, detail="不能降权或禁用最后一个启用的管理员账号")
    db.update_user(user_id, req.display_name, req.role, req.allowed_envs, req.enabled, req.password)
    db.add_audit_log(user["username"], user["role"], "update_user", "user", str(user_id), f"更新用户 #{user_id} 角色={req.role} 启用={req.enabled}")
    return {"ok": True}


@app.delete("/api/users/{user_id}")
def api_delete_user(user_id: int, user: Dict[str, Any] = Depends(require_roles("admin"))):
    all_users = db.list_users()
    target_u = next((x for x in all_users if x["id"] == user_id), None)
    if not target_u:
        raise HTTPException(status_code=404, detail="用户不存在")
    other_active_admins = [x for x in all_users if x["id"] != user_id and x["role"] == "admin" and x["enabled"]]
    if target_u["role"] == "admin" and not other_active_admins:
        raise HTTPException(status_code=400, detail="不能删除最后一个启用的管理员账号")
    db.delete_user(user_id)
    db.add_audit_log(user["username"], user["role"], "delete_user", "user", str(user_id), f"删除用户 #{user_id}")
    return {"ok": True}


@app.get("/api/audit-logs")
def api_audit_logs(limit: int = 100, _: Dict[str, Any] = Depends(require_roles("admin", "auditor"))):
    return {"items": db.list_audit_logs(limit=min(limit, 300))}


# --- Settings ---
@app.get("/api/settings")
def api_get_settings(_: Dict[str, Any] = Depends(require_auth)):
    return db.get_all_settings()


@app.put("/api/settings")
def api_update_settings(req: SettingsReq, user: Dict[str, Any] = Depends(require_roles("admin"))):
    updates: Dict[str, str] = {}
    if req.fw_ssh_port is not None: updates["fw_ssh_port"] = str(req.fw_ssh_port)
    if req.fw_rollback_seconds is not None: updates["fw_rollback_seconds"] = str(req.fw_rollback_seconds)
    if req.fw_log_drops is not None: updates["fw_log_drops"] = "true" if req.fw_log_drops else "false"
    if req.fw_default_policy is not None:
        dp = req.fw_default_policy.strip().lower()
        if dp not in ("accept", "drop"):
            raise HTTPException(status_code=400, detail="兜底策略仅支持 accept 或 drop")
        updates["fw_default_policy"] = dp
    if req.fw_serial is not None:
        updates["fw_serial"] = str(max(1, min(10, int(req.fw_serial))))
    if req.schedule_enabled is not None: updates["schedule_enabled"] = "true" if req.schedule_enabled else "false"
    if req.schedule_hour is not None: updates["schedule_hour"] = str(req.schedule_hour)
    if req.schedule_minute is not None: updates["schedule_minute"] = str(req.schedule_minute)
    if req.alert_enabled is not None: updates["alert_enabled"] = "true" if req.alert_enabled else "false"
    if req.alert_webhook_url is not None:
        wurl = req.alert_webhook_url.strip()
        if wurl and not wurl.lower().startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="告警 Webhook URL 必须以 http:// 或 https:// 开头")
        updates["alert_webhook_url"] = wurl
    if req.require_approval_prod is not None: updates["require_approval_prod"] = "true" if req.require_approval_prod else "false"
    if req.forbid_self_approve is not None: updates["forbid_self_approve"] = "true" if req.forbid_self_approve else "false"
    if req.ssh_host_key_checking is not None: updates["ssh_host_key_checking"] = "true" if req.ssh_host_key_checking else "false"
    if req.audit_interval_enabled is not None: updates["audit_interval_enabled"] = "true" if req.audit_interval_enabled else "false"
    if req.audit_interval_minutes is not None: updates["audit_interval_minutes"] = str(max(5, req.audit_interval_minutes))
    if req.probe_ports is not None:
        import re
        cleaned = sorted({
            int(p) for p in re.split(r"[,，;\s]+", req.probe_ports)
            if p.strip().isdigit() and 1 <= int(p.strip()) <= 65535
        })
        if not cleaned:
            raise HTTPException(status_code=400, detail="探测端口列表不能为空，请填写 1–65535 的合法端口（逗号分隔）")
        updates["probe_ports"] = ",".join(map(str, cleaned))
    if req.probe_active_scan is not None:
        updates["probe_active_scan"] = "true" if req.probe_active_scan else "false"
    db.set_settings(updates)
    db.add_audit_log(user["username"], user["role"], "update_settings", "settings", "global", "更新系统/告警/定时设置", after_obj=updates)
    return {"ok": True}


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
def index():
    return FileResponse(str(STATIC_DIR / "index.html"))
