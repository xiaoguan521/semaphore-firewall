import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml
from jinja2 import Environment, StrictUndefined

import db
import troubleshoot
import verification

ANSIBLE_SRC_DIR = Path(os.environ.get("FW_ANSIBLE_DIR", "/app/ansible-firewall"))
_HOST_LOCKS_GUARD = threading.Lock()
_HOST_LOCKS: Dict[str, threading.Lock] = {}
_ACTIVE_PROCS: Dict[int, subprocess.Popen] = {}
_STOPPED_TASKS: Set[int] = set()
_PROCS_LOCK = threading.Lock()

WRITE_LOCKED_ACTIONS = {"apply", "reconcile", "remove"}

ACTION_PLAYBOOK = {
    "diagnose": "playbooks/diagnose.yml",
    "discover": "playbooks/discover.yml",
    "check": "playbooks/check.yml",
    "apply": "playbooks/apply.yml",
    "audit": "playbooks/audit.yml",
    "block_ip": "playbooks/block-ip.yml",
    "reconcile": "playbooks/apply.yml",
    "probe_topo": "playbooks/discover_connections.yml",
    "remove": "playbooks/remove.yml",
}


@contextmanager
def _acquire_host_locks(host_names: List[str]):
    """Acquire per-host locks in deterministic sorted order to prevent deadlocks."""
    names = sorted(set(host_names))
    acquired: List[threading.Lock] = []
    with _HOST_LOCKS_GUARD:
        locks = [_HOST_LOCKS.setdefault(n, threading.Lock()) for n in names]
    try:
        for lk in locks:
            lk.acquire()
            acquired.append(lk)
        yield
    finally:
        for lk in reversed(acquired):
            lk.release()


def cleanup_stale_workdirs():
    """Remove any leftover /tmp/fw-run-* temporary directories from crashed runs."""
    tmp_root = Path(tempfile.gettempdir())
    for p in tmp_root.glob("fw-run-*"):
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)


from engine import (  # noqa: F401
    _ip_in_cidrs,
    _match_hosts_fn,
    _parse_port_ranges,
    _port_in_specs,
    _ports_covered,
    _slug,
    _split_vals,
    _to_cidr,
    analyze_policies,
    compile_firewall_plan,
    compile_host_rules,
    compute_sync_status,
    trace_packet,
)


def send_webhook_alert(title: str, message: str) -> bool:
    settings = db.get_all_settings()
    url = (settings.get("alert_webhook_url") or "").strip()
    if not url or not url.lower().startswith(("http://", "https://")):
        return False
    payload = json.dumps({
        "msgtype": "text",
        "text": {"content": f"[防火墙控制台告警] {title}\n{message}"},
        "title": title,
        "message": message,
    }, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=6):
            return True
    except Exception:
        return False


def _resolve_target_host_names(target: str, hosts: List[Dict[str, Any]]) -> Set[str]:
    clean = (target or "all").strip()
    if clean == "all":
        return {h["name"] for h in hosts}
    if clean.startswith("env:"):
        ec = clean[4:].strip()
        return {h["name"] for h in hosts if h["env_code"] == ec}
    wanted = {x.strip() for x in clean.split(",") if x.strip()}
    return {h["name"] for h in hosts if h["name"] in wanted}


def _ssh_baseline(port):
    return {"name": "ssh-from-mgmt", "action": "allow", "proto": "tcp", "ports": [port], "sources": ["mgmt_net"]}


def render_nft_preview(host, hosts, envs):
    """Expand the same inventory, baseline and template as apply, without connecting or saving."""
    zones, rules, default, log_drops = compile_host_rules(
        envs, hosts, db.list_zones(), db.list_policies(), db.get_all_settings())
    selected = rules[host["name"]]
    all_rules = [_ssh_baseline(host["ssh_port"]), *selected]
    for rule in all_rules:
        ports = rule["ports"]
        if (rule["proto"] not in ("tcp", "udp", "any") or rule["action"] not in ("allow", "deny")
                or (rule["proto"] == "any" and ports)
                or not re.fullmatch(r"[A-Za-z0-9_.-]+", rule["name"])
                or any(not re.fullmatch(r"[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?", str(p)) for p in ports)
                or len(_parse_port_ranges(ports)) != len(ports)):
            raise ValueError("策略名称、协议或端口无效，请先核对访问策略")
        for zone in rule["sources"]:
            if zone == "any":
                continue
            if not zones.get(zone):
                raise ValueError("管理网段 mgmt_net 或策略来源为空，请先核对地址簿")
            for addr in zones[zone]:
                try:
                    if not re.fullmatch(r"[0-9a-fA-F:./]+", addr):
                        raise ValueError
                    net = ipaddress.ip_network(addr, strict=False)
                except ValueError:
                    raise ValueError("策略包含无效来源地址，请核对主机及地址簿") from None
                if zone == "mgmt_net" and net.prefixlen == 0:
                    raise ValueError("mgmt_net 禁止使用全网段")
    role = ANSIBLE_SRC_DIR / "roles" / "firewall"
    defaults = yaml.safe_load((role / "defaults/main.yml").read_text(encoding="utf-8"))
    if defaults["fw_table"] != "fw_managed":
        raise ValueError("规则表名称与控制台预期不符")
    # Match Ansible's template whitespace and its two regex tests. All data stays inert.
    jinja = Environment(trim_blocks=True, keep_trailing_newline=True, undefined=StrictUndefined)
    jinja.tests.update(search=lambda s, pattern: re.search(pattern, s), match=lambda s, pattern: re.match(pattern, s))
    template = jinja.from_string((role / "templates/fw_managed.nft.j2").read_text(encoding="utf-8"))
    content = template.render(fw_table=defaults["fw_table"], fw_zones=zones, fw_all_rules=all_rules,
                              fw_default_policy=default, fw_log_drops=log_drops)
    return {"content": content, "default_policy": default, "management": zones["mgmt_net"],
            "policies": [{"id": r["_policy_id"], "name": r["_policy_name"], "rule": r["name"]}
                         for r in selected if "_policy_id" in r]}


def _build_runtime_dir(
    target: str = "all", plan: Optional[Dict[str, Any]] = None,
    expected_targets: Optional[Dict[str, Any]] = None,
    *, diagnosis: bool = False, verifying: bool = False,
) -> Path:
    if plan is None:
        plan = compile_firewall_plan()
    hosts = db.list_hosts(include_secret=True)
    scoped_hosts = _resolve_target_host_names(target, hosts)
    # Limit the actual inventory as well as --limit. Group names and host names
    # can overlap in Ansible, and unselected hosts must never be reachable.
    hosts = [h for h in hosts if h["name"] in scoped_hosts]
    endpoints = {h["name"]: db.host_endpoint(h) for h in hosts}
    if not endpoints or (expected_targets is not None and endpoints != expected_targets):
        raise ValueError("目标主机清单或连接信息已变化，请刷新后重新执行")
    if any(plan["host_desired_meta"].get(name, {}).get("endpoint") != ep for name, ep in endpoints.items()):
        raise ValueError("编译期间目标主机发生变化，请刷新后重新执行")
    if diagnosis and (len(hosts) != 1 or hosts[0]["name"] != target):
        raise ValueError("诊断主机连接信息无效")
    if (diagnosis or verifying) and any(
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", h["name"])
            or not re.fullmatch(r"[A-Za-z0-9.:_-]+", h["ip"])
            or not re.fullmatch(r"[A-Za-z0-9_.@+-]+", h["ssh_user"]) for h in hosts):
        raise ValueError("主机连接信息无效")

    workdir = Path(tempfile.mkdtemp(prefix="fw-run-"))
    os.chmod(workdir, 0o700)

    shutil.copytree(ANSIBLE_SRC_DIR / "playbooks", workdir / "playbooks")
    shutil.copytree(ANSIBLE_SRC_DIR / "roles", workdir / "roles")

    inv_dir = workdir / "inventory"
    inv_dir.mkdir(parents=True, exist_ok=True)
    keys_dir = workdir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(keys_dir, 0o700)

    settings = db.get_all_settings()
    strict_hk = settings.get("ssh_host_key_checking", "false").lower() == "true"
    ssh_args = (
        "-o ControlMaster=auto -o ControlPersist=60s"
        if strict_hk
        else "-o ControlMaster=auto -o ControlPersist=60s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    )
    (workdir / "ansible.cfg").write_text(
        "[defaults]\n"
        "inventory = inventory/hosts.ini\n"
        "roles_path = roles\n"
        f"host_key_checking = {'True' if strict_hk else 'False'}\n"
        "retry_files_enabled = False\n"
        "stdout_callback = default\n"
        "force_color = False\n"
        "[ssh_connection]\n"
        "pipelining = True\n"
        f"ssh_args = {ssh_args}\n",
        encoding="utf-8",
    )

    global_ssh_port = plan["global_ssh_port"]

    gv_dir = workdir / "playbooks" / "group_vars"
    for f in gv_dir.glob("*.yml"):
        f.unlink()
    host_vars_dir = workdir / "playbooks" / "host_vars"
    for f in host_vars_dir.glob("*.yml"):
        f.unlink()

    host_lines: List[str] = ["[all_managed]"]
    env_groups: Dict[str, List[str]] = {}

    def _dump_host_vars(data: Dict[str, Any]) -> str:
        class _AnsibleUnsafe(str):
            pass

        class _SafeDumper(yaml.SafeDumper):
            pass

        _SafeDumper.add_representer(
            _AnsibleUnsafe,
            lambda dumper, val: dumper.represent_scalar("!unsafe", str(val)),
        )
        out = dict(data)
        for key in ("ansible_password", "ansible_become_password"):
            if key in out and isinstance(out[key], str) and ("{{" in out[key] or "{%" in out[key]):
                out[key] = _AnsibleUnsafe(out[key])
        return yaml.dump(out, Dumper=_SafeDumper, allow_unicode=True, sort_keys=False)

    for h in hosts:
        hname = h["name"]
        parts = [hname, f"ansible_host={h['ip']}", f"ansible_port={h['ssh_port']}", f"ansible_user={h['ssh_user']}"]
        if h["auth_type"] == "ssh_key" and h.get("secret"):
            key_file = keys_dir / f"{hname}.key"
            kc = h["secret"].replace("\r\n", "\n")
            if not kc.endswith("\n"):
                kc += "\n"
            key_file.write_text(kc, encoding="utf-8")
            os.chmod(key_file, 0o600)
            parts.append(f"ansible_ssh_private_key_file={key_file}")
        host_lines.append(" ".join(parts))
        env_groups.setdefault(f"env_{_slug(h['env_code'])}", []).append(hname)

        clean_rules = [
            {
                "name": r["name"],
                "action": r.get("action", "allow"),
                "proto": r["proto"],
                "ports": r["ports"],
                "sources": r["sources"],
            }
            for r in plan["per_host_rules"].get(hname, [])
        ]
        hv: Dict[str, Any] = {"fw_host_rules": clean_rules}
        if h["auth_type"] == "password" and h.get("secret"):
            hv["ansible_password"] = h["secret"]
            hv["ansible_become_password"] = h["secret"]
        if int(h["ssh_port"]) != global_ssh_port:
            hv["ansible_port"] = int(h["ssh_port"])
            hv["fw_ssh_port"] = int(h["ssh_port"])
        hv_file = host_vars_dir / f"{hname}.yml"
        hv_file.write_text(_dump_host_vars(hv), encoding="utf-8")
        os.chmod(hv_file, 0o600)

    ini_sections = ["\n".join(host_lines)]
    for gname, members in env_groups.items():
        ini_sections.append(f"[{gname}]\n" + "\n".join(members))
    (inv_dir / "hosts.ini").write_text("\n\n".join(ini_sections) + "\n", encoding="utf-8")

    all_vars = {
        "fw_zones": plan["fw_zones"],
        "fw_ssh_port": global_ssh_port,
        "fw_rollback_seconds": int(settings.get("fw_rollback_seconds", "180")),
        "fw_log_drops": plan["log_drops"],
        "fw_default_policy": plan["default_policy"],
        "fw_baseline_rules": [_ssh_baseline("{{ fw_ssh_port | default(22) }}")],
    }
    (gv_dir / "all.yml").write_text(yaml.safe_dump(all_vars, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return workdir


def _extract_discover_summary(output: str):
    for h in db.list_hosts():
        hname = h["name"]
        m = re.search(rf'"{re.escape(hname)}\s+([^"]+)"', output)
        if m:
            info = m.group(1)
            nft_m = re.search(r'"nft:\s*([^"]+)"', output[m.end():m.end() + 500])
            if nft_m:
                info += f" | {nft_m.group(1)}"
            db.update_host_connectivity(hname, True, info[:220])
        elif f"fatal: [{hname}]: UNREACHABLE" in output:
            db.update_host_connectivity(hname, False)


def _extract_structured_payloads(output: str, b64_tag: str, legacy_tag: str) -> List[Dict[str, Any]]:
    """Extract JSON payloads emitted by playbooks, preferring Base64-encoded tags to avoid regex truncation."""
    items: List[Dict[str, Any]] = []
    for m in re.finditer(rf'{re.escape(b64_tag)}:([A-Za-z0-9+/=]+)', output):
        try:
            decoded = base64.b64decode(m.group(1)).decode("utf-8")
            items.append(json.loads(decoded))
        except Exception:
            continue
    if items:
        return items
    # Legacy plain JSON fallback
    for m in re.finditer(rf'{re.escape(legacy_tag)}:(\{{.*?\}})(?:\\n|"|\r?\n)', output):
        raw_json = m.group(1).replace('\\"', '"')
        try:
            items.append(json.loads(raw_json))
        except Exception:
            continue
    return items


def _extract_audit_data(output: str):
    hits_by_host: Dict[str, Dict[int, int]] = {}
    drops: List[Dict[str, Any]] = []
    drift_alerts: List[str] = []
    host_map = {h["name"]: h for h in db.list_hosts(include_secret=False)}

    payloads = _extract_structured_payloads(output, "__FW_AUDIT_B64__", "__FW_AUDIT__")
    for data in payloads:
        hname = data.get("host", "")
        if not hname:
            continue
        table_lines = "\n".join(data.get("table_lines", []))
        fw_svcs = data.get("fw_services", [])
        table_rc = data.get("table_rc", 1)

        # 1. Per-host counter hit counts
        host_hits: Dict[int, int] = {}
        for cm in re.finditer(r'counter\s+packets\s+(\d+)\s+bytes\s+\d+\s+(?:accept|drop)\s+comment\s+"p(\d+)-', table_lines):
            pkts, pid = int(cm.group(1)), int(cm.group(2))
            host_hits[pid] = host_hits.get(pid, 0) + pkts
        if table_rc == 0:
            hits_by_host[hname] = host_hits

        # 2. Parse DROP kernel logs (with SHA256 fingerprint for deduplication)
        for line in data.get("drop_logs", []):
            src_m = re.search(r'\bSRC=([^\s]+)', line)
            dst_m = re.search(r'\bDST=([^\s]+)', line)
            dpt_m = re.search(r'\bDPT=(\d+)', line)
            pro_m = re.search(r'\bPROTO=([^\s]+)', line)
            if src_m:
                lhash = hashlib.sha256(f"{hname}|{line.strip()}".encode("utf-8")).hexdigest()
                drops.append({
                    "host_name": hname,
                    "src_ip": src_m.group(1),
                    "dst_ip": dst_m.group(1) if dst_m else "",
                    "dst_port": int(dpt_m.group(1)) if dpt_m else 0,
                    "proto": (pro_m.group(1) if pro_m else "tcp").lower(),
                    "reason": "default_drop",
                    "log_hash": lhash,
                })

        # 3. Conflict / true cfg_sha drift health update
        expected_sha = (host_map.get(hname) or {}).get("applied_cfg_sha", "")
        actual_sha = (data.get("cfg_sha") or "").strip()
        active_other = [s for i, s in enumerate(("firewalld", "ufw")) if i < len(fw_svcs) and fw_svcs[i].strip() == "active"]
        chains = set(re.findall(r"(?m)^[ \t]*chain\s+(\w+)\s*\{", table_lines))
        missing = [name for name in ("input", "forward") if name not in chains]
        if active_other:
            detail = f"检测到 {'/'.join(active_other)} 正在运行，可能与 fw_managed 产生双重拦截冲突"
            db.update_host_health(hname, "drift", detail)
            drift_alerts.append(f"{hname}: {detail}")
        elif table_rc != 0:
            if expected_sha:
                detail = "无法读取已下发的 inet fw_managed 表，请核对 nft、权限及表是否被外部删除"
                db.update_host_health(hname, "drift", detail)
                drift_alerts.append(f"{hname}: {detail}")
            else:
                db.update_host_health(hname, "unknown", "未读到 inet fw_managed 表，请核对下发记录、nft 及权限")
        elif missing:
            detail = f"fw_managed 表缺少 {'、'.join(missing)} 链，规则可能被手工清空或损坏"
            db.update_host_health(hname, "drift", detail)
            drift_alerts.append(f"{hname}: {detail}")
        elif expected_sha and actual_sha != expected_sha:
            if not actual_sha:
                detail = "未取得 /etc/nftables.d/fw_managed.nft 的哈希，请核对文件是否存在、权限及 sha256sum"
            else:
                detail = f"配置文件哈希与上次下发不一致（期望 {expected_sha[:8]} / 实际 {actual_sha[:8]}），可能被手工修改"
            db.update_host_health(hname, "drift", detail)
            drift_alerts.append(f"{hname}: {detail}")
        else:
            db.update_host_health(hname, "online", "")

    if hits_by_host:
        db.update_policy_host_hits(hits_by_host)
    else:
        # Fallback regex counter parsing if debug output escaped differently
        fallback_hits: Dict[int, int] = {}
        for cm in re.finditer(r'counter\s+packets\s+(\d+)\s+bytes\s+\d+\s+(?:accept|drop)\s+comment\s+"p(\d+)-', output):
            pkts, pid = int(cm.group(1)), int(cm.group(2))
            fallback_hits[pid] = fallback_hits.get(pid, 0) + pkts
        if fallback_hits:
            db.update_policy_hits(fallback_hits)

    if drops:
        db.add_drop_logs(drops)
    if drift_alerts and db.get_all_settings().get("alert_enabled") == "true":
        send_webhook_alert("审计发现防火墙冲突/漂移", "\n".join(drift_alerts[:10]))


def _extract_probe_data(output: str):
    links: List[Dict[str, Any]] = []
    for data in _extract_structured_payloads(output, "__FW_PROBE_B64__", "__FW_PROBE__"):
        src = data.get("host", "")
        if not src:
            continue
        for item in data.get("active_peers", []):
            links.append({
                "src_host": src, "dst_host": item["dst"],
                "proto": item.get("proto", "tcp"), "port": int(item["port"]),
                "source": "active_conn",
            })
        for item in data.get("reachable_peers", []):
            links.append({
                "src_host": src, "dst_host": item["dst"],
                "proto": item.get("proto", "tcp"), "port": int(item["port"]),
                "source": "tcp_probe",
            })
        lports = data.get("listening", [])
        if lports:
            db.update_host_connectivity(src, True, f"监听端口: {', '.join(map(str, lports[:12]))}")
    if links:
        db.save_discovered_links(links)
    return len(links)


def stop_task(task_id: int) -> bool:
    """Terminate a running ansible-playbook task (and its child SSH process group)."""
    with _PROCS_LOCK:
        _STOPPED_TASKS.add(task_id)
        proc = _ACTIVE_PROCS.get(task_id)
    if proc and proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
        db.append_task_output(task_id, "\n>>> 已收到停止指令，正在终止当前任务进程组...\n")
        return True
    # Task might still be queued or already finished
    t = db.get_task(task_id)
    if t and t["status"] == "running":
        db.append_task_output(task_id, "\n>>> 已收到停止指令，任务已取消。\n")
        db.finish_task(task_id, "failed", "手动停止")
        return True
    return False


def _extract_applied_sha(
    output: str, plan: Optional[Dict[str, Any]] = None, task_id: Optional[int] = None,
    *, loads: Optional[Dict[str, str]] = None, stale: Optional[List[str]] = None,
) -> List[str]:
    applied_hosts: List[str] = []
    meta_map = (plan or {}).get("host_desired_meta") or {}
    pattern = (
        r'__FW_APPLIED__:([A-Za-z0-9._-]+):([0-9a-fA-F]{64})'
        r'(?::CONFLICT=([A-Za-z0-9_,/-]+))?(?::LOAD=(created|reloaded|skipped))?'
    )
    for m in re.finditer(pattern, output):
        hname, sha, conflict_svcs, load = m.groups()
        meta = meta_map.get(hname, {})
        detail = ""
        if conflict_svcs:
            svcs_lbl = "/".join(s.strip() for s in conflict_svcs.split(",") if s.strip())
            detail = f"检测到 {svcs_lbl} 正在运行，可能与 fw_managed 产生双重拦截冲突"
        if (plan is not None and not meta.get("endpoint")) or not db.update_host_applied_state(
            hname, sha, plan_sha=meta.get("desired_plan_sha", ""),
            applied_policies=meta.get("applied_snapshot") or {}, task_id=task_id,
            expected_endpoint=meta.get("endpoint"), drift_detail=detail, table_created=load == "created",
            verification_plan=meta.get("verification_plan"),
        ):
            if stale is not None:
                stale.append(hname)
            continue
        if loads is not None:
            loads[hname] = load or "unknown"
        if hname not in applied_hosts:
            applied_hosts.append(hname)
    return applied_hosts


def _extract_removed_hosts(
    output: str, plan: Optional[Dict[str, Any]] = None, task_id: Optional[int] = None,
    *, stale: Optional[List[str]] = None,
) -> List[str]:
    removed_hosts: List[str] = []
    meta_map = (plan or {}).get("host_desired_meta") or {}
    for m in re.finditer(r'__FW_REMOVED__:([A-Za-z0-9._-]+)', output):
        hname = m.group(1)
        endpoint = meta_map.get(hname, {}).get("endpoint")
        if (plan is not None and not endpoint) or not db.update_host_applied_state(
            hname, "", clear=True, task_id=task_id, expected_endpoint=endpoint,
        ):
            if stale is not None:
                stale.append(hname)
            continue
        if hname not in removed_hosts:
            removed_hosts.append(hname)
    return removed_hosts


def _log_block_outcomes(task_id: int, loads: Dict[str, str], blocks: Dict[str, Dict[str, int]]):
    now = time.time()
    messages = {
        "created": "原表不存在，已新建规则表，请核对并按需重新封禁",
        "reloaded": "已重载原表，临时集合按原超时时间保留",
        "skipped": "规则未重载，临时集合保持不变",
        "unknown": "未收到重载状态，请核对主机实际封禁集合",
    }
    lines = []
    for name, load in loads.items():
        ips = [ip for ip, expires in blocks.get(name, {}).items() if expires > now]
        if ips:
            preview = ", ".join(ips[:8]) + (" 等" if len(ips) > 8 else "")
            lines.append(f">>> {name} 下发前的临时应急封 IP ({preview})：{messages[load]}。")
    if lines:
        db.append_task_output(task_id, "\n".join(lines) + "\n")


def start_task(
    action: str, target: str = "all", params: Optional[Dict[str, Any]] = None, triggered_by: str = "manual",
    *, expected_targets: Optional[Dict[str, Any]] = None, allowed_envs: Optional[List[str]] = None,
) -> int:
    if action not in ACTION_PLAYBOOK:
        raise ValueError(f"Unsupported action: {action}")
    params = params or {}

    if action == "block_ip":
        bip = str(params.get("block_ip", "")).strip()
        zones = {z["name"]: z for z in db.list_zones()}
        mgmt_cidrs = (zones.get("mgmt_net") or {}).get("cidrs", [])
        if bip and _ip_in_cidrs(bip, mgmt_cidrs):
            raise ValueError(f"禁止封禁管理入口网段 (mgmt_net) 内的 IP（{bip}），避免锁死 SSH！")

    stored_params = params
    if action == "diagnose":
        if (not expected_targets or list(expected_targets) != [target] or target == "all"
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", target)):
            raise ValueError("须指定一台已授权的诊断主机")
        args = troubleshoot.diagnostic_args(params)
        # Filters may include private IPs and container names. Keep them out of task history.
        stored_params = {"mode": args[0], "env_code": expected_targets[target]["env_code"]}

    task_id = db.create_task(action, target, stored_params, triggered_by=triggered_by)

    if action == "block_ip":
        db.add_block_history(
            ip=str(params.get("block_ip", "")),
            hours=int(params.get("block_hours", 24)),
            target=target,
            reason=str(params.get("reason", "")),
            task_id=task_id,
        )

    threading.Thread(
        target=_execute_task, args=(task_id, action, target, params, expected_targets, allowed_envs), daemon=True,
    ).start()
    return task_id


def _summarize_task_output(action: str, output: str, rc: int, found_links: int = 0) -> str:
    if rc == 0:
        if action == "probe_topo":
            return f"探测完成，发现 {found_links} 条互通连接"
        ok_m = re.findall(r'ok=(\d+)\s+changed=(\d+)', output)
        if ok_m:
            return f"执行成功 (ok={ok_m[-1][0]}, changed={ok_m[-1][1]})"
        return "执行成功"
    # Extract clear failure reasons for task table
    to_m = re.search(r'connect to host ([^\s]+) port (\d+): Connection timed out', output)
    if to_m:
        return f"SSH 超时: {to_m.group(1)}:{to_m.group(2)}"
    ref_m = re.search(r'connect to host ([^\s]+) port (\d+): Connection refused', output)
    if ref_m:
        return f"SSH 端口拒连: {ref_m.group(1)}:{ref_m.group(2)}"
    if "Permission denied" in output or "Invalid/incorrect password" in output:
        return "SSH 认证失败（用户名/密码或私钥错误）"
    if "Host key verification failed" in output:
        return "SSH 主机指纹校验失败"
    if "No such file or directory" in output:
        return "缺少剧本文件或路径不存在"
    if "unreachable=1" in output or "UNREACHABLE!" in output:
        return "目标主机 SSH 不可达"
    err_m = re.search(r'"msg":\s*"([^"]{1,120})', output)
    if err_m:
        return err_m.group(1)
    return f"执行失败 (exit {rc})"


def _append_limit_args(cmd: List[str], target: str, workdir: Path) -> None:
    if not target or target == "all":
        return
    if target.startswith("env:"):
        cmd.extend(["--limit", f"env_{_slug(target[4:])}"])
        return
    # Use Ansible @file pattern for long host lists to avoid OS argv length limits
    if "," in target and (len(target) > 120 or target.count(",") >= 8):
        hosts = [x.strip() for x in target.split(",") if x.strip()]
        if hosts:
            limit_file = workdir / "limit_hosts.txt"
            limit_file.write_text("\n".join(hosts) + "\n", encoding="utf-8")
            os.chmod(limit_file, 0o600)
            cmd.extend(["--limit", f"@{limit_file}"])
            return
    cmd.extend(["--limit", target])


def _run_diagnosis(task_id: int, workdir: Path, cmd: List[str], env: Dict[str, str],
                   params: Dict[str, Any], endpoint: Dict[str, Any]):
    """Keep the raw Ansible stream and private filters out of logs and alerts."""
    args = troubleshoot.diagnostic_args(params)
    (workdir / "playbooks" / "diagnose.py").write_bytes(troubleshoot.read_asset("scripts/diagnose.py"))
    options = workdir / "diagnose.json"
    options.write_text(json.dumps({"fw_diagnose_args": args}), encoding="utf-8")
    options.chmod(0o600)
    cmd.extend(["-e", "@diagnose.json"])
    env["ANSIBLE_NOCOLOR"] = "1"
    db.append_task_output(task_id, "正在通过 Ansible 执行内置只读采集，结果将单独保存。\n")
    with _PROCS_LOCK:
        if task_id in _STOPPED_TASKS:
            _STOPPED_TASKS.discard(task_id)
            return
        proc = subprocess.Popen(cmd, cwd=str(workdir), env=env, start_new_session=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        _ACTIVE_PROCS[task_id] = proc
    try:
        output, _ = proc.communicate(timeout=100)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.communicate()
        db.finish_task(task_id, "failed", "诊断超时，请检查 SSH 或改用现场命令")
        return

    with _PROCS_LOCK:
        _ACTIVE_PROCS.pop(task_id, None)
        stopped = task_id in _STOPPED_TASKS
        _STOPPED_TASKS.discard(task_id)
    if stopped:
        db.finish_task(task_id, "failed", "手动停止")
        return
    if proc.returncode:
        if "UNREACHABLE!" in output or "unreachable=1" in output:
            reason = "SSH 无法连接，请核对管理通道和认证"
        else:
            reason = "采集失败，请检查 SSH、提权权限和目标机 Python 3.6+"
        db.finish_task(task_id, "failed", reason + "，也可复制现场命令")
        return
    try:
        report = troubleshoot.parse_report(output, args[0])
    except (ValueError, RecursionError):
        db.finish_task(task_id, "failed", "未收到有效的诊断报告，请核对运行环境或改用现场命令")
        return
    # Share enough context for troubleshooting without exporting host or container identifiers.
    report["filters"] = {key: params[key] for key in ("proto", "port", "minutes") if key in params}
    for key in ("src", "dst", "container"):
        if key in params:
            report["filters"][key + "_filtered"] = True
    if not db.finish_diagnosis(task_id, endpoint, report):
        task = db.get_task(task_id)
        if task and task["status"] == "running":
            db.finish_task(task_id, "failed", "目标主机身份已变化，已丢弃旧报告，请刷新后重试")


def _execute_task(
    task_id: int, action: str, target: str, params: Dict[str, Any],
    expected_targets: Optional[Dict[str, Any]] = None, allowed_envs: Optional[List[str]] = None,
):
    workdir: Optional[Path] = None
    full_output: List[str] = []
    try:
        all_hosts = db.list_hosts(include_secret=False)
        if not all_hosts:
            db.append_task_output(task_id, "[错误] 尚未添加任何服务器。\n")
            db.finish_task(task_id, "failed", "尚未添加任何服务器")
            return

        # Only serialize overlapping hosts for heavy write actions (apply/reconcile/remove).
        # Read-only tasks and emergency block_ip can run without waiting behind a long full apply.
        if expected_targets is None:
            names = _resolve_target_host_names(target, all_hosts)
            expected_targets = {h["name"]: db.host_endpoint(h) for h in all_hosts if h["name"] in names}
        lock_hosts = list(expected_targets) if action in WRITE_LOCKED_ACTIONS else []

        with _acquire_host_locks(lock_hosts):
            with _PROCS_LOCK:
                if task_id in _STOPPED_TASKS:
                    _STOPPED_TASKS.discard(task_id)
                    db.append_task_output(task_id, "\n>>> 任务在启动前已被手动取消。\n")
                    db.finish_task(task_id, "failed", "手动停止")
                    return

            # Refresh host state under lock so drift detection sees latest health status
            latest_hosts = db.list_hosts(include_secret=False)
            target_hosts = [h for h in latest_hosts if h["name"] in expected_targets]
            drifted_targets = [
                h["name"] for h in target_hosts if h.get("health_status") == "drift"
            ]
            pre_apply_blocks = (
                db.get_block_expirations_by_host(target_hosts)
                if action in ("apply", "reconcile")
                else {}
            )

            plan = compile_firewall_plan()
            workdir = _build_runtime_dir(target=target, plan=plan, expected_targets=expected_targets,
                                         diagnosis=action == "diagnose")
            cmd = ["ansible-playbook", ACTION_PLAYBOOK[action]]
            if action in ("probe_topo", "discover", "check", "audit", "block_ip"):
                cmd.extend(["-f", "10"])
            _append_limit_args(cmd, target, workdir)

            extra_vars: Dict[str, Any] = {}
            auto_force_reload = False
            if action in ("apply", "reconcile", "remove"):
                try:
                    serial_n = max(1, min(10, int(db.get_all_settings().get("fw_serial", "1"))))
                except ValueError:
                    serial_n = 1
                extra_vars["fw_serial"] = serial_n
            if action == "reconcile":
                extra_vars["fw_force_reload"] = True
            elif action == "apply":
                if params.get("fw_force_reload"):
                    extra_vars["fw_force_reload"] = True
                elif drifted_targets:
                    # Drifted hosts may have tampered in-memory nftables even when disk config matches;
                    # force reload so apply actually reconciles them instead of falsely clearing drift.
                    extra_vars["fw_force_reload"] = True
                    auto_force_reload = True
            elif action == "block_ip":
                extra_vars["block_ip"] = str(params["block_ip"]).strip()
                extra_vars["block_hours"] = int(params["block_hours"])
            elif action == "probe_topo":
                # A probe also contacts peers outside its Ansible inventory.
                scope = set(allowed_envs or [])
                extra_vars["probe_targets"] = [
                    {"name": h["name"], "ip": h["ip"]} for h in latest_hosts
                    if allowed_envs is None or "*" in scope or h["env_code"] in scope
                ]
                raw_ports = db.get_all_settings().get(
                    "probe_ports",
                    "22,80,443,3306,5432,6379,5672,8080,8443,9000,9092,9100,9200,6443,2379",
                )
                parsed_ports = sorted({
                    int(p) for p in re.split(r"[,，;\s]+", raw_ports)
                    if p.strip().isdigit() and 1 <= int(p.strip()) <= 65535
                })
                if parsed_ports:
                    extra_vars["probe_ports"] = parsed_ports
                active_scan = (
                    bool(params["probe_active_scan"])
                    if "probe_active_scan" in params
                    else db.get_all_settings().get("probe_active_scan", "true").lower() == "true"
                )
                extra_vars["probe_active_scan"] = active_scan
            if extra_vars:
                cmd.extend(["-e", json.dumps(extra_vars, ensure_ascii=False)])

            strict_hk = db.get_all_settings().get("ssh_host_key_checking", "false").lower() == "true"
            env = os.environ.copy()
            env["ANSIBLE_HOST_KEY_CHECKING"] = "True" if strict_hk else "False"
            env["PYTHONUNBUFFERED"] = "1"
            if action == "diagnose":
                _run_diagnosis(task_id, workdir, cmd, env, params, expected_targets[target])
                return

            header = f">>> 执行任务 #{task_id} [{action}] 目标: {target}\n>>> 命令: {' '.join(cmd)}\n"
            if auto_force_reload:
                preview = ", ".join(drifted_targets[:5]) + (" 等" if len(drifted_targets) > 5 else "")
                header += f">>> 检测到漂移主机 ({preview})，已自动启用强制重载 (fw_force_reload=true)\n"
            header += "\n"
            db.append_task_output(task_id, header)
            full_output.append(header)

            proc = subprocess.Popen(
                cmd, cwd=str(workdir), env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, preexec_fn=os.setsid,
            )
            with _PROCS_LOCK:
                _ACTIVE_PROCS[task_id] = proc
            assert proc.stdout is not None
            buf: List[str] = []
            buf_bytes = 0
            last_flush = time.monotonic()
            for line in proc.stdout:
                full_output.append(line)
                buf.append(line)
                buf_bytes += len(line)
                now_m = time.monotonic()
                if buf_bytes >= 4096 or (now_m - last_flush) >= 0.8:
                    db.append_task_output(task_id, "".join(buf))
                    buf.clear()
                    buf_bytes = 0
                    last_flush = now_m
            if buf:
                db.append_task_output(task_id, "".join(buf))
            rc = proc.wait()

            with _PROCS_LOCK:
                _ACTIVE_PROCS.pop(task_id, None)
                was_stopped = task_id in _STOPPED_TASKS
                _STOPPED_TASKS.discard(task_id)

            text_out = "".join(full_output)
            found_links = 0
            # Only accept completion markers for this run's inventory. A stopped or
            # partially failed batch can still have completed earlier hosts.
            stale: List[str] = []
            if action in WRITE_LOCKED_ACTIONS:
                plan["host_desired_meta"] = {n: plan["host_desired_meta"][n] for n in expected_targets}
            if action in ("apply", "reconcile"):
                loads: Dict[str, str] = {}
                applied_hosts = _extract_applied_sha(text_out, plan, task_id, loads=loads, stale=stale)
                if applied_hosts:
                    db.append_task_output(
                        task_id,
                        f"\n>>> 已同步记录下发状态的主机 ({len(applied_hosts)} 台): {', '.join(applied_hosts)}\n",
                    )
                    _log_block_outcomes(task_id, loads, pre_apply_blocks)
            elif action == "remove":
                _extract_removed_hosts(text_out, plan, task_id, stale=stale)
            if stale:
                db.append_task_output(task_id, f"\n>>> 目标主机身份已变化，已跳过旧结果：{', '.join(stale)}。请重新核对并下发。\n")
            if was_stopped:
                db.append_task_output(task_id, "\n>>> 任务已被手动停止\n")
                db.finish_task(task_id, "failed", "手动停止")
                return
            if stale and rc == 0:
                db.finish_task(task_id, "failed", "目标主机身份已变化，旧结果未写入")
                return
            if action == "discover":
                _extract_discover_summary(text_out)
            elif action == "audit":
                _extract_audit_data(text_out)
            elif action == "probe_topo":
                found_links = _extract_probe_data(text_out)
                db.append_task_output(task_id, f"\n>>> 自探测完成，共提取 {found_links} 条互通连接记录（请在控制台确认后一键转为策略）\n")

            summary = _summarize_task_output(action, text_out, rc, found_links=found_links)
            if rc == 0:
                db.append_task_output(task_id, "\n>>> 任务执行成功 (exit code 0)\n")
                db.finish_task(task_id, "success", summary)
            else:
                db.append_task_output(task_id, f"\n>>> 任务执行失败 (exit code {rc})\n")
                db.finish_task(task_id, "failed", summary)
                if db.get_all_settings().get("alert_enabled") == "true":
                    send_webhook_alert(f"任务 #{task_id} 执行失败", f"动作: {action}, 目标: {target}, 原因: {summary}")
    except Exception as exc:
        if action == "diagnose":
            db.finish_task(task_id, "failed", "诊断未完成，请核对主机信息、凭据和采集环境，或使用现场命令")
            return
        db.append_task_output(task_id, f"\n[系统异常] {exc}\n")
        db.finish_task(task_id, "failed", f"系统异常: {exc}")
    finally:
        with _PROCS_LOCK:
            _ACTIVE_PROCS.pop(task_id, None)
        if workdir and workdir.exists():
            shutil.rmtree(workdir, ignore_errors=True)


# Verification has its own preview-bound endpoint; never expose it as a free-form task.
def start_verification(plan, user):
    preview = plan["preview"]
    params = dict(mode=preview["mode"], env_codes=list(preview["environments"]),
                  deployment_id=preview["deployment_id"], plan_id=preview["plan_id"])
    title = verification.MODES[preview["mode"]] + f" · {preview['counts']['pairs']} 对主机"
    task_id = db.create_task("verify", title, params, triggered_by=user["username"])
    threading.Thread(target=_execute_verification, args=(task_id, plan, user["username"]), daemon=True).start()
    return task_id


def _verification_phase(task_id, workdir, phase, data):
    labels = {"prepare": "在目标机核对监听与日志起点", "connect": "从来源主机新建 TCP 连接",
              "drops": "核对本次连接的入站拦截证据"}
    db.append_task_output(task_id, f"{labels[phase]} · {len(data)} 台\n")
    inputs = workdir / "verification.json"
    inputs.write_text(json.dumps(dict(fw_verify_phase=phase, fw_verify_data=data)), encoding="utf-8")
    inputs.chmod(0o600)
    cmd = ["ansible-playbook", "playbooks/verify.yml", "-f", "3", "-e", "@verification.json"]
    strict = db.get_all_settings().get("ssh_host_key_checking", "false").lower() == "true"
    env = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_HOST_KEY_CHECKING=str(strict), PYTHONUNBUFFERED="1")
    with _PROCS_LOCK:
        if task_id in _STOPPED_TASKS:
            raise ValueError("手动停止")
        proc = subprocess.Popen(cmd, cwd=str(workdir), env=env, start_new_session=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        _ACTIVE_PROCS[task_id] = proc
    try:
        # Account for serial waves across the three Ansible forks, not only one host.
        output, _ = proc.communicate(timeout=30 + 95 * ((len(data) + 2) // 3))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.communicate()
        raise ValueError("验证阶段超时，请缩小验证范围重试") from None
    finally:
        with _PROCS_LOCK:
            _ACTIVE_PROCS.pop(task_id, None)
            stopped = task_id in _STOPPED_TASKS
    if stopped:
        raise ValueError("手动停止")
    # Unreachable hosts are missing evidence. Keep useful results from the other hosts.
    if proc.returncode not in (0, 2, 4):
        raise ValueError("Ansible 验证任务执行失败，请核对控制台运行环境")
    results = {}
    marker = r'(?m)^\s*"msg":\s*"__FW_VERIFY__:([A-Za-z0-9._-]+):([A-Za-z0-9+/=]+)"\s*,?\s*$'
    for match in re.finditer(marker, output):
        name, payload = match.groups()
        if name not in data or len(payload) > 3000000:
            continue
        if name in results:
            results[name] = None
            continue
        try:
            results[name] = json.loads(base64.b64decode(payload, validate=True).decode())
        except (ValueError, RecursionError):
            results[name] = None
    return results


def _execute_verification(task_id, plan, username):
    started = int(time.time())
    preview = plan["preview"]
    workdir = None

    def check_scope():
        with _PROCS_LOCK:
            if task_id in _STOPPED_TASKS:
                raise ValueError("手动停止")
        user = db.get_user_by_username(username)
        if not user or not user["enabled"] or user["role"] not in ("admin", "operator"):
            raise ValueError("验证权限已变化")
        allowed = user["allowed_envs"]
        if "*" not in allowed and not set(preview["environments"]).issubset(allowed):
            raise ValueError("环境授权已变化")
        verification.check_current(plan)

    def run_phase(phase, data):
        check_scope()
        return _verification_phase(task_id, workdir, phase, data)

    try:
        check_scope()
        involved = {n for r in plan["rows"] if not r["skip"] for n in (r["src"], r["dst"])}
        if involved:
            identities = {n: db.host_endpoint(plan["endpoints"][n]) for n in involved}
            workdir = _build_runtime_dir(target=",".join(sorted(involved)), expected_targets=identities, verifying=True)
        report = verification.evaluate(plan, run_phase, task_id, started)
        check_scope()
        db.finish_verification(task_id, report, plan["endpoints"])
    except ValueError as exc:
        db.finish_task(task_id, "failed", str(exc))
    except Exception:
        db.finish_task(task_id, "failed", "验证执行失败，请检查主机信息、凭据和 Ansible 运行环境")
    finally:
        with _PROCS_LOCK:
            _STOPPED_TASKS.discard(task_id)
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)
