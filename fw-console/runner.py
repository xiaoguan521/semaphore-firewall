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
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

import db

ANSIBLE_SRC_DIR = Path(os.environ.get("FW_ANSIBLE_DIR", "/app/ansible-firewall"))
_RUN_LOCK = threading.Lock()
_ACTIVE_PROCS: Dict[int, subprocess.Popen] = {}
_STOPPED_TASKS: Set[int] = set()
_PROCS_LOCK = threading.Lock()

ACTION_PLAYBOOK = {
    "discover": "playbooks/discover.yml",
    "check": "playbooks/check.yml",
    "apply": "playbooks/apply.yml",
    "audit": "playbooks/audit.yml",
    "block_ip": "playbooks/block-ip.yml",
    "reconcile": "playbooks/apply.yml",
    "probe_topo": "playbooks/discover_connections.yml",
    "remove": "playbooks/remove.yml",
}


def _to_cidr(ip: str) -> str:
    ip = ip.strip()
    if "/" in ip:
        return ip
    return f"{ip}/128" if ":" in ip else f"{ip}/32"


def _slug(text: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_]+", "_", text).strip("_")
    return s or "x"


def _split_vals(val: str) -> List[str]:
    return [x.strip() for x in re.split(r"[,，;\s]+", val or "") if x.strip()]


def _ip_in_cidrs(ip_str: str, cidrs: List[str]) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    for c in cidrs:
        try:
            if ip_obj in ipaddress.ip_network(c.strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def _match_hosts_fn(hosts: List[Dict[str, Any]]):
    def match_hosts(obj_type: str, obj_value: str) -> List[Dict[str, Any]]:
        vals = _split_vals(obj_value)
        if obj_type == "env":
            return [h for h in hosts if h["env_code"] in vals]
        if obj_type == "host":
            return [h for h in hosts if h["name"] in vals]
        if obj_type == "tag":
            return [h for h in hosts if any(t in h.get("tags", []) for t in vals)]
        return []
    return match_hosts


def compile_firewall_plan() -> Dict[str, Any]:
    envs = db.list_environments()
    hosts = db.list_hosts(include_secret=False)
    zones = db.list_zones()
    policies = db.list_policies()  # already ordered by priority ASC, id ASC
    settings = db.get_all_settings()

    env_map = {e["code"]: e for e in envs}
    host_map = {h["name"]: h for h in hosts}
    match_hosts = _match_hosts_fn(hosts)

    fw_zones: Dict[str, List[str]] = {}
    for z in zones:
        fw_zones[z["name"]] = list(z["cidrs"])

    for e in envs:
        code = e["code"]
        cidrs = list(e["cidrs"])
        for h in hosts:
            if h["env_code"] == code:
                c = _to_cidr(h["ip"])
                if c not in cidrs:
                    cidrs.append(c)
        if cidrs:
            fw_zones[f"env_{_slug(code)}"] = cidrs

    for h in hosts:
        fw_zones[f"host_{_slug(h['name'])}"] = [_to_cidr(h["ip"])]

    all_tags: Set[str] = set()
    for h in hosts:
        all_tags.update(h.get("tags", []))

    for tag in all_tags:
        cidrs = sorted({_to_cidr(h["ip"]) for h in hosts if tag in h.get("tags", [])})
        if cidrs:
            fw_zones[f"tag_{_slug(tag)}"] = cidrs
        for e in envs:
            ec = e["code"]
            ecidrs = sorted({_to_cidr(h["ip"]) for h in hosts if h["env_code"] == ec and tag in h.get("tags", [])})
            if ecidrs:
                fw_zones[f"envtag_{_slug(ec)}_{_slug(tag)}"] = ecidrs

    def resolve_source_zones(obj_type: str, obj_value: str, target_env: Optional[str] = None) -> List[str]:
        if obj_type == "any":
            return ["any"]
        vals = _split_vals(obj_value)
        znames: List[str] = []
        if obj_type == "zone":
            for v in vals:
                if fw_zones.get(v):
                    znames.append(v)
        elif obj_type == "env":
            for v in vals:
                if target_env and v != target_env:
                    continue
                k = f"env_{_slug(v)}"
                if fw_zones.get(k):
                    znames.append(k)
        elif obj_type == "host":
            for v in vals:
                h = host_map.get(v)
                if not h or (target_env and h["env_code"] != target_env):
                    continue
                k = f"host_{_slug(v)}"
                if fw_zones.get(k):
                    znames.append(k)
        elif obj_type == "tag":
            for v in vals:
                k = f"envtag_{_slug(target_env)}_{_slug(v)}" if target_env else f"tag_{_slug(v)}"
                if fw_zones.get(k):
                    znames.append(k)
        return list(dict.fromkeys(znames))

    per_host_rules: Dict[str, List[Dict[str, Any]]] = {h["name"]: [] for h in hosts}

    # Explicit policies in strict priority order (first-match semantics in nftables)
    for p in policies:
        if not p.get("enabled", True):
            continue
        p_action = p.get("action", "allow")
        proto = p.get("proto", "tcp")
        ports = p.get("ports", []) if proto != "any" else []
        same_env = bool(p.get("same_env_only"))
        rule_base_name = f"p{p['id']}-{_slug(p['name'])[:26]}"

        dst_hosts = match_hosts(p["dst_type"], p["dst_value"])
        for dh in dst_hosts:
            srcs = resolve_source_zones(
                p["src_type"], p["src_value"],
                target_env=dh["env_code"] if same_env else None,
            )
            if not srcs:
                continue
            per_host_rules[dh["name"]].append({
                "name": rule_base_name,
                "action": p_action,
                "priority": p.get("priority", 100),
                "proto": proto,
                "ports": ports,
                "sources": srcs,
                "_desc": f"[#{p.get('priority', 100)}] {p['name']} ({'显式拒绝' if p_action == 'deny' else ('单向放行' if p['direction'] == 'oneway' else '双向')})",
            })

        if p.get("direction") == "bidirectional" and p["src_type"] in ("env", "host", "tag"):
            src_hosts = match_hosts(p["src_type"], p["src_value"])
            for sh in src_hosts:
                rev_srcs = resolve_source_zones(
                    p["dst_type"], p["dst_value"],
                    target_env=sh["env_code"] if same_env else None,
                )
                if not rev_srcs:
                    continue
                per_host_rules[sh["name"]].append({
                    "name": f"{rule_base_name}-rev",
                    "action": p_action,
                    "priority": p.get("priority", 100),
                    "proto": proto,
                    "ports": ports,
                    "sources": rev_srcs,
                    "_desc": f"[#{p.get('priority', 100)}] {p['name']} (双向反向)",
                })

    default_policy = (settings.get("fw_default_policy", "accept") or "accept").lower()
    if default_policy not in ("accept", "drop"):
        default_policy = "accept"

    # Intra-env allow-all only needed in strict 'drop' mode (accept mode already allows by default)
    if default_policy == "drop":
        for h in hosts:
            env_obj = env_map.get(h["env_code"])
            if env_obj and env_obj["intra_allow_all"]:
                ez = f"env_{_slug(h['env_code'])}"
                if fw_zones.get(ez):
                    per_host_rules[h["name"]].append({
                        "name": f"intra-env-{_slug(h['env_code'])}",
                        "action": "allow",
                        "priority": 9999,
                        "proto": "any",
                        "ports": [],
                        "sources": [ez],
                        "_desc": f"同环境({env_obj['name']})内默认互通",
                    })

    # Environment isolation matrix (supports both accept and drop default policy modes)
    env_codes = [e["code"] for e in envs]
    matrix: Dict[str, Dict[str, List[str]]] = {a: {b: [] for b in env_codes} for a in env_codes}
    matrix_deny: Dict[str, Dict[str, List[str]]] = {a: {b: [] for b in env_codes} for a in env_codes}
    for e in envs:
        if e["intra_allow_all"] and default_policy == "drop":
            matrix[e["code"]][e["code"]].append("同环境全通")

    def envs_of_obj(obj_type: str, obj_value: str) -> List[str]:
        vals = _split_vals(obj_value)
        if obj_type == "env":
            return [v for v in vals if v in env_map]
        if obj_type == "host":
            return list(dict.fromkeys(host_map[v]["env_code"] for v in vals if v in host_map))
        if obj_type == "tag":
            return list(dict.fromkeys(h["env_code"] for h in hosts if any(t in h.get("tags", []) for t in vals)))
        return []

    for p in policies:
        if not p.get("enabled", True):
            continue
        if p["src_type"] in ("any", "zone"):
            continue
        s_envs = envs_of_obj(p["src_type"], p["src_value"])
        d_envs = envs_of_obj(p["dst_type"], p["dst_value"])
        port_txt = f"{p['proto'].upper()}:{','.join(map(str, p['ports']))}" if p.get("ports") else p["proto"].upper()
        tag_str = f"{p['name']}({port_txt})"
        target_mat = matrix_deny if p.get("action", "allow") == "deny" else matrix
        for se in s_envs:
            for de in d_envs:
                if p.get("same_env_only") and se != de:
                    continue
                if tag_str not in target_mat[se][de]:
                    target_mat[se][de].append(tag_str)
                if p.get("direction") == "bidirectional" and tag_str not in target_mat[de][se]:
                    target_mat[de][se].append(tag_str)

    global_ssh_port = int(settings.get("fw_ssh_port", "22"))
    host_preview: Dict[str, List[Dict[str, Any]]] = {}
    for h in hosts:
        hname = h["name"]
        rows = [{
            "name": "ssh-from-mgmt",
            "action": "allow",
            "priority": 0,
            "proto": "tcp",
            "ports": [h["ssh_port"]],
            "sources": ["mgmt_net"],
            "resolved_cidrs": fw_zones.get("mgmt_net", []),
            "desc": "[#0] 基线：仅管理网段允许 SSH",
        }]
        for r in per_host_rules[hname]:
            resolved: List[str] = []
            for s in r["sources"]:
                if s == "any":
                    resolved.append("0.0.0.0/0 (any)")
                else:
                    resolved.extend(fw_zones.get(s, []))
            rows.append({
                "name": r["name"],
                "action": r.get("action", "allow"),
                "priority": r.get("priority", 100),
                "proto": r["proto"],
                "ports": r["ports"],
                "sources": r["sources"],
                "resolved_cidrs": list(dict.fromkeys(resolved)),
                "desc": r.get("_desc", ""),
            })
        host_preview[hname] = rows

    # Server-to-server topology (ALLOW edges; explicit DENY overrides display when exact match exists)
    topo_nodes = [
        {
            "id": h["name"],
            "name": h["name"],
            "ip": h["ip"],
            "ssh_port": h["ssh_port"],
            "env_code": h["env_code"],
            "tags": h.get("tags", []),
            "health_status": h.get("health_status", "unknown"),
            "drift_detail": h.get("drift_detail", ""),
            "notes": h.get("notes", ""),
        }
        for h in hosts
    ]
    edge_map: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def add_edge(src_id: str, dst_id: str, direction: str, proto: str, ports: List[Any],
                 policy_name: str, external: bool = False, policy_meta: Optional[Dict[str, Any]] = None, action: str = "allow"):
        if src_id == dst_id:
            return
        port_txt = f"{proto.upper()}:{','.join(map(str, ports))}" if ports else f"{proto.upper()}:ALL"
        if direction == "bidirectional":
            a, b = sorted([src_id, dst_id])
            key = (a, b, f"bi:{action}")
            s_out, d_out = a, b
        else:
            key = (src_id, dst_id, f"one:{action}")
            s_out, d_out = src_id, dst_id

        src_env = host_map[s_out]["env_code"] if s_out in host_map else "__ext__"
        dst_env = host_map[d_out]["env_code"] if d_out in host_map else "__ext__"
        cross_env = (not external) and (src_env != dst_env)

        detail = policy_meta or {
            "id": None, "name": policy_name, "action": action, "direction": direction,
            "proto": proto, "ports": ports, "same_env_only": False, "description": "", "is_intra": False,
        }

        if key not in edge_map:
            edge_map[key] = {
                "src": s_out, "dst": d_out, "src_env": src_env, "dst_env": dst_env,
                "direction": direction, "action": action, "cross_env": cross_env, "external": external,
                "labels": [port_txt], "policies": [policy_name], "policy_details": [detail],
            }
        else:
            if port_txt not in edge_map[key]["labels"]:
                edge_map[key]["labels"].append(port_txt)
            if policy_name not in edge_map[key]["policies"]:
                edge_map[key]["policies"].append(policy_name)
                edge_map[key]["policy_details"].append(detail)

    if default_policy == "drop":
        for e in envs:
            if e["intra_allow_all"]:
                members = [h["name"] for h in hosts if h["env_code"] == e["code"]]
                for i in range(len(members)):
                    for j in range(i + 1, len(members)):
                        add_edge(
                            members[i], members[j], "bidirectional", "any", [],
                            f"同环境({e['name']})互通",
                            policy_meta={
                                "id": None, "env_code": e["code"], "name": f"同环境({e['name']})默认互通",
                                "action": "allow", "direction": "bidirectional", "proto": "any", "ports": [],
                                "same_env_only": True, "is_intra": True,
                                "description": f"由「环境与隔离域」中 {e['name']} 的「同环境内默认互通」开关自动生成",
                            },
                        )

    for p in policies:
        if not p.get("enabled", True):
            continue
        p_action = p.get("action", "allow")
        if p_action == "deny" and default_policy == "drop":
            continue
        proto = p.get("proto", "tcp")
        ports = p.get("ports", []) if proto != "any" else []
        same_env = bool(p.get("same_env_only"))
        dst_hosts = match_hosts(p["dst_type"], p["dst_value"])
        p_meta = {
            "id": p["id"], "priority": p.get("priority", 100), "action": p_action, "name": p["name"],
            "direction": p.get("direction", "oneway"),
            "src_type": p["src_type"], "src_value": p["src_value"],
            "dst_type": p["dst_type"], "dst_value": p["dst_value"],
            "same_env_only": same_env, "proto": proto, "ports": ports,
            "description": p.get("description", ""), "is_intra": False,
        }
        if p["src_type"] in ("any", "zone"):
            ext_id = "__ext__:any" if p["src_type"] == "any" else f"__ext__:{p['src_value']}"
            for dh in dst_hosts:
                add_edge(ext_id, dh["name"], "oneway", proto, ports, p["name"], external=True, policy_meta=p_meta, action=p_action)
        else:
            src_hosts = match_hosts(p["src_type"], p["src_value"])
            # For large env-to-env DENY policies, avoid unreadable O(N*M) red spiderweb
            if p_action == "deny" and len(src_hosts) * len(dst_hosts) > 25:
                continue
            for sh in src_hosts:
                for dh in dst_hosts:
                    if same_env and sh["env_code"] != dh["env_code"]:
                        continue
                    add_edge(sh["name"], dh["name"], p.get("direction", "oneway"), proto, ports, p["name"], external=False, policy_meta=p_meta, action=p_action)

    return {
        "fw_zones": fw_zones,
        "per_host_rules": per_host_rules,
        "matrix": matrix,
        "matrix_deny": matrix_deny,
        "default_policy": default_policy,
        "envs": envs,
        "host_preview": host_preview,
        "global_ssh_port": global_ssh_port,
        "topology": {"envs": envs, "nodes": topo_nodes, "edges": list(edge_map.values())},
    }


# --- Area 1: Policy Conflict / Redundancy / Orphan / Zombie Analyzer ---
def analyze_policies() -> Dict[str, Any]:
    policies = db.list_policies()
    hosts = db.list_hosts(include_secret=False)
    zones = {z["name"]: z for z in db.list_zones()}
    match_hosts = _match_hosts_fn(hosts)

    issues: List[Dict[str, Any]] = []
    seen_sig: Dict[tuple, Dict[str, Any]] = {}
    enabled_policies = [p for p in policies if p.get("enabled", True)]

    for p in policies:
        if not p.get("enabled", True):
            continue
        dst_hosts = match_hosts(p["dst_type"], p["dst_value"])
        if not dst_hosts:
            issues.append({
                "type": "orphan", "severity": "warning", "policy_id": p["id"], "policy_name": p["name"],
                "message": f"孤儿策略：目标 {p['dst_type']}={p['dst_value']} 未匹配到任何服务器",
            })
        if p["src_type"] in ("env", "host", "tag") and not match_hosts(p["src_type"], p["src_value"]):
            issues.append({
                "type": "orphan", "severity": "warning", "policy_id": p["id"], "policy_name": p["name"],
                "message": f"孤儿策略：源 {p['src_type']}={p['src_value']} 未匹配到任何服务器",
            })
        if p["src_type"] == "zone":
            for v in _split_vals(p["src_value"]):
                if v not in zones or not zones[v]["cidrs"]:
                    issues.append({
                        "type": "orphan", "severity": "warning", "policy_id": p["id"], "policy_name": p["name"],
                        "message": f"孤儿策略：外部地址簿 '{v}' 不存在或为空",
                    })

        # Duplicate check
        sig = (
            p.get("action", "allow"), p["direction"], p["src_type"],
            ",".join(sorted(_split_vals(p["src_value"]))),
            p["dst_type"], ",".join(sorted(_split_vals(p["dst_value"]))),
            bool(p.get("same_env_only")), p["proto"],
            tuple(sorted(str(x) for x in p.get("ports", []))),
        )
        if sig in seen_sig:
            issues.append({
                "type": "duplicate", "severity": "error", "policy_id": p["id"], "policy_name": p["name"],
                "message": f"重复策略：与优先级更高的「{seen_sig[sig]['name']}」完全重复",
            })
        else:
            seen_sig[sig] = p

        # Zombie rule check (0 hits)
        if (p.get("hit_count") or 0) == 0:
            issues.append({
                "type": "zombie", "severity": "info", "policy_id": p["id"], "policy_name": p["name"],
                "message": "零命中规则：尚未采集到命中计数（可能是未下发或长期未使用的僵尸规则）",
            })

    # Shadowing / conflict check (expands bidirectional policies into both directions)
    def _directed_entries(pol: Dict[str, Any]) -> List[Tuple[Set[str], Set[str], bool]]:
        dst_set = {h["name"] for h in match_hosts(pol["dst_type"], pol["dst_value"])}
        src_any = pol["src_type"] == "any"
        src_set = set() if src_any else (
            set(_split_vals(pol["src_value"])) if pol["src_type"] == "zone"
            else {h["name"] for h in match_hosts(pol["src_type"], pol["src_value"])}
        )
        entries = [(src_set, dst_set, src_any)]
        if pol.get("direction") == "bidirectional" and pol["src_type"] in ("env", "host", "tag"):
            rev_dst = {h["name"] for h in match_hosts(pol["src_type"], pol["src_value"])}
            rev_src = {h["name"] for h in match_hosts(pol["dst_type"], pol["dst_value"])}
            entries.append((rev_src, rev_dst, False))
        return entries

    reported_pairs: Set[Tuple[int, int]] = set()
    for i in range(len(enabled_policies)):
        hi = enabled_policies[i]
        hi_ports = {str(x) for x in hi.get("ports", [])}
        hi_dirs = _directed_entries(hi)
        for j in range(i + 1, len(enabled_policies)):
            lo = enabled_policies[j]
            if (hi["id"], lo["id"]) in reported_pairs:
                continue
            lo_ports = {str(x) for x in lo.get("ports", [])}
            proto_cov = hi["proto"] == "any" or hi["proto"] == lo["proto"]
            port_cov = hi["proto"] == "any" or not hi_ports or (lo_ports and lo_ports.issubset(hi_ports))
            if not (proto_cov and port_cov and bool(hi.get("same_env_only")) == bool(lo.get("same_env_only"))):
                continue
            lo_dirs = _directed_entries(lo)
            covered = bool(lo_dirs) and all(
                any(
                    bool(l_dst) and l_dst.issubset(h_dst)
                    and (h_any or (not l_any and bool(l_src) and l_src.issubset(h_src) and (hi["src_type"] == "zone") == (lo["src_type"] == "zone")))
                    for h_src, h_dst, h_any in hi_dirs
                )
                for l_src, l_dst, l_any in lo_dirs
            )
            if covered:
                reported_pairs.add((hi["id"], lo["id"]))
                if hi.get("action", "allow") != lo.get("action", "allow"):
                    issues.append({
                        "type": "conflict", "severity": "error", "policy_id": lo["id"], "policy_name": lo["name"],
                        "message": f"策略冲突：已被更高优先级的「{hi['name']}」({hi.get('action','allow').upper()}) 覆盖遮蔽",
                    })
                else:
                    issues.append({
                        "type": "shadowed", "severity": "warning", "policy_id": lo["id"], "policy_name": lo["name"],
                        "message": f"冗余遮蔽：已被更高优先级的「{hi['name']}」完全覆盖",
                    })

    counts = {
        "conflict": sum(1 for x in issues if x["type"] == "conflict"),
        "duplicate": sum(1 for x in issues if x["type"] == "duplicate"),
        "shadowed": sum(1 for x in issues if x["type"] == "shadowed"),
        "orphan": sum(1 for x in issues if x["type"] == "orphan"),
        "zombie": sum(1 for x in issues if x["type"] == "zombie"),
    }
    return {"issues": issues, "counts": counts}


# --- Area 2: Packet Tracer (连通性预检 / 路径仿真) ---
def trace_packet(src_ip: str, dst_ip: str, proto: str = "tcp", port: int = 80) -> Dict[str, Any]:
    hosts = db.list_hosts(include_secret=False)
    envs = {e["code"]: e for e in db.list_environments()}
    plan = compile_firewall_plan()
    fw_zones = plan["fw_zones"]
    policies = db.list_policies()
    match_hosts = _match_hosts_fn(hosts)

    src_host = next((h for h in hosts if h["ip"] == src_ip.strip() or h["name"] == src_ip.strip()), None)
    dst_host = next((h for h in hosts if h["ip"] == dst_ip.strip() or h["name"] == dst_ip.strip()), None)
    src_ip_real = src_host["ip"] if src_host else src_ip.strip()
    dst_ip_real = dst_host["ip"] if dst_host else dst_ip.strip()

    steps: List[Dict[str, Any]] = []
    steps.append({
        "stage": "识别端点",
        "detail": f"源：{src_host['name'] + ' (' + src_ip_real + ', ' + src_host['env_code'] + ')' if src_host else '外部IP ' + src_ip_real}  →  目标：{dst_host['name'] + ' (' + dst_ip_real + ', ' + dst_host['env_code'] + ')' if dst_host else '未知IP ' + dst_ip_real}  [{proto.upper()}:{port}]",
    })

    if not dst_host:
        return {
            "verdict": "UNKNOWN",
            "matched_rule": None,
            "src_host": src_host["name"] if src_host else src_ip_real,
            "dst_host": dst_ip_real,
            "reason": "目标 IP 不在当前控制台纳管主机列表中",
            "steps": steps,
        }

    # Step 1: Loopback
    if src_ip_real == dst_ip_real or src_ip_real.startswith("127."):
        steps.append({"stage": "回环放行", "detail": "命中 iif lo accept"})
        return {
            "verdict": "ALLOW", "matched_rule": {"name": "loopback", "action": "allow"},
            "src_host": src_host["name"] if src_host else src_ip_real, "dst_host": dst_host["name"],
            "reason": "本机回环流量默认放行", "steps": steps,
        }

    # Step 2: Baseline SSH from mgmt_net
    mgmt_cidrs = fw_zones.get("mgmt_net", [])
    if proto.lower() == "tcp" and int(port) == int(dst_host["ssh_port"]) and _ip_in_cidrs(src_ip_real, mgmt_cidrs):
        steps.append({"stage": "基线规则 [#0]", "detail": f"命中 ssh-from-mgmt（源属于 mgmt_net: {', '.join(mgmt_cidrs)}）"})
        return {
            "verdict": "ALLOW",
            "matched_rule": {"id": None, "priority": 0, "name": "ssh-from-mgmt", "action": "allow"},
            "src_host": src_host["name"] if src_host else src_ip_real, "dst_host": dst_host["name"],
            "reason": "命中管理网段 SSH 基线放行规则", "steps": steps,
        }

    # Step 3: Evaluate policies in priority order
    def matches_src(p_src_type: str, p_src_val: str, same_env: bool) -> bool:
        if p_src_type == "any":
            return True
        if p_src_type == "zone":
            cidrs: List[str] = []
            for z in _split_vals(p_src_val):
                cidrs.extend(fw_zones.get(z, []))
            return _ip_in_cidrs(src_ip_real, cidrs)
        if not src_host:
            return False
        if same_env and src_host["env_code"] != dst_host["env_code"]:
            return False
        return any(h["name"] == src_host["name"] for h in match_hosts(p_src_type, p_src_val))

    for p in policies:
        if not p.get("enabled", True):
            continue
        same_env = bool(p.get("same_env_only"))
        p_proto = p.get("proto", "tcp")
        p_ports = [int(x) for x in p.get("ports", []) if str(x).isdigit()]
        proto_ok = (p_proto == "any") or (p_proto == proto.lower())
        port_ok = (p_proto == "any") or (not p_ports) or (int(port) in p_ports)
        if not (proto_ok and port_ok):
            continue

        # Forward check: dst_host matches policy dst AND src_ip matches policy src
        dst_ok = any(h["name"] == dst_host["name"] for h in match_hosts(p["dst_type"], p["dst_value"]))
        if dst_ok and matches_src(p["src_type"], p["src_value"], same_env):
            act = p.get("action", "allow").upper()
            steps.append({
                "stage": f"策略 [#{p.get('priority', 100)}] {p['name']}",
                "detail": f"正向命中，动作 = {act}",
            })
            return {
                "verdict": "ALLOW" if act == "ALLOW" else "DENY",
                "matched_rule": p,
                "src_host": src_host["name"] if src_host else src_ip_real,
                "dst_host": dst_host["name"],
                "reason": f"命中策略「{p['name']}」({act})",
                "steps": steps,
            }

        # Reverse check for bidirectional
        if p.get("direction") == "bidirectional" and p["src_type"] in ("env", "host", "tag"):
            rev_dst_ok = any(h["name"] == dst_host["name"] for h in match_hosts(p["src_type"], p["src_value"]))
            if rev_dst_ok and matches_src(p["dst_type"], p["dst_value"], same_env):
                act = p.get("action", "allow").upper()
                steps.append({
                    "stage": f"策略 [#{p.get('priority', 100)}] {p['name']} (双向反向)",
                    "detail": f"反向命中，动作 = {act}",
                })
                return {
                    "verdict": "ALLOW" if act == "ALLOW" else "DENY",
                    "matched_rule": p,
                    "src_host": src_host["name"] if src_host else src_ip_real,
                    "dst_host": dst_host["name"],
                    "reason": f"命中双向策略「{p['name']}」({act})",
                    "steps": steps,
                }

    # Step 4: Intra-env allow all (only applies in strict 'drop' mode)
    settings = db.get_all_settings()
    default_policy = (settings.get("fw_default_policy", "accept") or "accept").lower()
    dst_env = envs.get(dst_host["env_code"])
    if default_policy == "drop" and src_host and dst_env and dst_env["intra_allow_all"] and src_host["env_code"] == dst_host["env_code"]:
        steps.append({"stage": "同环境互通", "detail": f"环境 {dst_env['name']} 开启了「同环境默认互通」"})
        return {
            "verdict": "ALLOW",
            "matched_rule": {"id": None, "priority": 9999, "name": f"同环境({dst_env['name']})默认互通", "action": "allow"},
            "src_host": src_host["name"], "dst_host": dst_host["name"],
            "reason": f"命中 {dst_env['name']} 同环境默认互通", "steps": steps,
        }

    # Step 5: Default policy (accept = 隔离模式默认放行, drop = 白名单模式默认拒绝)
    if default_policy == "accept":
        reason = f"未命中任何 DENY 策略（{proto.upper()}:{port}），触发默认放行 (policy accept)"
        steps.append({"stage": "默认策略 (policy accept)", "detail": reason})
        return {
            "verdict": "ALLOW",
            "matched_rule": {"id": None, "priority": None, "name": "default-accept", "action": "allow"},
            "src_host": src_host["name"] if src_host else src_ip_real,
            "dst_host": dst_host["name"],
            "reason": reason,
            "steps": steps,
        }
    if src_host and src_host["env_code"] != dst_host["env_code"]:
        reason = f"跨环境严格隔离（{src_host['env_code']} → {dst_host['env_code']} 未命中任何放行策略），触发默认拒绝 (DROP)"
    else:
        reason = f"未命中任何放行策略（{proto.upper()}:{port}），触发宿主机入站默认拒绝 (DROP)"
    steps.append({"stage": "默认策略 (policy drop)", "detail": reason})
    return {
        "verdict": "DEFAULT_DROP",
        "matched_rule": None,
        "src_host": src_host["name"] if src_host else src_ip_real,
        "dst_host": dst_host["name"],
        "reason": reason,
        "steps": steps,
    }


def send_webhook_alert(title: str, message: str) -> bool:
    settings = db.get_all_settings()
    url = (settings.get("alert_webhook_url") or "").strip()
    if not url:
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


def _build_runtime_dir() -> Path:
    workdir = Path(tempfile.mkdtemp(prefix="fw-run-"))
    os.chmod(workdir, 0o700)

    shutil.copytree(ANSIBLE_SRC_DIR / "playbooks", workdir / "playbooks")
    shutil.copytree(ANSIBLE_SRC_DIR / "roles", workdir / "roles")

    inv_dir = workdir / "inventory"
    inv_dir.mkdir(parents=True, exist_ok=True)
    keys_dir = workdir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(keys_dir, 0o700)

    hosts = db.list_hosts(include_secret=True)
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

    plan = compile_firewall_plan()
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

    default_policy = (settings.get("fw_default_policy", "accept") or "accept").lower()
    if default_policy not in ("accept", "drop"):
        default_policy = "accept"
    all_vars = {
        "fw_zones": plan["fw_zones"],
        "fw_ssh_port": global_ssh_port,
        "fw_rollback_seconds": int(settings.get("fw_rollback_seconds", "180")),
        "fw_log_drops": settings.get("fw_log_drops", "true").lower() == "true",
        "fw_default_policy": default_policy,
        "fw_baseline_rules": [
            {"name": "ssh-from-mgmt", "action": "allow", "proto": "tcp", "ports": ["{{ fw_ssh_port | default(22) }}"], "sources": ["mgmt_net"]}
        ],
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
            db.update_host_health(hname, "online", "", info[:220])
        elif f"fatal: [{hname}]: UNREACHABLE" in output:
            db.update_host_health(hname, "offline", "SSH 不可达")


def _extract_audit_data(output: str):
    hits: Dict[int, int] = {}
    drops: List[Dict[str, Any]] = []
    drift_alerts: List[str] = []
    host_map = {h["name"]: h for h in db.list_hosts(include_secret=False)}

    for m in re.finditer(r'__FW_AUDIT__:(\{.*?\})(?:\\n|"|\r?\n)', output):
        raw_json = m.group(1).replace('\\"', '"')
        try:
            data = json.loads(raw_json)
        except Exception:
            continue
        hname = data.get("host", "")
        table_lines = "\n".join(data.get("table_lines", []))
        fw_svcs = data.get("fw_services", [])
        table_rc = data.get("table_rc", 1)

        # 1. Counter hit counts
        for cm in re.finditer(r'counter\s+packets\s+(\d+)\s+bytes\s+\d+\s+(?:accept|drop)\s+comment\s+"p(\d+)-', table_lines):
            pkts, pid = int(cm.group(1)), int(cm.group(2))
            hits[pid] = hits.get(pid, 0) + pkts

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
        if active_other:
            detail = f"检测到 {'/'.join(active_other)} 正在运行，可能与 fw_managed 产生双重拦截冲突"
            db.update_host_health(hname, "drift", detail)
            drift_alerts.append(f"{hname}: {detail}")
        elif table_rc != 0:
            if expected_sha:
                detail = "inet fw_managed 表已被外部删除或清空（与上次下发不一致）"
                db.update_host_health(hname, "drift", detail)
                drift_alerts.append(f"{hname}: {detail}")
            else:
                db.update_host_health(hname, "unknown", "尚未下发 inet fw_managed 表")
        elif "chain input" not in table_lines:
            detail = "fw_managed 表缺少 input 链，规则可能被手工清空或损坏"
            db.update_host_health(hname, "drift", detail)
            drift_alerts.append(f"{hname}: {detail}")
        elif expected_sha and actual_sha != expected_sha:
            if not actual_sha:
                detail = "持久化配置文件 /etc/nftables.d/fw_managed.nft 已丢失，重启后规则将失效"
            else:
                detail = f"配置文件哈希与上次下发不一致（期望 {expected_sha[:8]} / 实际 {actual_sha[:8]}），可能被手工修改"
            db.update_host_health(hname, "drift", detail)
            drift_alerts.append(f"{hname}: {detail}")
        else:
            db.update_host_health(hname, "online", "")

    # Fallback regex counter parsing if debug output escaped differently
    if not hits:
        for cm in re.finditer(r'counter\s+packets\s+(\d+)\s+bytes\s+\d+\s+(?:accept|drop)\s+comment\s+"p(\d+)-', output):
            pkts, pid = int(cm.group(1)), int(cm.group(2))
            hits[pid] = hits.get(pid, 0) + pkts

    if hits:
        db.update_policy_hits(hits)
    if drops:
        db.add_drop_logs(drops)
    if drift_alerts and db.get_all_settings().get("alert_enabled") == "true":
        send_webhook_alert("审计发现防火墙冲突/漂移", "\n".join(drift_alerts[:10]))


def _extract_probe_data(output: str):
    links: List[Dict[str, Any]] = []
    for m in re.finditer(r'__FW_PROBE__:(\{.*?\})(?:\\n|"|\r?\n)', output):
        raw_json = m.group(1).replace('\\"', '"')
        try:
            data = json.loads(raw_json)
        except Exception:
            continue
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
            db.update_host_health(src, "online", "", f"监听端口: {', '.join(map(str, lports[:12]))}")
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


def _extract_applied_sha(output: str):
    for m in re.finditer(r'__FW_APPLIED__:([^:\s"\\]+):([0-9a-fA-F]{64})', output):
        hname, sha = m.group(1), m.group(2)
        db.update_host_applied_sha(hname, sha)
        db.update_host_health(hname, "online", "")


def _extract_removed_hosts(output: str):
    for m in re.finditer(r'__FW_REMOVED__:([^\s"\\]+)', output):
        hname = m.group(1)
        db.update_host_applied_sha(hname, "")
        db.update_host_health(hname, "unknown", "已一键撤回 fw_managed 规则表")


def start_task(action: str, target: str = "all", params: Optional[Dict[str, Any]] = None, triggered_by: str = "manual") -> int:
    if action not in ACTION_PLAYBOOK:
        raise ValueError(f"Unsupported action: {action}")
    params = params or {}

    if action == "block_ip":
        bip = str(params.get("block_ip", "")).strip()
        zones = {z["name"]: z for z in db.list_zones()}
        mgmt_cidrs = (zones.get("mgmt_net") or {}).get("cidrs", [])
        if bip and _ip_in_cidrs(bip, mgmt_cidrs):
            raise ValueError(f"禁止封禁管理入口网段 (mgmt_net) 内的 IP（{bip}），避免锁死 SSH！")

    task_id = db.create_task(action, target, params, triggered_by=triggered_by)

    if action == "block_ip":
        db.add_block_history(
            ip=str(params.get("block_ip", "")),
            hours=int(params.get("block_hours", 24)),
            target=target,
            reason=str(params.get("reason", "")),
            task_id=task_id,
        )

    threading.Thread(target=_execute_task, args=(task_id, action, target, params), daemon=True).start()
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


def _execute_task(task_id: int, action: str, target: str, params: Dict[str, Any]):
    workdir: Optional[Path] = None
    full_output: List[str] = []
    try:
        with _RUN_LOCK:
            if not db.list_hosts():
                db.append_task_output(task_id, "[错误] 尚未添加任何服务器。\n")
                db.finish_task(task_id, "failed", "尚未添加任何服务器")
                return

            with _PROCS_LOCK:
                if task_id in _STOPPED_TASKS:
                    _STOPPED_TASKS.discard(task_id)
                    db.append_task_output(task_id, "\n>>> 任务在启动前已被手动取消。\n")
                    db.finish_task(task_id, "failed", "手动停止")
                    return

            workdir = _build_runtime_dir()
            cmd = ["ansible-playbook", ACTION_PLAYBOOK[action]]
            if action in ("probe_topo", "discover", "check", "audit"):
                cmd.extend(["-f", "10"])
            if target and target != "all":
                cmd.extend(["--limit", f"env_{_slug(target[4:])}" if target.startswith("env:") else target])

            extra_vars: Dict[str, Any] = {}
            if action in ("apply", "reconcile", "remove"):
                try:
                    serial_n = max(1, min(10, int(db.get_all_settings().get("fw_serial", "1"))))
                except ValueError:
                    serial_n = 1
                extra_vars["fw_serial"] = serial_n
            if action == "reconcile":
                extra_vars["fw_force_reload"] = True
            elif action == "apply" and params.get("fw_force_reload"):
                extra_vars["fw_force_reload"] = True
            elif action == "block_ip":
                extra_vars["block_ip"] = str(params["block_ip"]).strip()
                extra_vars["block_hours"] = int(params["block_hours"])
            elif action == "probe_topo":
                all_hosts = db.list_hosts(include_secret=False)
                extra_vars["probe_targets"] = [{"name": h["name"], "ip": h["ip"]} for h in all_hosts]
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
            if extra_vars:
                cmd.extend(["-e", json.dumps(extra_vars, ensure_ascii=False)])

            header = f">>> 执行任务 #{task_id} [{action}] 目标: {target}\n>>> 命令: {' '.join(cmd)}\n\n"
            db.append_task_output(task_id, header)
            full_output.append(header)

            strict_hk = db.get_all_settings().get("ssh_host_key_checking", "false").lower() == "true"
            env = os.environ.copy()
            env["ANSIBLE_HOST_KEY_CHECKING"] = "True" if strict_hk else "False"
            env["PYTHONUNBUFFERED"] = "1"
            proc = subprocess.Popen(
                cmd, cwd=str(workdir), env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, preexec_fn=os.setsid,
            )
            with _PROCS_LOCK:
                _ACTIVE_PROCS[task_id] = proc
            assert proc.stdout is not None
            buf: List[str] = []
            for line in proc.stdout:
                full_output.append(line)
                buf.append(line)
                if len(buf) >= 3:
                    db.append_task_output(task_id, "".join(buf))
                    buf.clear()
            if buf:
                db.append_task_output(task_id, "".join(buf))
            rc = proc.wait()

            with _PROCS_LOCK:
                _ACTIVE_PROCS.pop(task_id, None)
                was_stopped = task_id in _STOPPED_TASKS
                _STOPPED_TASKS.discard(task_id)

            text_out = "".join(full_output)
            found_links = 0
            if was_stopped:
                db.append_task_output(task_id, "\n>>> 任务已被手动停止\n")
                db.finish_task(task_id, "failed", "手动停止")
                return
            if action == "discover":
                _extract_discover_summary(text_out)
            elif action == "audit":
                _extract_audit_data(text_out)
            elif action in ("apply", "reconcile"):
                _extract_applied_sha(text_out)
            elif action == "remove":
                _extract_removed_hosts(text_out)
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
        db.append_task_output(task_id, f"\n[系统异常] {exc}\n")
        db.finish_task(task_id, "failed", f"系统异常: {exc}")
    finally:
        with _PROCS_LOCK:
            _ACTIVE_PROCS.pop(task_id, None)
        if workdir and workdir.exists():
            shutil.rmtree(workdir, ignore_errors=True)
