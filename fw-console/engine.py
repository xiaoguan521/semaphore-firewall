import copy
import hashlib
import ipaddress
import json
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

import db

_CACHE_LOCK = threading.Lock()
_PLAN_CACHE: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
_SYNC_CACHE: Dict[Tuple[Tuple[Any, ...], Tuple[str, ...]], Tuple[Optional[int], Dict[str, Any]]] = {}


def _stat_sig(path_s: str) -> Tuple[int, int]:
    try:
        st = os.stat(path_s)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return (0, 0)


def _db_cache_key() -> Tuple[Any, ...]:
    path_s = str(db.DB_PATH)
    return (
        path_s,
        db.get_write_seq(),
        _stat_sig(path_s),
        _stat_sig(f"{path_s}-wal"),
    )


def invalidate_plan_cache() -> None:
    with _CACHE_LOCK:
        _PLAN_CACHE.clear()
        _SYNC_CACHE.clear()


def _parse_port_ranges(ports: List[Any]) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    for item in ports or []:
        s = str(item).strip()
        if not s:
            continue
        if "-" in s:
            a_s, b_s = s.split("-", 1)
            if a_s.strip().isdigit() and b_s.strip().isdigit():
                a, b = int(a_s.strip()), int(b_s.strip())
                if 1 <= a <= b <= 65535:
                    ranges.append((a, b))
        elif s.isdigit():
            p = int(s)
            if 1 <= p <= 65535:
                ranges.append((p, p))
    return ranges


def _port_in_specs(port: int, ports: List[Any]) -> bool:
    ranges = _parse_port_ranges(ports)
    if not ranges:
        return not bool(ports)
    return any(lo <= port <= hi for lo, hi in ranges)


def _ports_covered(hi_ports: List[Any], lo_ports: List[Any]) -> bool:
    """Return True if hi_ports (empty = all) covers every port/range in lo_ports."""
    if not hi_ports:
        return True
    hi_ranges = _parse_port_ranges(hi_ports)
    lo_ranges = _parse_port_ranges(lo_ports)
    if not lo_ranges:
        return False
    # Merge hi_ranges to accurately check contiguous interval coverage
    hi_sorted = sorted(hi_ranges)
    merged: List[Tuple[int, int]] = []
    for a, b in hi_sorted:
        if merged and a <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return all(any(ma <= la and lb <= mb for ma, mb in merged) for la, lb in lo_ranges)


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


def compile_host_rules(envs, hosts, zones, policies, settings):
    """Pure rule expansion shared by real inventory and temporary, unsaved hosts."""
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
                "_policy_id": p["id"],
                "_policy_name": p["name"],
                "_role": "dst",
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
                    "_policy_id": p["id"],
                    "_policy_name": p["name"],
                    "_role": "src_rev",
                    "_desc": f"[#{p.get('priority', 100)}] {p['name']} (双向反向)",
                })

    default_policy = (settings.get("fw_default_policy", "accept") or "accept").lower()
    if default_policy not in ("accept", "drop"):
        default_policy = "accept"
    log_drops = settings.get("fw_log_drops", "true").lower() == "true"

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

    return fw_zones, per_host_rules, default_policy, log_drops


def compile_firewall_plan() -> Dict[str, Any]:
    cache_key = _db_cache_key()
    with _CACHE_LOCK:
        cached = _PLAN_CACHE.get(cache_key)
    if cached is not None:
        return copy.deepcopy(cached)

    envs = db.list_environments()
    hosts = db.list_hosts(include_secret=False)
    zones = db.list_zones()
    policies = db.list_policies()  # already ordered by priority ASC, id ASC
    settings = db.get_all_settings()

    fw_zones, per_host_rules, default_policy, log_drops = compile_host_rules(envs, hosts, zones, policies, settings)
    env_map = {e["code"]: e for e in envs}
    host_map = {h["name"]: h for h in hosts}
    match_hosts = _match_hosts_fn(hosts)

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
    mgmt_cidrs_sorted = sorted(set(fw_zones.get("mgmt_net", [])))
    host_preview: Dict[str, List[Dict[str, Any]]] = {}
    host_desired_meta: Dict[str, Dict[str, Any]] = {}
    for h in hosts:
        hname = h["name"]
        rows = [{
            "name": "ssh-from-mgmt",
            "policy_id": None,
            "action": "allow",
            "priority": 0,
            "proto": "tcp",
            "ports": [h["ssh_port"]],
            "sources": ["mgmt_net"],
            "resolved_cidrs": fw_zones.get("mgmt_net", []),
            "desc": "[#0] 基线：仅管理网段允许 SSH",
        }]
        norm_rules: List[Dict[str, Any]] = []
        pol_rule_buckets: Dict[str, List[Dict[str, Any]]] = {}
        pol_meta_buckets: Dict[str, Dict[str, Any]] = {}
        has_intra_env = False
        intra_env_cidrs: List[str] = []
        for r in per_host_rules[hname]:
            resolved: List[str] = []
            norm_cidrs_set: Set[str] = set()
            for s in r["sources"]:
                if s == "any":
                    resolved.append("0.0.0.0/0 (any)")
                    norm_cidrs_set.add("any")
                else:
                    zc = fw_zones.get(s, [])
                    resolved.extend(zc)
                    norm_cidrs_set.update(zc)
            norm_entry = {
                "name": r["name"],
                "action": r.get("action", "allow"),
                "priority": int(r.get("priority", 100)),
                "proto": r["proto"],
                "ports": [str(x) for x in (r.get("ports") or [])],
                "cidrs": ["any"] if "any" in norm_cidrs_set else sorted(norm_cidrs_set),
            }
            norm_rules.append(norm_entry)
            if r["name"].startswith("intra-env-"):
                has_intra_env = True
                intra_env_cidrs = list(norm_entry["cidrs"])
            pid = r.get("_policy_id")
            if pid is not None:
                pid_s = str(pid)
                pol_rule_buckets.setdefault(pid_s, []).append(norm_entry)
                role = r.get("_role", "dst")
                if pid_s not in pol_meta_buckets:
                    pol_meta_buckets[pid_s] = {
                        "id": int(pid),
                        "name": r.get("_policy_name", r["name"]),
                        "action": r.get("action", "allow"),
                        "priority": int(r.get("priority", 100)),
                        "proto": r["proto"],
                        "ports": r.get("ports") or [],
                        "role": role,
                    }
                elif pol_meta_buckets[pid_s]["role"] != role:
                    pol_meta_buckets[pid_s]["role"] = "both"
            rows.append({
                "name": r["name"],
                "policy_id": pid,
                "action": r.get("action", "allow"),
                "priority": r.get("priority", 100),
                "proto": r["proto"],
                "ports": r["ports"],
                "sources": r["sources"],
                "resolved_cidrs": list(dict.fromkeys(resolved)),
                "desc": r.get("_desc", ""),
            })
        host_preview[hname] = rows

        plan_payload = {
            "default_policy": default_policy,
            "log_drops": log_drops,
            "ssh_port": int(h["ssh_port"]),
            "mgmt_cidrs": mgmt_cidrs_sorted,
            "rules": norm_rules,
        }
        desired_plan_sha = hashlib.sha256(
            json.dumps(plan_payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()

        desired_policies: Dict[str, Dict[str, Any]] = {}
        snap_policies: Dict[str, Dict[str, Any]] = {}
        for pid_s, rlist in pol_rule_buckets.items():
            p_hash = hashlib.sha256(
                json.dumps(rlist, ensure_ascii=False, sort_keys=True).encode("utf-8")
            ).hexdigest()
            pm = dict(pol_meta_buckets[pid_s])
            pm["hash"] = p_hash
            desired_policies[pid_s] = pm
            snap_policies[pid_s] = {
                "name": pm["name"],
                "hash": p_hash,
                "action": pm["action"],
                "priority": pm["priority"],
                "proto": pm["proto"],
                "ports": pm["ports"],
            }

        host_desired_meta[hname] = {
            "endpoint": db.host_endpoint(h),
            "desired_plan_sha": desired_plan_sha,
            # Preserve the exact ordered, resolved rules without changing the sync hash.
            "verification_plan": {
                **plan_payload,
                "rules": [dict(norm, policy_id=r.get("_policy_id"), policy_name=r.get("_policy_name"))
                          for norm, r in zip(norm_rules, per_host_rules[hname])],
            },
            "desired_policies": desired_policies,
            "rule_count": len(rows),
            "applied_snapshot": {
                "default_policy": default_policy,
                "log_drops": log_drops,
                "ssh_port": int(h["ssh_port"]),
                "mgmt_cidrs": mgmt_cidrs_sorted,
                "intra_env": has_intra_env,
                "intra_env_cidrs": intra_env_cidrs,
                "policies": snap_policies,
            },
        }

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

    result = {
        "fw_zones": fw_zones,
        "per_host_rules": per_host_rules,
        "matrix": matrix,
        "matrix_deny": matrix_deny,
        "default_policy": default_policy,
        "log_drops": log_drops,
        "envs": envs,
        "host_preview": host_preview,
        "host_desired_meta": host_desired_meta,
        "global_ssh_port": global_ssh_port,
        "topology": {"envs": envs, "nodes": topo_nodes, "edges": list(edge_map.values())},
    }
    with _CACHE_LOCK:
        _PLAN_CACHE.clear()
        _PLAN_CACHE[cache_key] = result
    return copy.deepcopy(result)


def compute_sync_status(
    plan: Optional[Dict[str, Any]] = None,
    allowed_envs: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Compare each host's last applied firewall plan against the current desired plan,
    returning per-host sync diffs and per-policy deployment coverage across servers.
    """
    use_cache = plan is None
    db_key: Optional[Tuple[Any, ...]] = None
    env_key: Tuple[str, ...] = ("*",)
    if use_cache:
        db_key = _db_cache_key()
        if allowed_envs is not None and "*" not in allowed_envs:
            env_key = tuple(sorted(set(allowed_envs)))
        with _CACHE_LOCK:
            cached_sync = _SYNC_CACHE.get((db_key, env_key))
        if cached_sync is not None:
            expires_at, cached_result = cached_sync
            if expires_at is None or time.time() < expires_at:
                return copy.deepcopy(cached_result)
        plan = compile_firewall_plan()

    all_hosts = db.list_hosts(include_secret=False)
    policies = db.list_policies()
    is_env_restricted = allowed_envs is not None and "*" not in allowed_envs
    if is_env_restricted:
        allowed_set = set(allowed_envs or [])
        hosts = [h for h in all_hosts if h["env_code"] in allowed_set]
    else:
        hosts = all_hosts

    desired_meta_map = plan.get("host_desired_meta") or {}
    block_expirations = db.get_block_expirations_by_host(hosts)
    host_sync: Dict[str, Dict[str, Any]] = {}
    pending_host_names: List[str] = []

    counts = {
        "total_hosts": len(hosts),
        "synced_hosts": 0,
        "pending_hosts_count": 0,
        "never_applied_hosts": 0,
        "outdated_hosts": 0,
        "drift_hosts": 0,
        "unknown_baseline_hosts": 0,
    }

    baseline_synced = 0
    baseline_pending: List[str] = []

    for h in hosts:
        hname = h["name"]
        meta = desired_meta_map.get(hname) or {}
        desired_sha = meta.get("desired_plan_sha", "")
        desired_pols = meta.get("desired_policies") or {}
        desired_snap = meta.get("applied_snapshot") or {}
        rule_count = int(meta.get("rule_count") or 0)

        applied_plan_sha = (h.get("applied_plan_sha") or "").strip()
        applied_cfg_sha = (h.get("applied_cfg_sha") or "").strip()
        applied_snap = h.get("applied_policies") if isinstance(h.get("applied_policies"), dict) else {}
        applied_pols = applied_snap.get("policies") if isinstance(applied_snap.get("policies"), dict) else {}
        health = h.get("health_status") or "unknown"

        if health == "drift":
            sync_status = "drift"
            counts["drift_hosts"] += 1
        elif applied_plan_sha and applied_plan_sha == desired_sha:
            sync_status = "synced"
            counts["synced_hosts"] += 1
        elif applied_plan_sha:
            sync_status = "outdated"
            counts["outdated_hosts"] += 1
        elif applied_cfg_sha:
            sync_status = "unknown_baseline"
            counts["unknown_baseline_hosts"] += 1
        else:
            sync_status = "never_applied"
            counts["never_applied_hosts"] += 1

        needs_apply = sync_status != "synced"
        if needs_apply:
            counts["pending_hosts_count"] += 1
            pending_host_names.append(hname)

        added: List[Dict[str, Any]] = []
        modified: List[Dict[str, Any]] = []
        removed: List[Dict[str, Any]] = []
        base_changed: List[str] = []
        rule_statuses: Dict[str, str] = {}
        now_intra = bool(desired_snap.get("intra_env", False))

        if not applied_plan_sha:
            if sync_status == "drift":
                rule_statuses["__ssh_baseline__"] = "drift"
                if now_intra:
                    rule_statuses["__intra_env__"] = "drift"
                for pid_s, dp in desired_pols.items():
                    if not applied_cfg_sha:
                        added.append({"id": dp["id"], "name": dp["name"], "action": dp["action"]})
                    rule_statuses[pid_s] = "drift"
                diff_summary = h.get("drift_detail") or "主机规则已漂移，请纠偏重载"
                baseline_pending.append(hname)
            elif sync_status == "unknown_baseline":
                rule_statuses["__ssh_baseline__"] = "unknown_baseline"
                if now_intra:
                    rule_statuses["__intra_env__"] = "unknown_baseline"
                for pid_s in desired_pols:
                    rule_statuses[pid_s] = "unknown_baseline"
                diff_summary = "升级前已下发，建议安全下发一次以建立精确同步基线"
                baseline_pending.append(hname)
            else:
                rule_statuses["__ssh_baseline__"] = "not_applied"
                if now_intra:
                    rule_statuses["__intra_env__"] = "not_applied"
                for pid_s, dp in desired_pols.items():
                    added.append({"id": dp["id"], "name": dp["name"], "action": dp["action"]})
                    rule_statuses[pid_s] = "not_applied"
                diff_summary = f"从未下发（待下发 {len(desired_pols)} 条策略 + SSH 基线）" if desired_pols else "从未下发（仅 SSH 基线）"
                baseline_pending.append(hname)
        else:
            for pid_s, dp in desired_pols.items():
                ap = applied_pols.get(pid_s)
                if not ap:
                    added.append({"id": dp["id"], "name": dp["name"], "action": dp["action"]})
                    rule_statuses[pid_s] = "added"
                elif ap.get("hash") != dp["hash"]:
                    modified.append({"id": dp["id"], "name": dp["name"], "action": dp["action"]})
                    rule_statuses[pid_s] = "modified"
                else:
                    rule_statuses[pid_s] = "drift" if sync_status == "drift" else "synced"

            for pid_s, ap in applied_pols.items():
                if pid_s not in desired_pols:
                    removed.append({
                        "id": int(pid_s) if str(pid_s).isdigit() else None,
                        "name": ap.get("name") or f"策略 #{pid_s}",
                        "action": ap.get("action", "allow"),
                    })

            mgmt_changed = sorted(applied_snap.get("mgmt_cidrs") or []) != sorted(desired_snap.get("mgmt_cidrs") or [])
            ssh_port_changed = applied_snap.get("ssh_port") != desired_snap.get("ssh_port")
            was_intra = bool(applied_snap.get("intra_env", False))
            old_intra_cidrs = sorted(applied_snap.get("intra_env_cidrs") or [])
            new_intra_cidrs = sorted(desired_snap.get("intra_env_cidrs") or [])
            intra_cidrs_changed = bool(now_intra and was_intra and old_intra_cidrs and old_intra_cidrs != new_intra_cidrs)

            if applied_snap.get("default_policy") != desired_snap.get("default_policy"):
                base_changed.append(f"兜底策略变更 ({applied_snap.get('default_policy') or '?'} → {desired_snap.get('default_policy')})")
            if mgmt_changed:
                base_changed.append("管理网段 mgmt_net 已变更")
            if ssh_port_changed:
                base_changed.append(f"SSH 端口变更 ({applied_snap.get('ssh_port')} → {desired_snap.get('ssh_port')})")
            if bool(applied_snap.get("log_drops", True)) != bool(desired_snap.get("log_drops", True)):
                base_changed.append("DROP 日志开关已变更")
            if was_intra != now_intra:
                base_changed.append("同环境默认互通已变更")
            elif intra_cidrs_changed:
                base_changed.append("同环境互通成员网段已变更")

            if mgmt_changed or ssh_port_changed:
                rule_statuses["__ssh_baseline__"] = "modified"
            else:
                rule_statuses["__ssh_baseline__"] = "drift" if sync_status == "drift" else "synced"

            if now_intra:
                if not was_intra:
                    rule_statuses["__intra_env__"] = "added"
                elif intra_cidrs_changed:
                    rule_statuses["__intra_env__"] = "modified"
                else:
                    rule_statuses["__intra_env__"] = "drift" if sync_status == "drift" else "synced"

            ssh_base_ok = sync_status != "drift" and not mgmt_changed and not ssh_port_changed
            if ssh_base_ok:
                baseline_synced += 1
            else:
                baseline_pending.append(hname)

            if sync_status == "synced":
                diff_summary = "已同步"
            elif sync_status == "drift":
                diff_summary = h.get("drift_detail") or "主机规则已漂移，请纠偏重载"
            else:
                parts: List[str] = []
                if added:
                    parts.append(f"+{len(added)} 新增")
                if modified:
                    parts.append(f"~{len(modified)} 变更")
                if removed:
                    parts.append(f"-{len(removed)} 待撤")
                if base_changed:
                    parts.extend(base_changed[:2])
                diff_summary = " · ".join(parts) if parts else "规则顺序或配置已变更"

        host_sync[hname] = {
            "name": hname,
            "ip": h["ip"],
            "env_code": h["env_code"],
            "health_status": health,
            "ssh_status": h["ssh_status"],
            "sync_status": sync_status,
            "needs_apply": needs_apply,
            "desired_rule_count": rule_count,
            "applied_at": h.get("applied_at"),
            "applied_task_id": h.get("applied_task_id"),
            "active_block_ips": list(block_expirations[hname]),
            "block_expires_at": block_expirations[hname],
            "diff_summary": diff_summary,
            "diff": {
                "added": added,
                "modified": modified,
                "removed": removed,
                "base_changed": base_changed,
            },
            "rule_statuses": rule_statuses,
        }

    # Precompute global policy host presence for env-restricted RBAC out_of_scope detection
    global_policy_pids: Set[str] = set()
    if is_env_restricted:
        for ah in all_hosts:
            ah_desired = (desired_meta_map.get(ah["name"]) or {}).get("desired_policies") or {}
            global_policy_pids.update(ah_desired.keys())
            ah_snap = ah.get("applied_policies") if isinstance(ah.get("applied_policies"), dict) else {}
            ah_pols = ah_snap.get("policies") if isinstance(ah_snap.get("policies"), dict) else {}
            global_policy_pids.update(ah_pols.keys())

    # Disabled policies have no desired rules. Resolve their declared targets too,
    # so an in-scope disabled policy stays editable even before its first deployment.
    match_visible = _match_hosts_fn(hosts)

    def visible_target(policy: Dict[str, Any], side: str) -> bool:
        kind, value = policy[side + "_type"], policy[side + "_value"]
        if kind == "env":
            return bool(set(_split_vals(value)).intersection(allowed_envs or []))
        return bool(match_visible(kind, value))

    # Per-policy deployment coverage
    policy_sync: Dict[str, Dict[str, Any]] = {}
    total_enabled_policies = 0
    synced_policies = 0
    pending_policies = 0

    for p in policies:
        pid_s = str(p["id"])
        enabled = bool(p.get("enabled", True))
        entries: List[Dict[str, Any]] = []
        synced_c = outdated_c = not_applied_c = drift_c = unknown_c = stale_c = 0

        if enabled:
            for h in hosts:
                hname = h["name"]
                hs = host_sync[hname]
                desired_pols = (desired_meta_map.get(hname) or {}).get("desired_policies") or {}
                applied_snap = h.get("applied_policies") if isinstance(h.get("applied_policies"), dict) else {}
                applied_pols = applied_snap.get("policies") if isinstance(applied_snap.get("policies"), dict) else {}

                if pid_s in desired_pols:
                    dp = desired_pols[pid_s]
                    if hs["sync_status"] == "drift":
                        st = "drift"
                        drift_c += 1
                    elif hs["sync_status"] == "never_applied":
                        st = "not_applied"
                        not_applied_c += 1
                    elif hs["sync_status"] == "unknown_baseline":
                        st = "unknown_baseline"
                        unknown_c += 1
                    else:
                        rs = hs["rule_statuses"].get(pid_s)
                        if rs == "synced":
                            st = "synced"
                            synced_c += 1
                        elif rs == "modified":
                            st = "outdated"
                            outdated_c += 1
                        else:
                            st = "not_applied"
                            not_applied_c += 1
                    entries.append({
                        "name": hname,
                        "ip": h["ip"],
                        "env_code": h["env_code"],
                        "role": dp.get("role", "dst"),
                        "status": st,
                        "health_status": h.get("health_status") or "unknown",
                        "applied_at": h.get("applied_at"),
                        "applied_task_id": h.get("applied_task_id"),
                    })
                elif pid_s in applied_pols:
                    # Target scope narrowed: this host still has the policy live until re-applied
                    stale_c += 1
                    entries.append({
                        "name": hname,
                        "ip": h["ip"],
                        "env_code": h["env_code"],
                        "role": "stale_remove",
                        "status": "pending_remove",
                        "health_status": h.get("health_status") or "unknown",
                        "applied_at": h.get("applied_at"),
                        "applied_task_id": h.get("applied_task_id"),
                    })

            active_targets = len(entries) - stale_c
            pending_hosts = [e["name"] for e in entries if e["status"] != "synced"]
            all_target_hosts = [e["name"] for e in entries if e["role"] != "stale_remove"]
            if active_targets == 0 and stale_c == 0:
                p_status = "out_of_scope" if (is_env_restricted and pid_s in global_policy_pids) else "orphan"
            elif synced_c == active_targets and stale_c == 0:
                p_status = "synced"
                synced_policies += 1
            elif synced_c > 0:
                p_status = "partial"
                pending_policies += 1
            elif outdated_c > 0 or stale_c > 0:
                p_status = "outdated"
                pending_policies += 1
            elif drift_c > 0:
                p_status = "drift"
                pending_policies += 1
            elif unknown_c > 0:
                p_status = "unknown_baseline"
                pending_policies += 1
            else:
                p_status = "not_applied"
                pending_policies += 1

            if p_status != "out_of_scope":
                total_enabled_policies += 1
            policy_sync[pid_s] = {
                "policy_id": p["id"],
                "enabled": True,
                "status": p_status,
                "total_targets": active_targets,
                "synced_count": synced_c,
                "outdated_count": outdated_c,
                "not_applied_count": not_applied_c,
                "drift_count": drift_c,
                "unknown_baseline_count": unknown_c,
                "stale_count": stale_c,
                "pending_count": len(pending_hosts),
                "pending_hosts": pending_hosts,
                "all_target_hosts": all_target_hosts,
                "hosts": entries,
            }
        else:
            # Disabled policy: check if any host still has it applied live
            for h in hosts:
                hname = h["name"]
                applied_snap = h.get("applied_policies") if isinstance(h.get("applied_policies"), dict) else {}
                applied_pols = applied_snap.get("policies") if isinstance(applied_snap.get("policies"), dict) else {}
                if pid_s in applied_pols:
                    stale_c += 1
                    entries.append({
                        "name": hname,
                        "ip": h["ip"],
                        "env_code": h["env_code"],
                        "role": "stale_active",
                        "status": "pending_disable",
                        "health_status": h.get("health_status") or "unknown",
                        "applied_at": h.get("applied_at"),
                        "applied_task_id": h.get("applied_task_id"),
                    })
            pending_hosts = [e["name"] for e in entries]
            if is_env_restricted and not stale_c and not (
                visible_target(p, "dst") or (p["direction"] == "bidirectional" and visible_target(p, "src"))
            ):
                policy_sync[pid_s] = {"status": "out_of_scope"}
                continue
            if stale_c > 0:
                pending_policies += 1
            policy_sync[pid_s] = {
                "policy_id": p["id"],
                "enabled": False,
                "status": "pending_disable" if stale_c > 0 else "disabled",
                "total_targets": 0,
                "synced_count": 0,
                "outdated_count": 0,
                "not_applied_count": 0,
                "drift_count": 0,
                "unknown_baseline_count": 0,
                "stale_count": stale_c,
                "pending_count": len(pending_hosts),
                "pending_hosts": pending_hosts,
                "all_target_hosts": [],
                "hosts": entries,
            }

    res = {
        "hosts": host_sync,
        "policies": policy_sync,
        "baseline_ssh": {
            "total_targets": len(hosts),
            "synced_count": baseline_synced,
            "pending_count": len(baseline_pending),
            "pending_hosts": baseline_pending,
        },
        "summary": {
            **counts,
            "pending_host_names": pending_host_names,
            "total_enabled_policies": total_enabled_policies,
            "synced_policies": synced_policies,
            "pending_policies": pending_policies,
        },
    }
    if use_cache and db_key is not None:
        # Expiry happens without a SQLite write. Stop reusing this result at the
        # first visible expiration, even on a completely idle console.
        expires_at = min((t for ips in block_expirations.values() for t in ips.values()), default=None)
        with _CACHE_LOCK:
            for k in [k for k in _SYNC_CACHE if k[0] != db_key]:
                _SYNC_CACHE.pop(k, None)
            _SYNC_CACHE[(db_key, env_key)] = (expires_at, res)
        return copy.deepcopy(res)
    return res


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
        if p["src_type"] in ("env", "host", "tag"):
            src_hosts = match_hosts(p["src_type"], p["src_value"])
            if not src_hosts:
                issues.append({
                    "type": "orphan", "severity": "warning", "policy_id": p["id"], "policy_name": p["name"],
                    "message": f"孤儿策略：源 {p['src_type']}={p['src_value']} 未匹配到任何服务器",
                })
            elif p.get("same_env_only") and dst_hosts:
                src_envs = {h["env_code"] for h in src_hosts}
                dst_envs = {h["env_code"] for h in dst_hosts}
                if not (src_envs & dst_envs):
                    issues.append({
                        "type": "orphan", "severity": "warning", "policy_id": p["id"], "policy_name": p["name"],
                        "message": "无效策略：勾选了「仅限同环境」，但源与目标所属环境无任何交集，不会生成任何生效规则",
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
            lo_ports = lo.get("ports", [])
            proto_cov = hi["proto"] == "any" or hi["proto"] == lo["proto"]
            port_cov = hi["proto"] == "any" or _ports_covered(hi.get("ports", []), lo_ports)
            same_env_cov = (not bool(hi.get("same_env_only"))) or bool(lo.get("same_env_only"))
            if not (proto_cov and port_cov and same_env_cov):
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

    # Step 1.5: Active emergency blocklist (@blocklist4 / @blocklist6 runs before baseline SSH & policies)
    active_blocks = db.get_active_blocked_entries(dst_host["name"], dst_host["env_code"])
    for blk in active_blocks:
        bip = (blk.get("ip") or "").strip()
        if bip and (bip == src_ip_real or _ip_in_cidrs(src_ip_real, [bip])):
            steps.append({
                "stage": "应急黑名单 (@blocklist)",
                "detail": f"源 IP {src_ip_real} 在有效封禁期内（原因：{blk.get('reason') or '应急封禁'}），早于 SSH 基线及业务规则直接丢弃",
            })
            return {
                "verdict": "DENY",
                "matched_rule": {"id": None, "priority": -1, "name": "emergency-blocklist", "action": "deny"},
                "src_host": src_host["name"] if src_host else src_ip_real,
                "dst_host": dst_host["name"],
                "reason": f"命中应急封禁黑名单（{bip}）",
                "steps": steps,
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
        if p_src_type == "env":
            vals = _split_vals(p_src_val)
            if same_env:
                vals = [v for v in vals if v == dst_host["env_code"]]
            if src_host and src_host["env_code"] in vals:
                return True
            # Also match environment CIDRs even if src_ip is not individually registered as a host
            env_cidrs: List[str] = []
            for v in vals:
                env_cidrs.extend(fw_zones.get(f"env_{_slug(v)}", []))
            return _ip_in_cidrs(src_ip_real, env_cidrs)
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
        raw_ports = p.get("ports", [])
        proto_ok = (p_proto == "any") or (p_proto == proto.lower())
        port_ok = (p_proto == "any") or (not raw_ports) or _port_in_specs(int(port), raw_ports)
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


