import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import db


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


