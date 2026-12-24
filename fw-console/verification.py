"""Plan directional checks from resolved host policy and evaluate fresh evidence only."""
import csv
import hashlib
import io
import ipaddress
import json
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from functools import lru_cache

import db
import engine

MODES = {"incremental": "增量验证", "environment": "环境验证", "policy": "策略验证", "full": "全量验证"}
MAX_CHECKS = 50000
MAX_RANGE = 32
STATUSES = {"fail": "异常", "unknown": "无法确认", "pass": "通过"}


def seed_baselines():
    db_plans = db.verification_plans()
    if any(h["applied_plan_sha"] and h["id"] not in db_plans for h in db.list_hosts()):
        db.seed_verification_plans(engine.compile_firewall_plan()["host_desired_meta"])


def _address(value):
    try:
        ip = ipaddress.ip_address(value)
        if "%" in value or ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
            return None
        return ip
    except ValueError:
        return None


@lru_cache(maxsize=8192)
def _network(cidr):
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return ()


def _matches(ip, cidrs):
    return any(c == "any" or (ip is not None and ip in _network(c)) for c in cidrs)


def _active_blocks(hosts):
    return {dst: {_address(ip) for ip in entries}
            for dst, entries in db.get_block_expirations_by_host(hosts).items()}


def _rules(plan, src_ip):
    if not plan:
        return []
    result = []
    if _matches(src_ip, plan["mgmt_cidrs"]):
        result.append(dict(name="ssh-from-mgmt", proto="tcp", ports=[plan["ssh_port"]], action="allow"))
    result.extend(r for r in plan["rules"] if _matches(src_ip, r["cidrs"]))
    return result


def _matches_port(rule, proto, port):
    return rule["proto"] in ("any", proto) and engine._port_in_specs(port, rule["ports"])


def _decision(plan, rules, proto, port):
    for r in rules:
        if _matches_port(r, proto, port):
            return r["action"], r["name"], r.get("policy_id"), r.get("policy_name")
    default = plan["default_policy"]
    return ("deny" if default == "drop" else "allow"), "default-" + default, None, None


def _services(rules, defaults, warnings, filters):
    # Broad rules are sampled only at configured service ports and policy boundaries.
    result = {("tcp", port) for port in defaults}
    for rule in rules:
        proto = rule["proto"]
        if proto == "any":
            warnings.add("任意协议规则按配置的 TCP 端口和相关策略端口验证，未覆盖其他协议。")
            continue
        if proto not in ("tcp", "udp"):
            raise ValueError("策略协议无效，请先核对访问策略")
        if not rule["ports"]:
            result.update((proto, p) for p in defaults)
        ranges = engine._parse_port_ranges(rule["ports"])
        if len(ranges) != len(rule["ports"]):
            raise ValueError("策略端口无效，请先核对访问策略")
        for lo, hi in ranges:
            if hi - lo + 1 <= MAX_RANGE:
                result.update((proto, p) for p in range(lo, hi + 1))
            else:
                warnings.add("超过 32 个端口的范围按两端、已配置端口和指定的范围内端口抽样。")
                result.update(((proto, lo), (proto, hi)))
                result.update((proto, p) for p in defaults | filters if lo <= p <= hi)
    return result


def _summary(rows):
    cells = {}
    counts = Counter(total=len(rows), allow=0, deny=0, tcp=0, udp=0, ready=0, **dict.fromkeys(STATUSES, 0))
    pairs = set()
    for r in rows:
        key = r["src_env"], r["dst_env"]
        cell = cells.setdefault(key, dict(src=key[0], dst=key[1], total=0, allow=0, deny=0,
                                         **dict.fromkeys(STATUSES, 0)))
        pairs.add((r["src"], r["dst"]))
        cell["total"] += 1
        counts[r["proto"]] += 1
        counts["ready"] += int(not r.get("skip"))
        for field in [r["expected"]] + ([r["status"]] if "status" in r else []):
            cell[field] += 1
            counts[field] += 1
    counts["pairs"] = len(pairs)
    return {"counts": dict(counts), "matrix": list(cells.values())}


def build(options, allowed_envs):
    """The API accepts selectors, never an address, inventory, command or expected verdict."""
    mode = options["mode"]
    scope = set(allowed_envs)
    all_hosts = db.list_hosts()
    hosts = [h for h in all_hosts if "*" in scope or h["env_code"] in scope]
    addresses = {h["name"]: _address(h["ip"]) for h in all_hosts}
    duplicates = Counter(addresses.values())
    envs = {e["code"]: e["name"] for e in db.list_environments() if "*" in scope or e["code"] in scope}
    if mode not in MODES or not scope:
        raise ValueError("请选择有效的验证方式和授权范围")
    if mode == "environment" and any(options.get(k) not in envs for k in ("src_env", "dst_env")):
        raise ValueError("请选择有权限的来源和目标环境")
    if mode == "policy" and not options.get("policy_id"):
        raise ValueError("请选择已启用的策略")
    if mode == "incremental":
        latest = max((h for h in hosts if h["applied_task_id"]),
                     key=lambda h: (h["applied_at"] or 0, h["applied_task_id"]), default=None)
        deployment = latest["applied_task_id"] if latest else None
    else:
        deployment = None
    settings = db.get_all_settings()
    defaults = {int(p) for p in engine._split_vals(settings.get("probe_ports", ""))
                if p.isdigit() and len(p) <= 5 and 1 <= int(p) <= 65535}
    ports = set(options.get("ports") or [])
    meta = engine.compile_firewall_plan()["host_desired_meta"]
    snapshots = db.verification_plans()
    blocks = _active_blocks(hosts)
    warnings, rows, involved = set(), [], set()
    missing, initial, changed_draft, untrusted = 0, 0, 0, 0
    for dst in hosts:
        d = dst["name"]
        if mode == "incremental" and (not deployment or dst["applied_task_id"] != deployment):
            continue
        desired = meta.get(d)
        if not desired or desired["endpoint"] != db.host_endpoint(dst):
            raise ValueError("主机信息已变化，请重新预览")
        record = snapshots.get(dst["id"])
        if record and (record["endpoint_version"] != dst["endpoint_version"]
                       or record["plan_sha"] != dst["applied_plan_sha"]
                       or record["task_id"] != dst["applied_task_id"]):
            raise ValueError("下发记录已变化，请重新预览")
        previous = None
        if mode == "incremental":
            if not record or record["previous_json"] is None:
                missing += 1
                continue
            previous = json.loads(record["previous_json"])
            initial += int(not previous)
        current = json.loads(record["current_json"]) if record else desired["verification_plan"]
        synced = desired["desired_plan_sha"] == dst["applied_plan_sha"]
        reason = ""
        if mode == "policy":
            # A named policy refers to its currently selected definition.
            current = desired["verification_plan"]
        if not synced and (not record or mode == "policy"):
            reason = "目标主机未同步，无法确认所选规则已下发"
        if dst["health_status"] == "drift":
            reason = "目标主机存在规则漂移，需复核实际配置"
        start = len(rows)
        blocked = blocks.get(d, set())
        for src in hosts:
            s = src["name"]
            if s == d:
                continue
            if mode == "environment":
                direction = options["src_env"], options["dst_env"]
                pair = src["env_code"], dst["env_code"]
                if pair != direction and not (options.get("both") and pair == direction[::-1]):
                    continue
            ip, target_ip = addresses[s], addresses[d]
            rules = _rules(current, ip)
            selected = [r for r in rules if r.get("policy_id") == options.get("policy_id")] if mode == "policy" else []
            if mode == "policy" and not selected:
                continue
            prior_rules = _rules(previous, ip)
            service_rules = selected if selected and all(r["ports"] for r in selected) else rules + prior_rules
            services = _services(service_rules, defaults, warnings, ports)
            for proto, port in sorted(services):
                if ports and port not in ports:
                    continue
                if selected and not any(_matches_port(r, proto, port) for r in selected):
                    continue
                decision = _decision(current, rules, proto, port)
                before = _decision(previous, prior_rules, proto, port) if previous else None
                if before and before[:3] == decision[:3]:
                    continue
                if len(rows) >= MAX_CHECKS:
                    raise ValueError("验证项超过 50,000，请按环境、策略或配置端口缩小范围")
                skip = reason
                if not ip or not target_ip or ip.version != target_ip.version:
                    skip = "主机地址无效、地址族不同或不是可验证的单播地址"
                elif duplicates[ip] > 1 or duplicates[target_ip] > 1:
                    skip = "主机地址重复，无法确认实际端点"
                elif proto != "tcp":
                    skip = "UDP 需使用实际业务请求与响应验证"
                if ip and ip in blocked:
                    decision = "deny", "emergency-blocklist", None, None
                involved.update((s, d))
                rows.append(dict(src=s, dst=d, src_env=src["env_code"], dst_env=dst["env_code"],
                                 proto=proto, port=port, expected=decision[0], rule=decision[1],
                                 policy_id=decision[2], policy_name=decision[3],
                                 before=before[0] if before else None, previous_rule=before[1] if before else None,
                                 skip=skip))
        if len(rows) > start and record and not synced and mode != "policy":
            changed_draft += 1
        if len(rows) > start and reason:
            untrusted += 1
    if missing:
        warnings.add(f"{missing} 台目标主机缺少下发前记录，已排除。可用环境、单策略或全量验证，无需重新下发。")
    if initial:
        warnings.add(f"{initial} 台目标主机首次建表，按新建入站关系验证。")
    if changed_draft:
        warnings.add(f"{changed_draft} 台目标主机有待下发修改，本次仍按已下发规则判断。")
    if untrusted:
        warnings.add(f"{untrusted} 台目标主机没有可信的同步记录或存在漂移，对应项目标为无法确认。")
    if any(r["proto"] == "udp" for r in rows):
        warnings.add("UDP 项在报告中标为无法确认，不发送模拟业务数据。")
    if not rows:
        if mode == "incremental" and not deployment:
            warnings.add("没有下发记录，可选择其他验证方式。")
        elif not missing:
            warnings.add("当前范围没有匹配的主机对或端口变更。" if mode == "incremental" else
                         "没有匹配的受管主机对和端口，请核对授权、策略与筛选条件。")
    endpoints = {h["name"]: {**db.host_endpoint(h), "applied_plan_sha": h["applied_plan_sha"],
                              "applied_task_id": h["applied_task_id"]} for h in hosts if h["name"] in involved}
    codes = sorted({h["env_code"] for h in endpoints.values()})
    info = dict(mode=mode, options=options, deployment_id=deployment,
                environments={k: envs.get(k, k) for k in codes}, warnings=sorted(warnings),
                ports=sorted({r["port"] for r in rows}), **_summary(rows))
    digest = hashlib.sha256()
    for obj in (info, endpoints, rows):
        digest.update(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
    info["plan_id"] = digest.hexdigest()
    return {"preview": info, "rows": rows, "endpoints": endpoints,
            "blocks": {(addresses[r["src"]], r["dst"]): r["rule"] == "emergency-blocklist"
                       for r in rows if not r["skip"]},
            "drift": {h["name"] for h in hosts if h["name"] in involved and h["health_status"] == "drift"}}


def check_current(plan):
    hosts = {h["name"]: h for h in db.list_hosts()}
    for name, ep in plan["endpoints"].items():
        if name not in hosts or any(hosts[name][k] != v for k, v in ep.items()):
            raise ValueError("主机或下发记录已变化，请重新预览")
        if (hosts[name]["health_status"] == "drift") != (name in plan["drift"]):
            raise ValueError("主机的规则漂移状态已变化，请重新预览")
    blocks = _active_blocks([hosts[n] for n in plan["endpoints"]])
    for (ip, dst), expected in plan["blocks"].items():
        if (ip in blocks.get(dst, ())) != expected:
            raise ValueError("验证期间应急封禁已变化，请重新预览")


def evaluate(plan, run_phase, task_id, started):
    """Correlate listener, a new connection and subsequent DROP log within one task."""
    rows, endpoints = [r.copy() for r in plan["rows"]], plan["endpoints"]
    ips = {name: str(_address(h["ip"])) for name, h in endpoints.items()}
    targets = defaultdict(set)
    for r in rows:
        if not r["skip"]:
            targets[r["dst"]].add(r["port"])

    def phase(name, data):
        return run_phase(name, data) if data else {}

    prepared = phase("prepare", {d: {"ip": ips[d], "ports": sorted(ports)} for d, ports in targets.items()})
    listeners, cursors = {}, {}
    for d in targets:
        info = prepared.get(d)
        if not isinstance(info, dict) or not isinstance(info.get("ports"), list):
            continue
        listeners[d] = {p for p in info["ports"] if type(p) is int and p in targets[d]}
        cursor = info.get("cursor")
        if isinstance(cursor, str) and re.fullmatch("[A-Za-z0-9;=_.:-]{1,512}", cursor):
            cursors[d] = cursor

    checks = defaultdict(list)
    for idx, r in enumerate(rows):
        dst = r["dst"]
        skip = r["skip"]
        if not skip:
            if dst not in listeners:
                skip = "无法核实目标监听，请检查 SSH、提权和 ss"
            elif r["port"] not in listeners[dst]:
                skip = "未发现目标地址上的 TCP 监听，请核对服务和端口映射"
            else:
                checks[r["src"]].append([idx, ips[dst], r["port"]])
        r.update(status="unknown", observed="unconfirmed", evidence=skip or "未收到来源主机结果，请检查 SSH 和 Python")
    actual = phase("connect", {s: {"ip": ips[s], "checks": items} for s, items in checks.items()})
    verify = defaultdict(list)
    for s, items in checks.items():
        results = actual.get(s)
        if not isinstance(results, list):
            continue
        valid = {i for i, _, _ in items}
        for item in results:
            if not isinstance(item, list) or len(item) != 3:
                continue
            i, state, sport = item
            if type(i) is not int or i not in valid or type(sport) is not int or not 0 <= sport <= 65535:
                continue
            valid.remove(i)
            r = rows[i]
            d = r["dst"]
            if state == "open" and sport:
                r.update(status="pass" if r["expected"] == "allow" else "fail",
                         observed="allow", evidence="从指定来源新建 TCP 连接成功")
            elif state == "timeout" and sport:
                r.update(evidence="连接超时，未取得本次连接对应的拦截日志")
                if d in cursors:
                    verify[d].append([i, ips[s], sport, r["port"]])
            elif state == "refused":
                r.update(evidence="连接被拒绝，请核对监听与其他防火墙")
            elif state == "budget":
                r.update(evidence="单机验证超时，请缩小范围重试")
            else:
                r.update(evidence="无法建立连接，请检查来源地址绑定和路由")

    dropped = phase("drops", {d: {"ip": ips[d], "cursor": cursors[d], "checks": items}
                              for d, items in verify.items()})
    for d, items in verify.items():
        matched = dropped.get(d)
        if not isinstance(matched, list):
            continue
        evidence = {idx for idx in matched if type(idx) is int}
        for i, _, _, _ in items:
            if i in evidence:
                r = rows[i]
                r.update(status="pass" if r["expected"] == "deny" else "fail", observed="deny",
                         evidence="目标仍在监听，本次连接五元组匹配 fw_managed 入站丢弃日志")
    counts = _summary(rows)
    for row in rows:
        del row["skip"]
    return {**plan["preview"], **counts, "schema": "fw-verification/v1", "task_id": task_id,
            "started_at": started, "finished_at": int(time.time()), "details": rows,
            "hosts": {k: {"ip": v["ip"], "env": v["env_code"], "deployment_id": v["applied_task_id"]}
                      for k, v in endpoints.items()}}


def as_csv(report):
    """Excel-compatible, including user-defined names which could start a formula."""
    def cell(value):
        if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value
        return value

    labels = {"allow": "放行", "deny": "拒绝", "unconfirmed": "无法确认", None: ""}
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    timestamp = datetime.fromtimestamp(report["finished_at"], timezone.utc).isoformat()
    writer.writerow(["任务", "完成时间 (UTC)", "验证方式", "源环境", "源主机", "源IP", "目标环境", "目标主机", "目标IP", "目标下发任务",
                     "协议", "端口", "原预期", "预期", "实际", "判定", "策略ID", "策略名称", "原命中规则", "预期命中规则", "依据"])
    for r in report["details"]:
        src, dst = report["hosts"][r["src"]], report["hosts"][r["dst"]]
        writer.writerow(map(cell, [report["task_id"], timestamp, MODES[report["mode"]], r["src_env"], r["src"], src["ip"],
                                   r["dst_env"], r["dst"], dst["ip"], dst["deployment_id"], r["proto"], r["port"],
                                   labels[r["before"]], labels[r["expected"]], labels[r["observed"]],
                                   STATUSES[r["status"]], r["policy_id"], r["policy_name"], r["previous_rule"],
                                   r["rule"], r["evidence"]]))
    return output.getvalue().encode("utf-8-sig")
