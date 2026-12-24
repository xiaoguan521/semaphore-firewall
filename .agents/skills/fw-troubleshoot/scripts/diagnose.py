"""Local evidence only. Emit allowlisted facts, never raw commands' output or environment."""
import argparse
import datetime
import http.client
import io
import ipaddress
import json
import os
import re
import subprocess
import sys

LABELS = {"ok": "已采集", "warn": "需核对", "unknown": "无法核实"}
MODES = {"host": "目标宿主机", "console": "控制台管理机", "docker": "Docker 宿主机"}
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")


def collect(*args):
    # Avoid inheriting proxy, remote Docker context, credentials or pager settings.
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
           "LC_ALL": "C", "SYSTEMD_COLORS": "0", "HOME": "/nonexistent"}
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=env, timeout=5, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, "命令超时"
    except FileNotFoundError:
        return None, "缺少命令 " + args[0]
    except OSError:
        return None, "命令无法执行"
    err = p.stderr.decode("utf-8", errors="replace").lower()
    if any(s in err for s in ("permission denied", "not permitted", "access denied",
                              "insufficient permissions", "not seeing messages")):
        return None, "权限不足"
    if p.returncode:
        if args[0] == "nft" and args[-1] == "fw_managed" and "no such file or directory" in err:
            return None, "未找到 fw_managed 表"
        if "no such object" in err or "no such container" in err:
            return None, "未找到容器"
        return None, "命令失败（退出码 %d）" % p.returncode
    return p.stdout.decode("utf-8", errors="replace").strip(), ""


def address(value):
    if "%" in value:
        raise ValueError("请使用不含接口名的 IP 地址")
    return ipaddress.ip_address(value)


def parse_args(argv):
    parser = argparse.ArgumentParser(description="只读诊断，默认输出脱敏摘要。不会执行下发或修复。")
    sub = parser.add_subparsers(dest="mode")
    for mode, name in MODES.items():
        p = sub.add_parser(mode, description=name + "只读诊断")
        p.add_argument("--json", action="store_true", help="输出可在控制台本地查看的 JSON")
        if mode == "host":
            p.add_argument("ip", nargs="?", type=lambda ip: address(ip) if ip else None,
                           help="兼容旧用法，日志中任一端的 IP")
            p.add_argument("legacy_port", nargs="?", type=int, help="兼容旧用法，目标端口")
            p.add_argument("--src", type=address, help="实际源 IP")
            p.add_argument("--dst", type=address, help="实际目标 IP")
            p.add_argument("--proto", choices=["tcp", "udp"], type=str.lower, help="传输协议")
            p.add_argument("--port", type=int, help="目标端口")
            p.add_argument("--minutes", type=int, default=15, help="日志时间窗口 1–1440 分钟，默认 15")
        else:
            p.add_argument("--container", default="fw-console" if mode == "console" else None,
                           help="本地容器名或 ID")
            if mode == "console":
                p.add_argument("--port", type=int, default=3001, help="控制台回环地址端口，默认 3001")
    a = parser.parse_args(argv)
    if not a.mode:
        parser.error("请选择诊断类型")
    if a.mode == "host":
        if a.ip is not None and (a.src is not None or a.dst is not None):
            parser.error("位置 IP 与 --src、--dst 不能混用")
        if a.legacy_port is not None:
            if a.port is not None:
                parser.error("只能指定一个端口")
            a.port = a.legacy_port
        if not 1 <= a.minutes <= 1440:
            parser.error("日志范围为 1–1440 分钟")
    elif a.container is not None and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", a.container):
        parser.error("无效容器名")
    if getattr(a, "port", None) is not None and not 1 <= a.port <= 65535:
        parser.error("端口范围为 1–65535")
    return a


class Report:
    def __init__(self, mode):
        self.mode = mode
        self.rows = []

    def add(self, status, item, detail, next_step=""):
        self.rows.append(dict(status=status, item=item, detail=detail, next=next_step))

    def get(self, title, *cmd):
        data, error = collect(*cmd)
        if error:
            self.add("unknown", title, error, "核对本机工具、服务及授权后补采。")
        return data

    def finish(self, as_json):
        partial = any(r["status"] == "unknown" for r in self.rows)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        if as_json:
            print(json.dumps(dict(schema="fw-diagnose/v1", mode=self.mode, time=now,
                                  partial=partial, checks=self.rows), ensure_ascii=False))
        else:
            print("%s · %s · 只读摘要" % (MODES[self.mode], now))
            print("需核对 %d 项，无法核实 %d 项。已采集不代表业务正常。" %
                  (sum(r["status"] == "warn" for r in self.rows), sum(r["status"] == "unknown" for r in self.rows)))
            for r in self.rows:
                print("[%s] %s  %s" % (LABELS[r["status"]], r["item"], r["detail"]))
                if r["next"]:
                    print("  → " + r["next"])
            print("部分项目无法核实，请按提示补查。" if partial else "已完成采集。请结合原业务请求验证。")
        return int(partial)


def service(report, unit):
    name = unit if "." in unit else unit + ".service"
    raw = report.get(unit, "systemctl", "show", "--no-pager", "-p", "LoadState", "-p", "ActiveState",
                     "-p", "UnitFileState", name)
    if raw is None:
        return
    props = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    active = props.get("ActiveState")
    if props.get("LoadState") == "not-found":
        report.add("warn" if unit in ("docker", "fw-managed") else "ok", unit, "未找到单元")
    elif active not in ("active", "inactive", "failed", "activating", "deactivating", "reloading"):
        report.add("unknown", unit, "状态无法解析")
    elif unit == "fw-rollback.timer" and active == "active":
        report.add("warn", unit, "回滚计时器正在运行", "保留现有会话，在目标机核对到期时间和任务日志。")
    elif active == "active" and unit in ("ufw", "firewalld"):
        report.add("warn", unit, "检测到同时运行的防火墙", "核对实际规则及冲突，勿自动停服务。")
    elif unit == "fw-managed" and props.get("UnitFileState") in ("disabled", "masked"):
        report.add("warn", unit, "开机加载未启用", "单独核实内核表和下发记录，勿通过重启验证。")
    else:
        issue = active == "failed" or (unit == "docker" and active != "active")
        report.add("warn" if issue else "ok", unit, active)


def log_matches(line, a):
    if "fw_managed drop:" not in line:
        return False
    fields = dict(re.findall(r"\b(SRC|DST|PROTO|DPT)=([^\s]+)", line.split("fw_managed drop:", 1)[1]))
    try:
        src, dst = address(fields["SRC"]), address(fields["DST"])
    except (KeyError, ValueError):
        return False
    return ((a.src is None or a.src == src) and (a.dst is None or a.dst == dst)
            and (a.ip is None or a.ip in (src, dst))
            and (not a.proto or fields.get("PROTO", "").lower() == a.proto)
            and (not a.port or fields.get("DPT") == str(a.port)))


def logs(report, a):
    since = (datetime.datetime.now() - datetime.timedelta(minutes=a.minutes)).strftime("%Y-%m-%d %H:%M:%S")
    data, error = collect("journalctl", "-k", "--since", since, "-n", "1000", "--no-pager", "-q")
    source = "journalctl"
    if error or not data or data == "-- No entries --":
        data, fallback = collect("dmesg", "--since", since)
        source = "dmesg"
        if fallback or not data:
            report.add("unknown", "丢弃日志", "journalctl %s，dmesg %s" % (error or "无数据", fallback or "无数据"),
                       "核对内核日志读取权限、故障时间和日志开关。")
            return
    lines = data.splitlines()[-1000:]
    count = sum(log_matches(line, a) for line in lines)
    detail = "%s 近 %d 分钟末尾 %d 行，匹配 %d 条" % (source, a.minutes, len(lines), count)
    report.add("warn" if count else "ok", "丢弃日志", detail,
               "对照复现时间、处理链和规则计数，匹配记录不能单独定因。" if count
               else "当前样本没有匹配。日志限速、关闭或临时封禁都可能没有记录。")


def port_in(spec, port):
    for token in spec.strip("{} ").split(","):
        ends = token.strip().split("-")
        if not all(end.isdigit() for end in ends):
            return True  # Unsupported syntax stays a candidate.
        if int(ends[0]) <= port <= int(ends[-1]):
            return True
    return False


def candidate(line, a):
    # Parse only the selectors emitted by fw_managed.nft.j2. A candidate
    # is NOT a verdict: rule order, conntrack, NAT and other tables still matter.
    src = a.src if a.src is not None else a.ip
    saddr = re.search(r"\b(ip6?) saddr ([a-fA-F0-9:./]+)(?=\s)", line)
    if src is not None and saddr:
        try:
            if src not in ipaddress.ip_network(saddr.group(2), strict=False):
                return False
        except ValueError:
            pass
    transport = re.search(r"\b(tcp|udp) dport (\{[^}]+\}|\d+(?:-\d+)?)", line)
    proto = transport or re.search(r"\bmeta l4proto (tcp|udp|6|17)\b", line)
    if a.proto and proto and proto[1] not in (a.proto, "6" if a.proto == "tcp" else "17"):
        return False
    return not (a.port and transport and not port_in(transport.group(2), a.port))


def table(report, a):
    raw, error = collect("nft", "-n", "list", "table", "inet", "fw_managed")
    if error:
        report.add("unknown" if error != "未找到 fw_managed 表" else "warn", "规则表", error,
                   "确认目标宿主机、所在网络命名空间、权限和上次下发任务。")
        return
    if not re.search(r"(?m)^table inet fw_managed\s*\{", raw):
        report.add("unknown", "规则表", "无法解析表内容", "在目标宿主机核对 nft 输出。")
        return
    src = a.src if a.src is not None else a.ip
    for family in (4, 6):
        block = re.search(r"(?ms)^\s*set blocklist%d\s*\{(.*?)^\s*\}" % family, raw)
        if not block:
            report.add("warn", "blocklist%d" % family, "缺少临时集合", "对照当前模板和下发版本。")
        elif src is not None and family == src.version:
            values = re.search(r"elements\s*=\s*\{(.*?)\}", block.group(1), re.S)
            if "elements" in block.group(1) and not values:
                report.add("unknown", "临时封禁", "集合无法解析")
                continue
            try:
                found = bool(values and any(address(v.split()[0]) == src for v in values.group(1).split(",") if v.strip()))
            except ValueError:
                report.add("unknown", "临时封禁", "请直接核对集合")
                continue
            report.add("warn" if found else "ok", "临时封禁", "指定源地址在集合内" if found else "集合未包含指定源地址",
                       "核实来源和剩余有效期。使用新连接验证。" if found else "")
    for name in ("input", "forward"):
        chain = re.search(r"(?ms)^\s*chain %s\s*\{(.*?)^\s*\}" % name, raw)
        if not chain:
            report.add("warn", name, "未找到链", "核对当前内核表、镜像版本与该机下发记录。")
            continue
        body = chain.group(1)
        policy = re.search(r"\bpolicy (accept|drop)\b", body)
        if not policy or not re.search(r"\bhook " + name + r"\b", body):
            report.add("warn", name, "链挂载点或默认策略异常", "与当前模板对比。")
        else:
            report.add("warn" if name == "forward" and policy[1] != "accept" else "ok",
                       name, "policy " + policy[1])
        matches = []
        for line in body.splitlines():
            rule = re.search(r'\bcounter packets (\d+) bytes \d+ (accept|drop) comment "([^"]+)"', line)
            if rule and candidate(line, a):
                pid = re.match(r"p(\d+)-", rule[3])
                label = "ID " + pid[1] if pid else ("SSH 基线" if rule[3] == "ssh-from-mgmt" else "内置或其他")
                matches.append("%s %s ×%s" % (label, rule[2], rule[1]))
        report.add("ok", name + " 候选规则", "共 %d 条，按链顺序列出前 8 条。%s" %
                   (len(matches), "、".join(matches[:8])), "只含可识别的计数规则。比较新连接前后增量，不能当作最终裁决。")


def listeners(report, a):
    data = report.get("本机监听", "ss", "-H", "-lntu")
    if data is None:
        return
    bound = []
    for line in data.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] not in ([a.proto] if a.proto else ["tcp", "udp"]):
            continue
        local, _, port = fields[4].rpartition(":")
        if port == str(a.port):
            bound.append(local.strip("[]").split("%")[0])
    detail, status = "未发现匹配端口", "warn"
    if bound:
        try:
            addresses = [address(ip) for ip in bound if ip != "*"]
            if "*" in bound or any(ip.is_unspecified for ip in addresses):
                detail, status = "存在通配地址监听，请核对地址族", "ok"
            elif all(ip.is_loopback for ip in addresses):
                detail = "仅发现回环地址监听"
            elif a.dst and a.dst not in addresses:
                detail = "端口存在监听，绑定地址与目标不符"
            else:
                detail, status = "存在匹配端口", "ok"
        except ValueError:
            detail, status = "存在匹配端口，无法核实绑定地址", "unknown"
    report.add(status, "本机监听", detail, "核对服务绑定地址，DNAT 转发不一定有本地监听。")


def host(report, a):
    service(report, "fw-rollback.timer")
    table(report, a)
    logs(report, a)
    if a.port:
        listeners(report, a)
    for unit in ("fw-managed", "firewalld", "ufw"):
        service(report, unit)


def inspect_container(report, name):
    fmt = "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.HostConfig.NetworkMode}}"
    data = report.get("本地容器", *DOCKER, "container", "inspect", "--format", fmt, name)
    if data is None:
        return None
    f = data.split()
    if (len(f) != 3 or f[0] not in ("created", "running", "restarting", "paused", "exited", "dead", "removing")
            or f[1] not in ("none", "healthy", "starting", "unhealthy")):
        report.add("unknown", "本地容器", "状态无法解析")
        return None
    mode = f[2] if f[2] in ("host", "none", "default", "bridge") else "自定义或共享网络"
    report.add("ok" if f[0] == "running" and f[1] in ("none", "healthy") else "warn",
               "本地容器", "运行状态 %s，健康检查 %s，网络 %s" % (f[0], f[1], mode))
    return mode


def console(report, a):
    service(report, "docker")
    inspect_container(report, a.container)
    conn = http.client.HTTPConnection("127.0.0.1", a.port, timeout=3)
    try:
        conn.request("GET", "/api/ping")
        response = conn.getresponse()
        body = json.loads(response.read(1024))
        if response.status == 200 and isinstance(body, dict) and body.get("ok") is True:
            report.add("ok", "本机健康接口", "回环地址响应正常", "浏览器仍打不开时检查访问地址、隧道、反代和登录会话。")
        else:
            report.add("warn", "本机健康接口", "响应与预期不符", "核对服务和端口，区分 Semaphore 与 fw-console。")
    except (ValueError, OSError, http.client.HTTPException):
        report.add("warn", "本机健康接口", "无法获得预期的 JSON 响应", "核实容器、端口及启动日志。默认端口 3001。")
    finally:
        conn.close()


def docker(report, a):
    service(report, "docker")
    service(report, "firewalld")
    mode = inspect_container(report, a.container) if a.container else None
    live = report.get("Live Restore", *DOCKER, "info", "--format", "{{.LiveRestoreEnabled}}")
    if live is not None:
        if live not in ("true", "false"):
            report.add("unknown", "Live Restore", "状态无法解析")
        else:
            report.add("ok", "Live Restore", "已启用" if live == "true" else "未启用", "重启可能影响业务，先确认影响与授权。")
    if mode in ("host", "none"):
        report.add("ok", "网络模式", "host 使用宿主机网络" if mode == "host" else "none 默认没有外部网络",
                   "此模式不以 Docker 网桥和地址转换为必要条件。")
        return
    forward = report.get("IPv4 转发", "sysctl", "-n", "net.ipv4.ip_forward")
    if forward is not None:
        report.add("ok" if forward == "1" else "warn", "IPv4 转发", "已开启" if forward == "1" else "未确认开启")
    links = report.get("容器网桥", "ip", "-br", "addr")
    if links is not None:
        count = sum(bool(re.match(r"^(docker|br-|cni|flannel|cali)", l)) for l in links.splitlines())
        report.add("ok", "容器网桥", "按常见接口名称匹配到 %d 个，其他驱动需单独确认。" % count)
    tables, nft_error = collect("nft", "list", "tables")
    docker_nft = bool(tables and re.search(r"\btable ip6? docker-bridges\b", tables))
    if docker_nft:
        report.add("ok", "防火墙后端", "发现 Docker 原生 nftables 网桥表",
                   "按实际流量路径核对对应表，不能靠 iptables 链名判断。")
    else:
        report.add("ok" if not nft_error else "unknown", "原生网桥表", nft_error or "未见 docker-bridges，继续核对 iptables。")
        for title, args, marker in (
                ("iptables 转发", ("-S", "FORWARD"), r"\bDOCKER\b"),
                ("IPv4 地址转换", ("-t", "nat", "-S", "POSTROUTING"), r"\b(MASQUERADE|SNAT)\b")):
            rules = report.get(title, "iptables", *args)
            if rules is not None:
                report.add("ok", title, "发现相关规则" if re.search(marker, rules) else "未见常用规则标记",
                           "先核对网络驱动、后端和实际出口，不能单凭此项重启 Docker。")


def main(argv):
    a = parse_args(argv)
    report = Report(a.mode)
    {"host": host, "docker": docker, "console": console}[a.mode](report, a)
    return report.finish(a.json)


if __name__ == "__main__":
    if sys.version_info < (3, 6):
        print("Python 3.6+ required", file=sys.stderr)
        sys.exit(2)
    if sys.stdout.encoding.lower() != "utf-8":
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
    sys.exit(main(sys.argv[1:]))
