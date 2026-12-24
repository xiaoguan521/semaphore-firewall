"""Fixed, read-only verification steps. Python 3.6+ on managed Linux hosts."""
import concurrent.futures
import errno
import ipaddress
import json
import re
import socket
import subprocess
import sys
import time


def read(*argv):
    try:
        return subprocess.check_output(argv, stderr=subprocess.DEVNULL, timeout=8).decode("utf-8", "replace")
    except (subprocess.SubprocessError, OSError):
        return None


def listeners(ip):
    addr = ipaddress.ip_address(ip)
    output = read("ss", "-H", "-lnt", "-%d" % addr.version)
    if output is None:
        return None
    ports = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            local, port = parts[3].rsplit(":", 1)
            local = local.strip("[]").split("%")[0]
            if local == "*" or ipaddress.ip_address(local).is_unspecified or ipaddress.ip_address(local) == addr:
                ports.add(int(port))
        except ValueError:
            continue
    return ports


def prepare(data):
    ports = listeners(data["ip"])
    log = read("journalctl", "-k", "-n", "1", "--no-pager", "--show-cursor") or ""
    cursor = re.search(r"^-- cursor: (\S+)$", log, re.M)
    return {"ports": None if ports is None else sorted(ports.intersection(data["ports"])),
            "cursor": cursor.group(1) if cursor else ""}


def connect(data):
    source = ipaddress.ip_address(data["ip"])
    deadline = time.monotonic() + 55

    def attempt(entry):
        index, peer, port = entry
        if time.monotonic() >= deadline:
            return [index, "budget", 0]
        try:
            with socket.socket(socket.AF_INET6 if source.version == 6 else socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1)
                s.bind((str(source), 0))
                sport = s.getsockname()[1]
                rc = s.connect_ex((str(ipaddress.ip_address(peer)), port))
                if rc == 0:
                    state = "open"
                elif rc in (errno.ETIMEDOUT, errno.EAGAIN, errno.EWOULDBLOCK):
                    state = "timeout"
                elif rc == errno.ECONNREFUSED:
                    state = "refused"
                else:
                    state = "error"
                return [index, state, sport]
        except (OSError, ValueError):
            return [index, "error", 0]

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(attempt, data["checks"]))


def drops(data):
    # Only return IDs with a new local input log and the same five-tuple.
    ports = listeners(data["ip"])
    if not ports or not data["cursor"]:
        return []
    wanted = {(src, sport, port): idx for idx, src, sport, port in data["checks"] if port in ports}
    log = read("journalctl", "-k", "--after-cursor=" + data["cursor"], "-n", "3000", "-o", "cat", "--no-pager")
    matches = set()
    for line in (log or "").splitlines():
        if "fw_managed drop: " not in line:
            continue
        fields = dict(re.findall(r"(?:^|\s)(SRC|DST|SPT|DPT|PROTO|OUT)=(\S*)", line))
        if fields.get("PROTO") != "TCP" or fields.get("OUT") != "":
            continue
        try:
            if str(ipaddress.ip_address(fields["DST"])) != data["ip"]:
                continue
            key = (str(ipaddress.ip_address(fields["SRC"])), int(fields["SPT"]), int(fields["DPT"]))
            if key in wanted:
                matches.add(wanted[key])
        except (KeyError, ValueError):
            continue
    return sorted(matches)


if __name__ == "__main__":
    step = {"prepare": prepare, "connect": connect, "drops": drops}[sys.argv[1]]
    print(json.dumps(step(json.load(sys.stdin)), separators=(",", ":")))
