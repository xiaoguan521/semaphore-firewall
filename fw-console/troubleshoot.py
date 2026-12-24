"""Shared offline tools, fixed diagnostic arguments and report format."""
import base64
import datetime
import ipaddress
import json
import re
from io import BytesIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


APP = Path(__file__).resolve().parent
ROOT = APP if (APP / ".agents").is_dir() else APP.parent
SKILL = ROOT / ".agents" / "skills" / "fw-troubleshoot"
GUIDES = ("connectivity", "policy-sync", "ansible", "emergency", "console",
          "docker", "kubernetes", "error-codes")
FILES = ("SKILL.md", "agents/openai.yaml", "scripts/diagnose.py",
         "scripts/diagnose-host.sh", "scripts/diagnose-console.sh", "scripts/diagnose-docker.sh",
         *(f"references/{key}.md" for key in GUIDES))

OPTIONS = {"host": ("src", "dst", "proto", "port", "minutes"),
           "docker": ("container",), "console": ("container", "port")}


def diagnostic_args(params):
    """Build an argv list for the shipped collector. Never accept a command or a path."""
    mode = params.get("mode", "host")
    if not isinstance(mode, str) or mode not in OPTIONS or set(params) - {"mode", *OPTIONS[mode]}:
        raise ValueError("诊断类型或参数不支持，请核对采集选项")
    args = [mode, "--json"]
    for key in OPTIONS[mode]:
        if key not in params:
            continue
        value = params[key]
        if key in ("src", "dst"):
            try:
                if not isinstance(value, str) or "%" in value:
                    raise ValueError
                value = str(ipaddress.ip_address(value))
            except ValueError:
                raise ValueError("来源和目标须为单个 IPv4 或 IPv6 地址") from None
        elif key in ("port", "minutes"):
            maximum = 65535 if key == "port" else 1440
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("端口范围 1–65535，日志时间范围 1–1440 分钟")
        elif key == "proto" and value not in ("tcp", "udp"):
            raise ValueError("仅支持 TCP 或 UDP")
        elif key == "container" and (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value)):
            raise ValueError("容器名或 ID 格式错误")
        args.extend(["--" + key, str(value)])
    return args


def parse_report(output, mode):
    # The SSH peer and its stdout are untrusted. Only retain the expected report fields.
    markers = re.findall(r'(?m)^\s*"msg":\s*"__FW_DIAG_B64__:([A-Za-z0-9+/=]+)"\s*,?\s*$', output)
    if len(markers) != 1 or len(markers[0]) > 350000:
        raise ValueError("未收到唯一的诊断报告")
    data = json.loads(base64.b64decode(markers[0], validate=True).decode("utf-8"))
    if (not isinstance(data, dict) or data.get("schema") != "fw-diagnose/v1" or data.get("mode") != mode
            or not isinstance(data.get("time"), str) or len(data["time"]) > 40
            or not isinstance(data.get("checks"), list) or not 1 <= len(data["checks"]) <= 100):
        raise ValueError("诊断报告格式不符")
    datetime.datetime.fromisoformat(data["time"])
    checks = []
    for row in data["checks"]:
        if (not isinstance(row, dict) or row.get("status") not in ("ok", "warn", "unknown")
                or any(not isinstance(row.get(k), str) or len(row[k]) > 1500 for k in ("item", "detail", "next"))):
            raise ValueError("诊断检查项格式不符")
        checks.append({k: row[k] for k in ("status", "item", "detail", "next")})
    return dict(schema="fw-diagnose/v1", mode=mode, time=data["time"],
                partial=any(c["status"] == "unknown" for c in checks), checks=checks)


def read_asset(name):
    path = SKILL / name
    if path.resolve() != path or not path.is_file():
        raise FileNotFoundError(name)
    return path.read_bytes()


def guides():
    """The shared Markdown subset contains a title, sections and one step per line."""
    result = []
    for key in GUIDES:
        title = ""
        sections = []
        for line in read_asset(f"references/{key}.md").decode("utf-8").splitlines():
            if line.startswith("# ") and not title:
                title = line[2:]
            elif line.startswith("## "):
                sections.append({"title": line[3:], "steps": []})
            elif line.startswith("- ") and sections:
                sections[-1]["steps"].append(line[2:])
            elif line.strip():
                raise ValueError(f"Unsupported guide line in {key}")
        if not title or not sections or not all(s["steps"] for s in sections):
            raise ValueError(f"Incomplete guide {key}")
        result.append({"id": key, "title": title, "sections": sections})
    return result


def bundle():
    # Never traverse the checkout or package test fixtures, local files or secrets.
    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        for name in FILES:
            info = ZipInfo(f"fw-troubleshoot/{name}")
            info.create_system = 3
            info.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
            archive.writestr(info, read_asset(name), compress_type=ZIP_DEFLATED)
    return buf.getvalue()


if __name__ == "__main__":
    target = ROOT / "dist" / "fw-troubleshoot.zip"
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(bundle())
    print(target)
