import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
import diagnose as d  # noqa: E402

TABLE = (HERE / "fixtures/table.txt").read_text()
LOG = (HERE / "fixtures/kernel.txt").read_text()
FILTER = "host --src 192.0.2.1 --dst 198.51.100.2 --proto tcp --port 443"


def fixture(*args):
    if args[0] == "systemctl":
        return "LoadState=loaded\nActiveState=inactive", ""
    if args[0] == "nft":
        return TABLE, ""
    if args[0] == "journalctl":
        return LOG, ""
    if args[0] == "ss":
        return "tcp LISTEN 0 128 [::]:4430 [::]:*\nudp UNCONN 0 0 0.0.0.0:443 0.0.0.0:*", ""
    raise AssertionError(args)


class DiagnoseTest(unittest.TestCase):
    def report(self, args, fake=fixture, expected=0):
        out = io.StringIO()
        with patch.object(d, "collect", side_effect=fake), contextlib.redirect_stdout(out):
            self.assertEqual(d.main(args.split() + ["--json"]), expected)
        text = out.getvalue()
        self.assertNotRegex(text, r"PRIVATE|private_name|192\.0\.2|198\.51\.100|2001:|sensitive")
        data = json.loads(text)
        self.assertEqual(data["schema"], "fw-diagnose/v1")
        self.assertEqual(data["partial"], expected == 1)
        return {r["item"]: r for r in data["checks"]}

    def test_exact_match_and_candidates(self):
        rows = self.report(FILTER)
        self.assertIn("匹配 1 条", rows["丢弃日志"]["detail"])
        self.assertIn("共 2 条", rows["input 候选规则"]["detail"])
        self.assertIn("ID 1 accept ×6、ID 5 drop ×9", rows["input 候选规则"]["detail"])
        self.assertEqual(rows["本机监听"]["status"], "warn")
        self.assertEqual(rows["临时封禁"]["status"], "ok")
        self.assertEqual(rows["firewalld"]["detail"], "inactive")
        self.assertIn("共 0 条", rows["forward 候选规则"]["detail"])
        self.assertEqual(rows["forward"]["detail"], "policy accept")

    def test_legacy_and_port_range(self):
        rows = self.report("host 198.51.100.2 443")
        self.assertIn("匹配 3 条", rows["丢弃日志"]["detail"])
        rows = self.report("host 192.0.2.1 450 --proto tcp")
        self.assertIn("ID 1 accept", rows["input 候选规则"]["detail"])
        self.assertIn("匹配 0 条", rows["丢弃日志"]["detail"])
        rows = self.report("host 192.0.2.1 80 --proto tcp")
        self.assertIn("ID 20 drop", rows["forward 候选规则"]["detail"])
        self.assertNotIn("ID 1 accept", rows["input 候选规则"]["detail"])
        self.assertIn("SSH 基线", self.report("host 192.0.2.1 22")["input 候选规则"]["detail"])

    def test_ipv6_and_timed_ban(self):
        rows = self.report("host --src 2001:db8::1 --dst 2001:db8::a --proto TCP --port 443")
        self.assertIn("匹配 1 条", rows["丢弃日志"]["detail"])
        self.assertIn("ID 3 drop", rows["input 候选规则"]["detail"])
        self.assertEqual(rows["临时封禁"]["status"], "warn")
        self.assertEqual(self.report("host --src 192.0.2.10")["临时封禁"]["status"], "warn")

    def test_missing_chain_fallback_time_and_timer(self):
        def incomplete(*args):
            if args[0] == "nft":
                return TABLE.split("chain forward")[0], ""
            if args[0] == "journalctl":
                self.assertIn("--since", args)
                return "", ""
            if args[0] == "dmesg":
                self.assertIn("--since", args)
                return LOG, ""
            if args[-1] == "fw-rollback.timer":
                return "ActiveState=active", ""
            return fixture(*args)
        rows = self.report(FILTER + " --minutes 42", incomplete)
        self.assertIn("dmesg 近 42 分钟", rows["丢弃日志"]["detail"])
        self.assertEqual(rows["forward"]["status"], "warn")
        self.assertEqual(rows["fw-rollback.timer"]["status"], "warn")

    def test_inaccessible_is_not_empty(self):
        rows = self.report(FILTER, lambda *_: (None, "权限不足"), 1)
        self.assertTrue(all(r["status"] == "unknown" for r in rows.values()))
        self.assertIn("权限不足", rows["规则表"]["detail"])
        self.assertNotIn("匹配 0 条", rows["丢弃日志"]["detail"])
        rows = self.report("host", lambda *args: (None, "未找到 fw_managed 表")
                           if args[0] == "nft" else fixture(*args))
        self.assertEqual(rows["规则表"]["status"], "warn")

    def test_command_failures_and_timeout_are_sanitized(self):
        for result, message in [
            (subprocess.CompletedProcess([], 1, b"", b"Operation not permitted sensitive"), "权限不足"),
            (subprocess.CompletedProcess([], 0, b"", b"not seeing messages sensitive"), "权限不足"),
            (subprocess.CompletedProcess([], 1, b"", b"No such file or directory"), "未找到 fw_managed 表"),
        ]:
            with patch.object(subprocess, "run", return_value=result) as run:
                self.assertEqual(d.collect("nft", "list", "table", "inet", "fw_managed"), (None, message))
                self.assertNotIn("DOCKER_HOST", run.call_args[1]["env"])
                self.assertEqual(run.call_args[1]["timeout"], 5)
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("test", 5)):
            self.assertEqual(d.collect("nft"), (None, "命令超时"))

    def test_only_local_console_health_and_no_raw_response(self):
        def local(*args):
            if args[0] == "systemctl":
                self.assertEqual(args[-1], "docker.service")
                return "ActiveState=active", ""
            self.assertEqual(args[:3], d.DOCKER)
            self.assertIn("inspect", args)
            return "running healthy sensitive", ""
        with patch.object(d.http.client, "HTTPConnection") as http:
            conn = http.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"ok":true,"cookie":"sensitive"}'
            rows = self.report("console --port 3002", local)
            http.assert_called_once_with("127.0.0.1", 3002, timeout=3)
            conn.request.assert_called_once_with("GET", "/api/ping")
            self.assertEqual(rows["本机健康接口"]["status"], "ok")
            response.status = 302
            self.assertEqual(self.report("console", local)["本机健康接口"]["status"], "warn")
            response.read.return_value = b"<html>sensitive"
            self.assertEqual(self.report("console", local)["本机健康接口"]["status"], "warn")

    def test_listener_addresses_and_autoload(self):
        for ip, detail in (("127.0.0.1", "回环"), ("192.0.2.2", "不符"),
                           ("198.51.100.2", "匹配端口"), ("[::]", "地址族")):
            def local(*args):
                if args[0] == "ss":
                    return "tcp LISTEN 0 128 " + ip + ":443 *:*", ""
                if args[-1] == "fw-managed.service":
                    return "ActiveState=inactive\nUnitFileState=disabled", ""
                return fixture(*args)
            rows = self.report(FILTER, local)
            self.assertIn(detail, rows["本机监听"]["detail"])
            self.assertIn("开机加载未启用", rows["fw-managed"]["detail"])

    def test_docker_branches(self):
        def local(*args):
            if args[0] == "docker":
                self.assertEqual(args[:3], d.DOCKER)
                if "info" in args:
                    return "false", ""
                return "running none " + args[-1], ""
            if args[0] == "sysctl":
                return "1", ""
            if args[0] == "ip":
                return "docker0 UP sensitive", ""
            if args[0] == "nft":
                return "table ip docker-bridges", ""
            return fixture(*args)
        self.assertNotIn("IPv4 转发", self.report("docker --container host", local))
        rows = self.report("docker --container bridge", local)
        self.assertIn("原生", rows["防火墙后端"]["detail"])
        self.assertNotIn("iptables 转发", rows)

    def test_wrappers_and_invalid_arguments(self):
        for mode in d.MODES:
            cmd = ["bash", str(SCRIPTS / ("diagnose-" + mode + ".sh"))]
            self.assertEqual(subprocess.run(cmd + ["--help"], stdout=subprocess.PIPE).returncode, 0)
        for args in ("host 192.0.2.1 0", "host --src 192.0.2.*", "host --proto icmp",
                     "host --minutes 1441", "host --port 65536", "host ::1 --src ::1",
                     "docker --container=--help", "console --container name;echo"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
                d.parse_args(args.split())
            self.assertEqual(err.exception.code, 2)
