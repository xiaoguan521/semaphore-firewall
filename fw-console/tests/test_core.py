import asyncio
import base64
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

# Isolate test DB in a temporary directory before importing db/runner/app
_TMP_DATA_DIR = tempfile.mkdtemp(prefix="fw-test-data-")
os.environ["FW_DATA_DIR"] = _TMP_DATA_DIR
os.environ["FW_ANSIBLE_DIR"] = str(Path(__file__).resolve().parents[2] / "ansible-firewall")
os.environ["FW_SECRET_KEY"] = "unit-test-secret-key-32-bytes-ok"
os.environ["SEMAPHORE_ADMIN"] = "admin"
os.environ["SEMAPHORE_ADMIN_PASSWORD"] = "admin123456"

FW_CONSOLE_DIR = str(Path(__file__).resolve().parents[1])
if FW_CONSOLE_DIR not in sys.path:
    sys.path.insert(0, FW_CONSOLE_DIR)

import db  # noqa: E402
import runner  # noqa: E402
import troubleshoot  # noqa: E402
import app as app_mod  # noqa: E402
from fastapi import HTTPException, Response  # noqa: E402


class TestFirewallConsoleCore(unittest.TestCase):
    def setUp(self):
        # Fresh DB per test
        if db.DB_PATH.exists():
            db.DB_PATH.unlink()
        for suffix in ("-wal", "-shm"):
            p = Path(str(db.DB_PATH) + suffix)
            if p.exists():
                p.unlink()
        db.init_db()
        db.upsert_environment("prod", "生产", "#dc2626", ["10.10.0.0/16"], True, "")
        db.upsert_environment("test", "测试", "#2563eb", ["10.30.0.0/16"], True, "")
        db.upsert_zone("mgmt_net", "管理网段", ["192.168.100.0/24"], "")
        db.upsert_host({"name": "prod-web-01", "ip": "10.10.1.11", "ssh_port": 22, "env_code": "prod", "tags": ["web"], "secret": "p1"})
        db.upsert_host({"name": "prod-db-01", "ip": "10.10.1.21", "ssh_port": 22, "env_code": "prod", "tags": ["db"], "secret": "p2"})
        db.upsert_host({"name": "test-app-01", "ip": "10.30.1.11", "ssh_port": 22, "env_code": "test", "tags": ["web"], "secret": "p3"})

    def test_troubleshoot_requires_login_and_only_packages_public_assets(self):
        db.create_user("reader", "Reader", "test-only", "viewer", ["test"])
        token = app_mod._sign_token("reader", "viewer")

        async def get(resource, auth=False):
            events = []

            async def send(message):
                events.append(message)

            async def receive():
                return {"type": "http.request", "body": b""}

            await app_mod.app({
                "type": "http", "method": "GET", "path": "/api/troubleshoot/" + resource,
                "query_string": b"", "headers": [(b"cookie", ("fw_session=" + token).encode())] if auth else [],
            }, receive, send)
            return events[0]["status"], events[-1]["body"]

        for resource in ("guides", "bundle"):
            self.assertEqual(asyncio.run(get(resource))[0], 401)
        status, content = asyncio.run(get("guides", auth=True))
        self.assertEqual(status, 200)
        items = json.loads(content)["items"]
        self.assertEqual([item["id"] for item in items], list(troubleshoot.GUIDES))
        self.assertEqual(len(items), 8)
        status, content = asyncio.run(get("bundle", auth=True))
        self.assertEqual(status, 200)
        self.assertEqual(content, troubleshoot.bundle())
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(len(archive.namelist()), 14)
            for name in archive.namelist():
                self.assertTrue(name.startswith("fw-troubleshoot/"))
                self.assertNotRegex(name, r"tests|\.env|\.db|__pycache__|\.\.")
                self.assertEqual(archive.read(name), (troubleshoot.SKILL / name.split("/", 1)[1]).read_bytes())
                if name.endswith(".sh"):
                    self.assertTrue((archive.getinfo(name).external_attr >> 16) & 0o100)
        with patch.object(troubleshoot, "SKILL", Path(_TMP_DATA_DIR) / "nonexistent"):
            for resource in ("guides", "bundle"):
                self.assertEqual(asyncio.run(get(resource, auth=True))[0], 503)

    def test_policy_commands_for_temporary_host_match_enrolled_host(self):
        user = dict(role="viewer", allowed_envs=["test"])
        db.set_settings({"fw_default_policy": "drop"})
        pid = db.upsert_policy({
            "priority": 5, "action": "deny", "name": "test-block", "direction": "bidirectional",
            "src_type": "tag", "src_value": "cache", "dst_type": "host", "dst_value": "test-app-01",
            "proto": "tcp", "ports": ["8000-8080"], "enabled": True,
        })
        before = runner.compile_firewall_plan()
        temp = dict(name="test-cache-01", env_code="test", tags=["cache"], ssh_port=2222, ip="2001:db8::a")
        with patch.object(runner, "start_task") as start:
            actual = app_mod.api_policy_commands(app_mod.CommandPreviewReq(**temp), Response(), user)
            start.assert_not_called()
        self.assertTrue(actual["temporary"])
        self.assertEqual(before, runner.compile_firewall_plan())
        self.assertEqual(len(db.list_hosts()), 3)
        self.assertEqual(db.list_tasks(), [])
        content = actual["content"]
        self.assertIn("tcp dport { 2222 }", content)
        self.assertIn("table inet fw_managed", content)
        self.assertIn("flush table inet fw_managed", content)
        self.assertNotIn("flush ruleset", content)
        self.assertNotIn("iptables", content)
        self.assertIn("ip6 saddr 2001:db8::a/128", content)
        self.assertIn("policy drop", content)
        self.assertIn("8000-8080", content)
        self.assertIn(f"p{pid}-test_block-rev", content.split("chain forward {")[1])
        hid = db.upsert_host(temp)
        real = app_mod.api_policy_commands(app_mod.CommandPreviewReq(host_id=hid), Response(), user)
        self.assertFalse(real["temporary"])
        self.assertEqual(real["content"], content)

    def test_policy_commands_enforce_environment_and_safe_inputs(self):
        user = dict(role="operator", allowed_envs=["test"])
        prod = next(h for h in db.list_hosts() if h["env_code"] == "prod")
        for params, status in [
            (dict(env_code="prod", ip="192.0.2.10"), 403),
            (dict(host_id=prod["id"], env_code="test"), 403),
            (dict(env_code="test", ip="192.0.2.1/24"), 400),
            (dict(env_code="test", ip="192.0.2.1", name="test-app-01"), 400),
            (dict(env_code="test", ip="not-an-ip"), 400),
        ]:
            with self.subTest(params=params), self.assertRaises(HTTPException) as err:
                app_mod.api_policy_commands(app_mod.CommandPreviewReq(**params), Response(), user)
            self.assertEqual(err.exception.status_code, status)
        db.upsert_zone("mgmt_net", "管理网段", ["::/0"], "")
        with self.assertRaises(HTTPException) as err:
            app_mod.api_policy_commands(app_mod.CommandPreviewReq(env_code="test", ip="192.0.2.1"), Response(), user)
        self.assertEqual(err.exception.status_code, 400)

    @unittest.skipUnless(shutil.which("ansible-playbook"), "requires ansible-core")
    def test_policy_commands_match_ansible_template_bytes(self):
        db.upsert_zone("mgmt_net", "管理网段", ["192.0.2.1/32", "2001:db8::/64"], "")
        db.upsert_policy({
            "priority": 5, "action": "allow", "name": "web exception", "direction": "oneway",
            "src_type": "host", "src_value": "prod-web-01", "dst_type": "host", "dst_value": "test-app-01",
            "proto": "tcp", "ports": [443, "8080-8085"], "enabled": True,
        })
        h = next(h for h in db.list_hosts() if h["env_code"] == "test")
        db.upsert_host({**h, "ssh_port": 2222}, host_id=h["id"])
        preview = app_mod.api_policy_commands(app_mod.CommandPreviewReq(host_id=h["id"]), Response(),
                                              {"role": "viewer", "allowed_envs": ["test"]})
        workdir = runner._build_runtime_dir(target=h["name"])
        self.addCleanup(shutil.rmtree, workdir, ignore_errors=True)
        (workdir / "playbooks/preview-test.yml").write_text("""
- hosts: all
  gather_facts: false
  vars:
    fw_table: fw_managed
    fw_all_rules: "{{ fw_baseline_rules + fw_host_rules }}"
  tasks:
    - ansible.builtin.template:
        src: ../roles/firewall/templates/fw_managed.nft.j2
        dest: "{{ playbook_dir }}/rendered.nft"
""")
        result = subprocess.run(["ansible-playbook", "playbooks/preview-test.yml", "-e", "ansible_connection=local",
                                 "-e", f"ansible_remote_tmp={workdir}/tmp"],
                                cwd=workdir, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout[-1200:])
        self.assertEqual((workdir / "playbooks/rendered.nft").read_bytes(), preview["content"].encode())

    def test_diagnose_rejects_unscoped_and_invalid_requests(self):
        op = {"username": "tester", "role": "operator", "allowed_envs": ["test"]}
        with patch.object(runner.threading, "Thread") as thread:
            for role, target in [("operator", "all"), ("operator", "env:test"),
                                 ("operator", "test-app-01,test-app-01"), ("operator", "prod-db-01"),
                                 ("viewer", "test-app-01"), ("auditor", "test-app-01")]:
                req = app_mod.RunTaskReq(action="diagnose", target=target)
                with self.assertRaises(HTTPException):
                    app_mod.api_run_task(req, {**op, "role": role})
            for params in [dict(mode="shell"), dict(command="echo"), dict(port=65536), dict(port=True),
                           dict(minutes=0), dict(src="1.2.3.4/24"), dict(proto="other"),
                           dict(mode="docker", container="--invalid"), dict(mode="console", dst="192.0.2.1")]:
                req = app_mod.RunTaskReq(action="diagnose", target="test-app-01", params=params)
                with self.assertRaises(HTTPException):
                    app_mod.api_run_task(req, op)
            with self.assertRaises(HTTPException) as err:
                app_mod.api_run_task(app_mod.RunTaskReq(action="diagnose", target="test-app-01", endpoint_version=99), op)
            self.assertEqual(err.exception.status_code, 409)
            thread.assert_not_called()
        self.assertEqual(db.list_tasks(), [])

    def test_diagnose_scoped_report_privacy_and_partial_results(self):
        user = dict(username="tester", role="operator", allowed_envs=["test"])
        req = app_mod.RunTaskReq(action="diagnose", target="test-app-01",
                                 params=dict(src="192.0.2.28", proto="udp", port=53, minutes=20))
        with patch.object(runner.threading, "Thread") as thread:
            tid = app_mod.api_run_task(req, user)["task_id"]
        report = dict(schema="fw-diagnose/v1", mode="host", time="2026-12-24T00:00:00+00:00",
                      partial=False, raw="PRIVATE", checks=[dict(status="unknown", item="规则表",
                                                               detail="权限不足", next="请核实", raw="PRIVATE")])
        marker = base64.b64encode(json.dumps(report).encode()).decode()
        def communicate(timeout):
            root = Path(proc.call_args.kwargs["cwd"])
            self.assertIn("test-app-01", (root / "inventory/hosts.ini").read_text())
            self.assertNotIn("prod-", (root / "inventory/hosts.ini").read_text())
            self.assertEqual(json.loads((root / "diagnose.json").read_text())["fw_diagnose_args"],
                             ["host", "--json", "--src", "192.0.2.28", "--proto", "udp", "--port", "53", "--minutes", "20"])
            self.assertEqual((root / "playbooks/diagnose.py").read_bytes(), troubleshoot.read_asset("scripts/diagnose.py"))
            return 'PRIVATE\n    "msg": "__FW_DIAG_B64__:' + marker + '"\n', None
        with patch.object(runner.subprocess, "Popen") as proc:
            proc.return_value.returncode = 0
            proc.return_value.communicate.side_effect = communicate
            runner._execute_task(*thread.call_args.kwargs["args"])
        task = app_mod.api_get_task(tid, user)
        self.assertEqual(task["status"], "success")
        self.assertNotIn("192.0.2.28", str(task))
        self.assertNotIn("PRIVATE", str(task))
        self.assertNotIn(marker, str(task))
        self.assertFalse(Path(proc.call_args.kwargs["cwd"]).exists())
        reader = {**user, "role": "viewer"}
        response = app_mod.api_diagnosis_report(tid, reader)
        self.assertIn("attachment", response.headers["content-disposition"])
        self.assertNotIn(b"PRIVATE", response.body)
        self.assertNotIn(b"192.0.2.28", response.body)
        self.assertEqual(json.loads(response.body)["filters"], {"src_filtered": True, "proto": "udp", "port": 53, "minutes": 20})
        self.assertTrue(json.loads(response.body)["partial"])
        unauthorized = {**user, "allowed_envs": ["prod"]}
        self.assertEqual(app_mod.api_list_tasks(user=unauthorized)["items"], [])
        for fn in (app_mod.api_get_task, app_mod.api_diagnosis_report, app_mod.api_stop_task):
            with self.assertRaises(HTTPException):
                fn(tid, unauthorized)
        self.assertIsNone(db.get_host(next(h["id"] for h in db.list_hosts() if h["name"] == req.target))["applied_at"])

    def test_diagnose_unreachable_invalid_or_replaced_has_no_report(self):
        user = dict(username="tester", role="operator", allowed_envs=["test"])
        req = app_mod.RunTaskReq(action="diagnose", target="test-app-01", params={"mode": "docker"})
        for code, text, reason in [(4, "UNREACHABLE! PRIVATE", "SSH"), (0, "PRIVATE", "有效")]:
            with patch.object(runner.threading, "Thread") as thread:
                tid = app_mod.api_run_task(req, user)["task_id"]
            with patch.object(runner.subprocess, "Popen") as proc:
                proc.return_value.returncode = code
                proc.return_value.communicate.return_value = (text, None)
                runner._execute_task(*thread.call_args.kwargs["args"])
            task = db.get_task(tid)
            self.assertIn(reason, task["summary"])
            self.assertNotIn("PRIVATE", str(task))
            self.assertEqual(task["status"], "failed")
            self.assertIsNone(db.diagnosis_json(tid))
        host = next(h for h in db.list_hosts() if h["name"] == req.target)
        with patch.object(runner.threading, "Thread"):
            tid = app_mod.api_run_task(req, user)["task_id"]
        db.upsert_host({**host, "ip": "192.0.2.99"}, host_id=host["id"])
        self.assertFalse(db.finish_diagnosis(tid, db.host_endpoint(host), {"checks": []}))
        self.assertIsNone(db.diagnosis_json(tid))

    def test_trace_packet_port_range_and_env_cidr_and_blocklist(self):
        db.set_settings({"fw_default_policy": "drop"})
        # Add policy with port range 8000-8080 from env prod to host prod-db-01
        db.upsert_policy({
            "priority": 10, "action": "allow", "name": "range-allow",
            "direction": "oneway", "src_type": "env", "src_value": "prod",
            "dst_type": "host", "dst_value": "prod-db-01",
            "proto": "tcp", "ports": ["8000-8080"], "enabled": True,
        })
        # Port inside range from an unregistered IP inside prod CIDR (10.10.99.99)
        r_in = runner.trace_packet("10.10.99.99", "10.10.1.21", "tcp", 8050)
        self.assertEqual(r_in["verdict"], "ALLOW")

        # Port outside range must NOT match the range rule (previously broken when isdigit() filtered ranges out!)
        r_out = runner.trace_packet("10.10.99.99", "10.10.1.21", "tcp", 9999)
        self.assertEqual(r_out["verdict"], "DEFAULT_DROP")

        # Emergency blocklist overrides everything (including mgmt_net SSH)
        tid = db.create_task("block_ip", "all", {"block_ip": "192.168.100.5", "block_hours": 1})
        db.finish_task(tid, "success", "ok")
        db.add_block_history("192.168.100.5", 1, "all", "test-block", tid)
        r_blk = runner.trace_packet("192.168.100.5", "10.10.1.21", "tcp", 22)
        self.assertEqual(r_blk["verdict"], "DENY")
        self.assertEqual(r_blk["matched_rule"]["name"], "emergency-blocklist")

    def test_analyze_policies_port_range_and_same_env_shadowing(self):
        # Clear default policies
        for p in db.list_policies():
            db.delete_policy(p["id"])
        db.upsert_policy({
            "priority": 10, "action": "deny", "name": "broad-deny",
            "direction": "oneway", "src_type": "tag", "src_value": "web",
            "dst_type": "tag", "dst_value": "db", "same_env_only": False,
            "proto": "tcp", "ports": ["3000-4000"], "enabled": True,
        })
        db.upsert_policy({
            "priority": 20, "action": "allow", "name": "narrow-allow",
            "direction": "oneway", "src_type": "tag", "src_value": "web",
            "dst_type": "tag", "dst_value": "db", "same_env_only": True,
            "proto": "tcp", "ports": [3306], "enabled": True,
        })
        analysis = runner.analyze_policies()
        self.assertEqual(analysis["counts"]["conflict"], 1)

    def test_per_host_audit_hits_and_base64_extraction(self):
        pid = db.upsert_policy({
            "priority": 10, "action": "allow", "name": "web-to-db",
            "direction": "oneway", "src_type": "host", "src_value": "prod-web-01",
            "dst_type": "host", "dst_value": "prod-db-01",
            "proto": "tcp", "ports": [3306], "enabled": True,
        })

        def make_b64_audit(host, packets, drop_line=None):
            payload = {
                "host": host,
                "table_rc": 0,
                "table_lines": [
                    "table inet fw_managed {",
                    "  chain input {",
                    f'    tcp dport {{ 3306 }} counter packets {packets} bytes 1000 accept comment "p{pid}-web_to_db"',
                    "  }",
                    "  chain forward {",
                    "  }",
                    "}",
                ],
                "fw_services": ["inactive", "inactive"],
                "cfg_sha": "",
                "drop_logs": [drop_line] if drop_line else [],
                "listen": [],
            }
            b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
            return f'ok: [{host}] => {{"msg": ["__FW_AUDIT_B64__:{b64}"]}}\n'

        # Audit host 1 with tricky '}' in drop_log that would break legacy non-greedy regex
        out1 = make_b64_audit("prod-db-01", 10, 'kernel: fw_managed drop: SRC=1.2.3.4 DST=10.10.1.21 PROTO=TCP DPT=22 {weird}"')
        runner._extract_audit_data(out1)
        self.assertEqual(db.get_policy(pid)["hit_count"], 10)

        # Audit host 2 independently -> should aggregate (10 + 5 = 15), NOT clobber host 1!
        out2 = make_b64_audit("prod-web-01", 5)
        runner._extract_audit_data(out2)
        self.assertEqual(db.get_policy(pid)["hit_count"], 15)

        # Re-audit host 1 with updated counter 12 -> total should be 12 + 5 = 17
        out3 = make_b64_audit("prod-db-01", 12)
        runner._extract_audit_data(out3)
        self.assertEqual(db.get_policy(pid)["hit_count"], 17)
        # Failed reads provide no new counter evidence.
        missing = {"host": "prod-db-01", "table_rc": 1, "table_lines": []}
        runner._extract_audit_data("__FW_AUDIT_B64__:" + base64.b64encode(json.dumps(missing).encode()).decode())
        self.assertEqual(db.get_policy(pid)["hit_count"], 17)

    def test_snapshot_diff_and_restore_includes_zones_envs_and_default_policy(self):
        snap_id = db.create_snapshot("baseline", "admin")
        db.upsert_zone("mgmt_net", "管理网段", ["192.168.200.0/24"], "")
        db.upsert_zone("temp_zone", "临时", ["1.1.1.1/32"], "")
        db.upsert_environment("prod", "生产", "#dc2626", ["10.10.0.0/16"], False, "")
        db.set_settings({"fw_default_policy": "drop"})

        snap = db.get_snapshot(snap_id)
        diff = db.diff_states(snap["data"], db.export_config_state())
        self.assertTrue(any(z["name"] == "mgmt_net" for z in diff["zones_changed"]))
        self.assertTrue(any(e["code"] == "prod" for e in diff["envs_changed"]))
        self.assertEqual(diff["default_policy_changed"], {"before": "accept", "after": "drop"})

        db.restore_snapshot(snap_id)
        zones = {z["name"]: z["cidrs"] for z in db.list_zones()}
        self.assertEqual(zones["mgmt_net"], ["192.168.100.0/24"])
        self.assertNotIn("temp_zone", zones)
        envs = {e["code"]: e for e in db.list_environments()}
        self.assertTrue(envs["prod"]["intra_allow_all"])
        self.assertEqual(db.get_all_settings()["fw_default_policy"], "accept")

    def test_admin_bypasses_prod_approval_while_operator_is_gated(self):
        db.set_settings({"require_approval_prod": "true"})
        admin_user = {"username": "admin", "role": "admin", "allowed_envs": ["*"]}
        op_user = {"username": "op1", "role": "operator", "allowed_envs": ["prod"]}

        with patch.object(runner, "start_task", return_value=99) as mock_start:
            # Admin can directly apply to prod without approval
            res = app_mod.api_run_task(app_mod.RunTaskReq(action="apply", target="env:prod"), user=admin_user)
            self.assertEqual(res["task_id"], 99)
            mock_start.assert_called_once()

            # Operator is blocked by require_approval_prod
            with self.assertRaises(HTTPException) as ctx:
                app_mod.api_run_task(app_mod.RunTaskReq(action="apply", target="env:prod"), user=op_user)
            self.assertEqual(ctx.exception.status_code, 403)

    def test_rbac_allowed_envs_blocks_cross_env_mutations(self):
        test_op = {"username": "op_test", "role": "operator", "allowed_envs": ["test"]}
        # Cannot create host in prod
        with self.assertRaises(HTTPException) as ctx:
            app_mod.api_create_host(app_mod.HostReq(name="prod-x", ip="10.10.1.99", env_code="prod"), user=test_op)
        self.assertEqual(ctx.exception.status_code, 403)

        # Cannot create policy touching prod
        with self.assertRaises(HTTPException) as ctx:
            app_mod.api_create_policy(
                app_mod.PolicyReq(name="sneaky", src_type="env", src_value="test", dst_type="env", dst_value="prod"),
                user=test_op,
            )
        self.assertEqual(ctx.exception.status_code, 403)

        # Allowed to create host in test
        res = app_mod.api_create_host(app_mod.HostReq(name="test-ok", ip="10.30.1.99", env_code="test"), user=test_op)
        self.assertIn("id", res)

    def test_change_request_detects_post_submit_drift(self):
        admin_user = {"username": "admin", "role": "admin", "allowed_envs": ["*"]}
        cr = app_mod.api_create_change(app_mod.ChangeReq(title="CR1", target="all"), user=admin_user)
        app_mod.api_approve_change(cr["id"], app_mod.ReviewReq(review_note="ok"), user=admin_user)

        # Mutate config after approval
        db.upsert_zone("mgmt_net", "管理网段", ["10.0.0.1/32"], "")
        with self.assertRaises(HTTPException) as ctx:
            app_mod.api_apply_change(cr["id"], user=admin_user)
        self.assertEqual(ctx.exception.status_code, 409)

    def test_decrypt_secret_friendly_error_on_wrong_key(self):
        enc = db.encrypt_secret("topsecret")
        old_key = os.environ.get("FW_SECRET_KEY")
        try:
            os.environ["FW_SECRET_KEY"] = "completely-different-key"
            with self.assertRaises(ValueError) as ctx:
                db.decrypt_secret(enc)
            self.assertIn("密钥不匹配", str(ctx.exception))
        finally:
            if old_key is not None:
                os.environ["FW_SECRET_KEY"] = old_key

    def test_analyze_policies_detects_disjoint_same_env_orphan(self):
        for p in db.list_policies():
            db.delete_policy(p["id"])
        db.upsert_policy({
            "priority": 10, "action": "allow", "name": "cross-but-same-env",
            "direction": "oneway", "src_type": "env", "src_value": "prod",
            "dst_type": "env", "dst_value": "test", "same_env_only": True,
            "proto": "tcp", "ports": [80], "enabled": True,
        })
        analysis = runner.analyze_policies()
        self.assertEqual(analysis["counts"]["orphan"], 1)
        self.assertTrue(any("仅限同环境" in i["message"] for i in analysis["issues"]))

    def test_probe_active_scan_setting_toggle(self):
        admin_user = {"username": "admin", "role": "admin", "allowed_envs": ["*"]}
        app_mod.api_update_settings(app_mod.SettingsReq(probe_active_scan=False), user=admin_user)
        self.assertEqual(db.get_all_settings()["probe_active_scan"], "false")
        app_mod.api_update_settings(app_mod.SettingsReq(probe_active_scan=True), user=admin_user)
        self.assertEqual(db.get_all_settings()["probe_active_scan"], "true")

    def test_mgmt_net_upfront_cidr_validation(self):
        admin_user = {"username": "admin", "role": "admin", "allowed_envs": ["*"]}
        for bad in (["0.0.0.0/0"], ["::/0"], [], ["not-an-ip"]):
            with self.assertRaises(HTTPException) as ctx:
                app_mod.api_upsert_zone(app_mod.ZoneReq(name="mgmt_net", label="管理网段", cidrs=bad), user=admin_user)
            self.assertEqual(ctx.exception.status_code, 400)
        # Valid private ranges succeed
        res = app_mod.api_upsert_zone(
            app_mod.ZoneReq(name="mgmt_net", label="管理网段", cidrs=["10.0.0.0/8", "192.168.1.5/32"]),
            user=admin_user,
        )
        self.assertTrue(res["ok"])

    def test_csv_import_overwrite_and_reorder_rbac(self):
        test_op = {"username": "op_test", "role": "operator", "allowed_envs": ["test"]}
        # Attempting to overwrite an existing prod host via CSV with env_code=test must be blocked
        csv_payload = "主机名,IP地址,SSH端口,用户名,认证方式,密码或私钥,所属环境,业务标签,备注\nprod-web-01,10.30.1.99,22,root,password,p,test,web,hijack\n"
        with self.assertRaises(HTTPException) as ctx:
            app_mod.api_hosts_import(app_mod.BatchImportReq(csv_text=csv_payload, overwrite=True), user=test_op)
        self.assertEqual(ctx.exception.status_code, 403)

        # Restricted operator cannot reorder global policies
        with self.assertRaises(HTTPException) as ctx2:
            app_mod.api_reorder_policies(app_mod.ReorderReq(ordered_ids=[1, 2]), user=test_op)
        self.assertEqual(ctx2.exception.status_code, 403)

    def test_blocklist_survives_reload_but_not_table_recreation(self):
        tid = db.create_task("block_ip", "all", {"block_ip": "192.168.100.8", "block_hours": 1})
        db.finish_task(tid, "success", "ok")
        db.add_block_history("192.168.100.8", 1, "all", "temp-block", tid)
        self.assertEqual(runner.trace_packet("192.168.100.8", "10.10.1.21", "tcp", 22)["verdict"], "DENY")

        # A successful task is not evidence that named sets were removed.
        rtid = db.create_task("reconcile", "all", {})
        plan = runner.compile_firewall_plan()
        runner._extract_applied_sha(
            f'__FW_APPLIED__:prod-db-01:{"a"*64}:LOAD=reloaded', plan, rtid,
        )
        db.finish_task(rtid, "success", "ok")
        self.assertEqual(runner.trace_packet("192.168.100.8", "10.10.1.21", "tcp", 22)["verdict"], "DENY")

        # Only the hosts that actually recreated/removed their table lose the old block.
        tid2 = db.create_task("apply", "all", {})
        runner._extract_applied_sha(f'__FW_APPLIED__:prod-db-01:{"b"*64}:LOAD=created', plan, tid2)
        db.finish_task(tid2, "failed", "partial batch")
        self.assertEqual(runner.trace_packet("192.168.100.8", "10.10.1.21", "tcp", 22)["verdict"], "ALLOW")
        sync = runner.compute_sync_status()["hosts"]
        self.assertEqual(sync["prod-db-01"]["active_block_ips"], [])
        self.assertEqual(sync["test-app-01"]["active_block_ips"], ["192.168.100.8"])
        tid3 = db.create_task("remove", "test-app-01", {})
        runner._extract_removed_hosts("__FW_REMOVED__:test-app-01", plan, tid3)
        self.assertEqual(runner.compute_sync_status()["hosts"]["test-app-01"]["active_block_ips"], [])

    def test_start_task_action_playbook_defined_for_all_actions(self):
        with patch.object(runner.threading, "Thread") as mock_thread:
            for act in ("discover", "check", "apply", "audit", "reconcile", "probe_topo", "remove"):
                tid = runner.start_task(act, target="all", triggered_by="admin")
                self.assertIsInstance(tid, int)
            self.assertEqual(mock_thread.call_count, 7)
            with self.assertRaises(ValueError):
                runner.start_task("invalid_action", target="all")

    def test_policy_and_host_sync_lifecycle(self):
        # Clear seeded policies and add one bidirectional policy (prod-web-01 <-> prod-db-01)
        for p in db.list_policies():
            db.delete_policy(p["id"])
        pid = db.upsert_policy({
            "priority": 10, "action": "allow", "name": "web-db-bi",
            "direction": "bidirectional", "src_type": "host", "src_value": "prod-web-01",
            "dst_type": "host", "dst_value": "prod-db-01",
            "proto": "tcp", "ports": [3306], "enabled": True,
        })

        # 1. Initially all 3 hosts are never_applied; bidirectional policy covers prod-web-01 & prod-db-01
        sync0 = runner.compute_sync_status()
        self.assertEqual(sync0["summary"]["pending_hosts_count"], 3)
        self.assertEqual(sync0["summary"]["never_applied_hosts"], 3)
        ps0 = sync0["policies"][str(pid)]
        self.assertEqual(ps0["status"], "not_applied")
        self.assertEqual(ps0["total_targets"], 2)
        self.assertEqual(set(ps0["all_target_hosts"]), {"prod-web-01", "prod-db-01"})
        self.assertEqual(set(ps0["pending_hosts"]), {"prod-web-01", "prod-db-01"})

        # 2. Simulate partial apply: prod-db-01 and test-app-01 succeed, prod-web-01 fails/skipped
        plan1 = runner.compile_firewall_plan()
        sha_a = "a" * 64
        sha_b = "b" * 64
        out_partial = (
            f'ok: [prod-db-01] => {{"msg": "__FW_APPLIED__:prod-db-01:{sha_a}"}}\n'
            f'ok: [test-app-01] => {{"msg": "__FW_APPLIED__:test-app-01:{sha_b}"}}\n'
        )
        applied = runner._extract_applied_sha(out_partial, plan=plan1, task_id=42)
        self.assertEqual(applied, ["prod-db-01", "test-app-01"])

        sync1 = runner.compute_sync_status()
        self.assertEqual(sync1["hosts"]["prod-db-01"]["sync_status"], "synced")
        self.assertEqual(sync1["hosts"]["prod-db-01"]["applied_task_id"], 42)
        self.assertEqual(sync1["hosts"]["test-app-01"]["sync_status"], "synced")
        self.assertEqual(sync1["hosts"]["prod-web-01"]["sync_status"], "never_applied")
        ps1 = sync1["policies"][str(pid)]
        self.assertEqual(ps1["status"], "partial")
        self.assertEqual(ps1["synced_count"], 1)
        self.assertEqual(ps1["not_applied_count"], 1)
        self.assertEqual(ps1["pending_hosts"], ["prod-web-01"])

        # 3. Complete apply on prod-web-01 -> all 3 hosts synced!
        runner._extract_applied_sha(
            f'ok: [prod-web-01] => {{"msg": "__FW_APPLIED__:prod-web-01:{"c" * 64}"}}\n',
            plan=plan1,
            task_id=43,
        )
        sync2 = runner.compute_sync_status()
        self.assertEqual(sync2["summary"]["pending_hosts_count"], 0)
        self.assertEqual(sync2["policies"][str(pid)]["status"], "synced")
        self.assertEqual(sync2["policies"][str(pid)]["synced_count"], 2)

        # 4. Edit policy ports -> prod-web-01 & prod-db-01 turn outdated; unrelated test-app-01 stays synced!
        db.upsert_policy({
            "priority": 10, "action": "allow", "name": "web-db-bi",
            "direction": "bidirectional", "src_type": "host", "src_value": "prod-web-01",
            "dst_type": "host", "dst_value": "prod-db-01",
            "proto": "tcp", "ports": [3306, 5432], "enabled": True,
        }, policy_id=pid)
        sync3 = runner.compute_sync_status()
        self.assertEqual(sync3["hosts"]["test-app-01"]["sync_status"], "synced")
        self.assertEqual(sync3["hosts"]["prod-db-01"]["sync_status"], "outdated")
        self.assertEqual(len(sync3["hosts"]["prod-db-01"]["diff"]["modified"]), 1)
        self.assertEqual(sync3["policies"][str(pid)]["status"], "outdated")
        self.assertEqual(set(sync3["policies"][str(pid)]["pending_hosts"]), {"prod-web-01", "prod-db-01"})

        # 5. Disable policy -> hosts still have it live so policy reports pending_disable
        db.upsert_policy({
            "priority": 10, "action": "allow", "name": "web-db-bi",
            "direction": "bidirectional", "src_type": "host", "src_value": "prod-web-01",
            "dst_type": "host", "dst_value": "prod-db-01",
            "proto": "tcp", "ports": [3306, 5432], "enabled": False,
        }, policy_id=pid)
        sync4 = runner.compute_sync_status()
        self.assertEqual(sync4["policies"][str(pid)]["status"], "pending_disable")
        self.assertEqual(sync4["policies"][str(pid)]["stale_count"], 2)
        self.assertEqual(len(sync4["hosts"]["prod-db-01"]["diff"]["removed"]), 1)

        # 6. Remove firewall on prod-db-01 clears its applied state; drift on test-app-01 flags drift
        runner._extract_removed_hosts('ok: [prod-db-01] => {"msg": "__FW_REMOVED__:prod-db-01"}\n')
        db.update_host_health("test-app-01", "drift", "手工篡改")
        sync5 = runner.compute_sync_status()
        self.assertEqual(sync5["hosts"]["prod-db-01"]["sync_status"], "never_applied")
        self.assertIsNone(sync5["hosts"]["prod-db-01"]["applied_at"])
        self.assertEqual(sync5["hosts"]["test-app-01"]["sync_status"], "drift")

    def test_sync_apis_rbac_and_offline_warning(self):
        admin_user = {"username": "admin", "role": "admin", "allowed_envs": ["*"]}
        test_op = {"username": "op_test", "role": "operator", "allowed_envs": ["test"]}

        # Legacy host with applied_cfg_sha but no applied_plan_sha -> unknown_baseline
        db.update_host_applied_sha("test-app-01", "d" * 64)
        sync_test = app_mod.api_sync_status(user=test_op)
        self.assertEqual(list(sync_test["hosts"].keys()), ["test-app-01"])
        self.assertEqual(sync_test["hosts"]["test-app-01"]["sync_status"], "unknown_baseline")

        # Enriched /api/hosts, /api/policies, /api/dashboard, /api/offline/status
        hosts_resp = app_mod.api_list_hosts(user=admin_user)
        self.assertEqual(len(hosts_resp["items"]), 3)
        self.assertTrue(all("sync_status" in h and "needs_apply" in h for h in hosts_resp["items"]))

        pols_resp = app_mod.api_list_policies(user=admin_user)
        self.assertIn("baseline_ssh", pols_resp)
        self.assertTrue(all("deploy_status" in p for p in pols_resp["items"]))

        dash = app_mod.api_dashboard(user=admin_user)
        self.assertEqual(dash["kpi"]["pending_hosts"], 3)
        self.assertEqual(len(dash["pending_list"]), 3)

        offline = app_mod.api_offline_status(user=admin_user)
        self.assertEqual(offline["pending_hosts"], 3)
        self.assertTrue(any("尚未下发" in w for w in offline["warnings"]))

    def test_drift_apply_auto_force_reload_and_limit_file(self):
        import io
        import json
        from unittest import mock

        # 1. Long host list uses --limit @file instead of huge argv
        with tempfile.TemporaryDirectory() as td:
            cmd = ["ansible-playbook", "playbooks/apply.yml"]
            many_hosts = ",".join(f"web-{i:02d}" for i in range(1, 13))
            runner._append_limit_args(cmd, many_hosts, Path(td))
            self.assertEqual(cmd[-2], "--limit")
            self.assertTrue(cmd[-1].startswith("@"))
            limit_path = Path(cmd[-1][1:])
            self.assertTrue(limit_path.exists())
            self.assertEqual(len(limit_path.read_text(encoding="utf-8").splitlines()), 12)

        # 2. Applying to a drifted host automatically injects fw_force_reload=true
        db.update_host_health("prod-db-01", "drift", "fw_managed 表缺少 input 链")
        tid = db.create_task("apply", "prod-db-01", "tester")
        captured_cmds = []

        class _FakeProc:
            def __init__(self, out_text: str):
                self.stdout = io.StringIO(out_text)
                self.pid = 99999

            def wait(self):
                return 0

        def _fake_popen(cmd, **kwargs):
            captured_cmds.append(list(cmd))
            sha = "e" * 64
            return _FakeProc(f'ok: [prod-db-01] => {{"msg": "__FW_APPLIED__:prod-db-01:{sha}"}}\n')

        with mock.patch.object(runner.subprocess, "Popen", side_effect=_fake_popen):
            runner._execute_task(tid, "apply", "prod-db-01", {})

        self.assertEqual(len(captured_cmds), 1)
        cmd = captured_cmds[0]
        self.assertIn("-e", cmd)
        ev = json.loads(cmd[cmd.index("-e") + 1])
        self.assertTrue(ev.get("fw_force_reload"))
        task_row = db.get_task(tid)
        self.assertEqual(task_row["status"], "success")
        self.assertIn("fw_force_reload=true", task_row["output"])
        # Host is now cleanly synced after forced reload
        sync_after = runner.compute_sync_status()
        self.assertEqual(sync_after["hosts"]["prod-db-01"]["sync_status"], "synced")

        # 3. Fallback path without plan meta clears stale applied_plan_sha instead of leaving mismatch
        runner._extract_applied_sha(
            f'ok: [prod-db-01] => {{"msg": "__FW_APPLIED__:prod-db-01:{"f" * 64}"}}\n',
            plan=None,
            task_id=99,
        )
        h_db = [h for h in db.list_hosts() if h["name"] == "prod-db-01"][0]
        self.assertEqual(h_db["applied_plan_sha"], "")
        self.assertEqual(h_db["applied_cfg_sha"], "f" * 64)

    def test_sync_edge_cases_and_cache_invalidation(self):
        import engine as eng_mod

        for p in db.list_policies():
            db.delete_policy(p["id"])

        # Policy targeting all prod hosts (prod-web-01, prod-db-01)
        pid_prod = db.upsert_policy({
            "priority": 10, "action": "allow", "name": "prod-only-svc",
            "direction": "oneway", "src_type": "zone", "src_value": "mgmt_net",
            "dst_type": "env", "dst_value": "prod",
            "proto": "tcp", "ports": [8080], "enabled": True,
        })
        # Truly orphan policy (nonexistent tag)
        pid_orphan = db.upsert_policy({
            "priority": 20, "action": "allow", "name": "orphan-pol",
            "direction": "oneway", "src_type": "zone", "src_value": "mgmt_net",
            "dst_type": "tag", "dst_value": "nonexistent_tag",
            "proto": "tcp", "ports": [9090], "enabled": True,
        })

        # 1. Drift host with NO applied_plan_sha must NOT produce bogus base_changed diffs
        db.update_host_health("prod-web-01", "drift", "检测到 firewalld 正在运行")
        sync_drift = runner.compute_sync_status()
        hs_web = sync_drift["hosts"]["prod-web-01"]
        self.assertEqual(hs_web["sync_status"], "drift")
        self.assertEqual(hs_web["diff"]["base_changed"], [])
        self.assertEqual(hs_web["rule_statuses"]["__ssh_baseline__"], "drift")
        db.update_host_health("prod-web-01", "online", "")

        # 2. All target hosts are legacy unknown_baseline -> policy status must be unknown_baseline (not not_applied)
        db.update_host_applied_sha("prod-web-01", "1" * 64)
        db.update_host_applied_sha("prod-db-01", "2" * 64)
        sync_unk = runner.compute_sync_status()
        self.assertEqual(sync_unk["policies"][str(pid_prod)]["status"], "unknown_baseline")
        self.assertEqual(sync_unk["policies"][str(pid_prod)]["unknown_baseline_count"], 2)

        # 3. RBAC out_of_scope vs true orphan for test-only operator
        sync_test = runner.compute_sync_status(allowed_envs=["test"])
        self.assertEqual(sync_test["policies"][str(pid_prod)]["status"], "out_of_scope")
        self.assertEqual(sync_test["policies"][str(pid_orphan)]["status"], "orphan")

        # 4. Scope narrowing -> pending_remove (stale_count) and clearing after re-apply
        plan_full = runner.compile_firewall_plan()
        runner._extract_applied_sha(
            f'ok: [prod-web-01] => {{"msg": "__FW_APPLIED__:prod-web-01:{"a" * 64}"}}\n'
            f'ok: [prod-db-01] => {{"msg": "__FW_APPLIED__:prod-db-01:{"b" * 64}"}}\n',
            plan=plan_full,
            task_id=50,
        )
        self.assertEqual(runner.compute_sync_status()["policies"][str(pid_prod)]["status"], "synced")

        # Narrow dst from env:prod to host:prod-db-01
        db.upsert_policy({
            "priority": 10, "action": "allow", "name": "prod-only-svc",
            "direction": "oneway", "src_type": "zone", "src_value": "mgmt_net",
            "dst_type": "host", "dst_value": "prod-db-01",
            "proto": "tcp", "ports": [8080], "enabled": True,
        }, policy_id=pid_prod)
        sync_narrow = runner.compute_sync_status()
        ps_narrow = sync_narrow["policies"][str(pid_prod)]
        self.assertEqual(ps_narrow["stale_count"], 1)
        self.assertEqual(ps_narrow["pending_hosts"], ["prod-web-01"])
        stale_entry = [e for e in ps_narrow["hosts"] if e["name"] == "prod-web-01"][0]
        self.assertEqual(stale_entry["status"], "pending_remove")

        # Re-apply prod-web-01 -> stale cleared, policy back to synced
        plan_narrow = runner.compile_firewall_plan()
        runner._extract_applied_sha(
            f'ok: [prod-web-01] => {{"msg": "__FW_APPLIED__:prod-web-01:{"c" * 64}"}}\n',
            plan=plan_narrow,
            task_id=51,
        )
        self.assertEqual(runner.compute_sync_status()["policies"][str(pid_prod)]["status"], "synced")

        # 5. Editing host IP resets applied sync baseline immediately
        db_host = [h for h in db.list_hosts() if h["name"] == "prod-db-01"][0]
        db.upsert_host({
            "name": db_host["name"],
            "ip": "10.0.1.99",
            "ssh_port": db_host["ssh_port"],
            "ssh_user": db_host["ssh_user"],
            "auth_type": db_host["auth_type"],
            "env_code": db_host["env_code"],
            "tags": db_host["tags"],
            "notes": db_host["notes"],
        }, host_id=db_host["id"])
        sync_ip = runner.compute_sync_status()
        self.assertEqual(sync_ip["hosts"]["prod-db-01"]["sync_status"], "never_applied")

        # 6. Plan & sync cache hit without DB writes, invalidate immediately upon write
        eng_mod.invalidate_plan_cache()
        seq_before = db.get_write_seq()
        s1 = runner.compute_sync_status()
        self.assertEqual(len(eng_mod._PLAN_CACHE), 1)
        self.assertEqual(len(eng_mod._SYNC_CACHE), 1)
        s2 = runner.compute_sync_status()
        self.assertEqual(s1, s2)
        self.assertEqual(db.get_write_seq(), seq_before)
        db.set_settings({"fw_default_policy": "drop"})
        self.assertGreater(db.get_write_seq(), seq_before)
        s3 = runner.compute_sync_status()
        self.assertEqual(s3["hosts"]["prod-web-01"]["sync_status"], "outdated")
        self.assertEqual(s3["hosts"]["prod-web-01"]["rule_statuses"]["__intra_env__"], "added")

    def test_conflict_preserved_and_active_block_notice(self):
        import io
        from unittest import mock

        # 1. __FW_APPLIED__ with :CONFLICT=firewalld preserves drift health while recording applied_plan_sha
        plan = runner.compile_firewall_plan()
        out_conflict = f'ok: [prod-db-01] => {{"msg": "__FW_APPLIED__:prod-db-01:{"a" * 64}:CONFLICT=firewalld"}}\n'
        applied = runner._extract_applied_sha(out_conflict, plan=plan, task_id=71)
        self.assertEqual(applied, ["prod-db-01"])
        h_row = [h for h in db.list_hosts() if h["name"] == "prod-db-01"][0]
        self.assertEqual(h_row["applied_plan_sha"], plan["host_desired_meta"]["prod-db-01"]["desired_plan_sha"])
        self.assertEqual(h_row["health_status"], "drift")
        self.assertIn("firewalld", h_row["drift_detail"])
        self.assertEqual(runner.compute_sync_status()["hosts"]["prod-db-01"]["sync_status"], "drift")

        # 2. Active temporary block IP is exposed in sync status and reported when apply reloads table
        btid = db.create_task("block_ip", "prod-db-01", {"block_ip": "203.0.113.55", "block_hours": 2})
        db.finish_task(btid, "success", "ok")
        db.add_block_history("203.0.113.55", 2, "prod-db-01", "brute-force", btid)

        sync_blk = runner.compute_sync_status()
        self.assertIn("203.0.113.55", sync_blk["hosts"]["prod-db-01"]["active_block_ips"])
        self.assertEqual(sync_blk["hosts"]["test-app-01"]["active_block_ips"], [])

        tid = db.create_task("apply", "prod-db-01", "tester")

        class _FakeProc:
            def __init__(self, out_text: str):
                self.stdout = io.StringIO(out_text)
                self.pid = 88888

            def wait(self):
                return 0

        with mock.patch.object(
            runner.subprocess,
            "Popen",
            return_value=_FakeProc(f'ok: [prod-db-01] => {{"msg": "__FW_APPLIED__:prod-db-01:{"b" * 64}"}}\n'),
        ):
            runner._execute_task(tid, "apply", "prod-db-01", {})

        task_row = db.get_task(tid)
        self.assertEqual(task_row["status"], "success")
        self.assertIn("203.0.113.55", task_row["output"])
        self.assertIn("临时应急封 IP", task_row["output"])
        # Without conflict marker, drift is now cleanly cleared
        self.assertEqual(runner.compute_sync_status()["hosts"]["prod-db-01"]["sync_status"], "synced")

    def test_wal_cache_and_rbac_dashboard_policies_scoping(self):
        import sqlite3
        import engine as eng_mod

        for p in db.list_policies():
            db.delete_policy(p["id"])
        pid_prod = db.upsert_policy({
            "priority": 10, "action": "deny", "name": "prod-only-deny",
            "direction": "oneway", "src_type": "any", "src_value": "",
            "dst_type": "env", "dst_value": "prod",
            "proto": "tcp", "ports": [3306], "enabled": True,
        })
        pid_test = db.upsert_policy({
            "priority": 20, "action": "allow", "name": "test-only-allow",
            "direction": "oneway", "src_type": "zone", "src_value": "mgmt_net",
            "dst_type": "env", "dst_value": "test",
            "proto": "tcp", "ports": [8000], "enabled": True,
        })

        # Add drop logs for prod vs test and pending changes for prod vs test
        db.add_drop_logs([
            {"host_name": "prod-db-01", "src_ip": "1.1.1.1", "dst_ip": "10.10.1.21", "dst_port": 3306, "proto": "tcp", "reason": "drop", "log_hash": "h1"},
            {"host_name": "prod-web-01", "src_ip": "1.1.1.2", "dst_ip": "10.10.1.11", "dst_port": 80, "proto": "tcp", "reason": "drop", "log_hash": "h2"},
            {"host_name": "test-app-01", "src_ip": "2.2.2.2", "dst_ip": "10.30.1.11", "dst_port": 8000, "proto": "tcp", "reason": "drop", "log_hash": "h3"},
        ])
        db.create_change_request("prod-cr", "", "env:prod", "admin", {})
        db.create_change_request("test-cr", "", "env:test", "op_test", {})

        test_op = {"username": "op_test", "role": "operator", "allowed_envs": ["test"]}
        admin_user = {"username": "admin", "role": "admin", "allowed_envs": ["*"]}

        # /api/policies hides out_of_scope prod policy for test-only operator
        pols_test = app_mod.api_list_policies(user=test_op)
        pol_ids_test = [p["id"] for p in pols_test["items"]]
        self.assertIn(pid_test, pol_ids_test)
        self.assertNotIn(pid_prod, pol_ids_test)

        # /api/dashboard scopes drops, policies, and pending_changes to test env
        dash_test = app_mod.api_dashboard(user=test_op)
        dash_admin = app_mod.api_dashboard(user=admin_user)
        self.assertEqual(dash_test["kpi"]["drops_24h"], 1)
        self.assertEqual(dash_admin["kpi"]["drops_24h"], 3)
        self.assertEqual(dash_test["kpi"]["total_policies"], 1)
        self.assertEqual(dash_test["kpi"]["deny_policies"], 0)
        self.assertEqual(dash_admin["kpi"]["total_policies"], 2)
        self.assertEqual(dash_test["kpi"]["pending_changes"], 1)
        self.assertEqual(dash_admin["kpi"]["pending_changes"], 2)

        # Simulate another worker process mutating SQLite directly (bypassing db.get_write_seq())
        eng_mod.invalidate_plan_cache()
        plan_before = runner.compile_firewall_plan()
        self.assertEqual(plan_before["default_policy"], "accept")
        seq_before = db.get_write_seq()

        ext_conn = sqlite3.connect(str(db.DB_PATH))
        try:
            ext_conn.execute("UPDATE settings SET value='drop' WHERE key='fw_default_policy'")
            ext_conn.commit()
        finally:
            ext_conn.close()

        self.assertEqual(db.get_write_seq(), seq_before)
        plan_after = runner.compile_firewall_plan()
        self.assertEqual(plan_after["default_policy"], "drop")

    def test_direct_and_approved_actions_bind_to_authorized_hosts(self):
        from fastapi import Response
        from secrets import token_urlsafe

        password = token_urlsafe()
        db.create_user("op_test", "test", password, "operator", ["test"])
        op = app_mod.login(app_mod.LoginReq(username="op_test", password=password), Response())
        self.assertEqual(op["allowed_envs"], ["test"])
        admin = {"username": "admin", "role": "admin", "allowed_envs": ["*"]}
        for invalid in ("all", "env:prod", "test-app-01,prod-db-01", "missing", "test-app-01,", ""):
            with self.subTest(invalid=invalid), patch.object(runner, "start_task") as start:
                for action in ("check", "apply", "reconcile"):
                    with self.assertRaises(HTTPException) as err:
                        app_mod.api_run_task(app_mod.RunTaskReq(action=action, target=invalid), user=op)
                    self.assertIn(err.exception.status_code, (400, 403))
                with self.assertRaises(HTTPException):
                    app_mod.api_create_change(app_mod.ChangeReq(title="bad", target=invalid), user=op)
                start.assert_not_called()

        with patch.object(runner, "start_task", return_value=70) as start:
            app_mod.api_run_task(app_mod.RunTaskReq(action="apply", target="test-app-01"), user=op)
            self.assertEqual(list(start.call_args.kwargs["expected_targets"]), ["test-app-01"])
            db.set_settings({"require_approval_prod": "true"})
            cr = app_mod.api_create_change(app_mod.ChangeReq(title="allowed", target="env:test"), user=op)
            app_mod.api_approve_change(cr["id"], app_mod.ReviewReq(), user=admin)
            app_mod.api_apply_change(cr["id"], user=admin)
            self.assertEqual(list(start.call_args.kwargs["expected_targets"]), ["test-app-01"])
            self.assertEqual(start.call_count, 2)

        cr = app_mod.api_create_change(app_mod.ChangeReq(title="frozen", target="env:test"), user=op)
        app_mod.api_approve_change(cr["id"], app_mod.ReviewReq(), user=admin)
        db.upsert_host({"name": "new-host", "ip": "192.0.2.1", "env_code": "test"})
        with patch.object(runner, "start_task") as start, self.assertRaises(HTTPException) as err:
            app_mod.api_apply_change(cr["id"], user=admin)
        self.assertEqual(err.exception.status_code, 409)
        start.assert_not_called()

    def test_reserved_inventory_name_cannot_expand_a_single_host_to_all(self):
        with self.assertRaisesRegex(ValueError, "保留字"):
            db.upsert_host({"name": "all", "ip": "192.0.2.11"})
        # Old databases can have this ambiguous name. Require a rename even for admins.
        with db.get_conn() as conn:
            conn.execute("UPDATE hosts SET name='all' WHERE name='test-app-01'")
        admin = {"username": "admin", "role": "admin", "allowed_envs": ["*"]}
        with patch.object(runner, "start_task") as start, self.assertRaises(HTTPException) as err:
            app_mod.api_run_task(app_mod.RunTaskReq(action="apply", target="all"), user=admin)
        self.assertEqual(err.exception.status_code, 400)
        start.assert_not_called()

    def test_restricted_topology_job_keeps_peers_in_scope(self):
        import io

        op = {"username": "tester", "role": "operator", "allowed_envs": ["test"]}
        req = app_mod.RunTaskReq(action="probe_topo", target="test-app-01", params={"allowed_envs": ["*"]})
        with patch.object(runner.threading, "Thread") as thread:
            app_mod.api_run_task(req, user=op)
        with patch.object(runner.subprocess, "Popen") as proc:
            proc.return_value.wait.return_value = 0
            proc.return_value.stdout = io.StringIO("")
            runner._execute_task(*thread.call_args.kwargs["args"])
        cmd = proc.call_args.args[0]
        extra = json.loads(cmd[cmd.index("-e") + 1])
        self.assertEqual([h["name"] for h in extra["probe_targets"]], ["test-app-01"])

    def test_production_approval_is_optional_and_honors_both_scopes(self):
        db.create_user("op_prod", "prod", "test-password", "operator", ["prod"])
        op = db.get_user_by_username("op_prod")
        admin = {"username": "admin", "role": "admin", "allowed_envs": ["*"]}
        restricted_admin = {**admin, "allowed_envs": ["test"]}
        req = app_mod.RunTaskReq(action="apply", target="prod-web-01")
        with patch.object(runner, "start_task", return_value=72) as start:
            self.assertEqual(app_mod.api_run_task(req, user=op)["task_id"], 72)
            db.set_settings({"require_approval_prod": "true"})
            with self.assertRaises(HTTPException) as err:
                app_mod.api_run_task(req, user=op)
            self.assertEqual(err.exception.status_code, 403)
            cr = app_mod.api_create_change(app_mod.ChangeReq(title="prod", target=req.target), user=op)
            with self.assertRaises(HTTPException):
                app_mod.api_approve_change(cr["id"], app_mod.ReviewReq(), user=restricted_admin)
            app_mod.api_approve_change(cr["id"], app_mod.ReviewReq(), user=admin)
            with self.assertRaises(HTTPException):
                app_mod.api_apply_change(cr["id"], user=restricted_admin)
            self.assertEqual(app_mod.api_apply_change(cr["id"], user=admin)["task_id"], 72)
            self.assertEqual(list(start.call_args.kwargs["expected_targets"]), ["prod-web-01"])
            self.assertEqual(start.call_count, 2)

    def test_authorized_inventory_and_queued_host_change(self):
        import shutil
        import subprocess

        op = {"username": "tester", "role": "operator", "allowed_envs": ["test"]}
        targets = app_mod._authorized_targets(op, "test-app-01")
        workdir = runner._build_runtime_dir("test-app-01", expected_targets=targets)
        try:
            inventory = (workdir / "inventory/hosts.ini").read_text()
            self.assertNotIn("prod-", inventory)
            self.assertIn("test-app-01", inventory)
            if shutil.which("ansible-playbook"):
                # No --limit: even the whole inventory must be scoped.
                output = subprocess.check_output(
                    ["ansible-playbook", "playbooks/apply.yml", "--list-hosts"], cwd=workdir, text=True,
                )
                self.assertIn("test-app-01", output)
                self.assertNotIn("prod-", output)
        finally:
            shutil.rmtree(workdir)
        host = next(h for h in db.list_hosts() if h["name"] == "test-app-01")
        db.upsert_host({**host, "env_code": "prod"}, host_id=host["id"])
        task = db.create_task("apply", host["name"], {})
        with patch.object(runner.subprocess, "Popen") as proc:
            runner._execute_task(task, "apply", host["name"], {}, targets)
            proc.assert_not_called()
        self.assertEqual(db.get_task(task)["status"], "failed")

    def test_discovery_and_topology_preserve_drift_until_verified(self):
        host = "prod-db-01"
        sha = "f" * 64
        runner._extract_applied_sha(f"__FW_APPLIED__:{host}:{sha}", runner.compile_firewall_plan(), 32)

        def audit(table_rc, forward="chain forward {"):
            data = dict(host=host, cfg_sha=sha, table_rc=table_rc, table_lines=["chain input {", forward])
            runner._extract_audit_data("__FW_AUDIT_B64__:" + base64.b64encode(json.dumps(data).encode()).decode())

        audit(1)
        runner._extract_discover_summary(f"fatal: [{host}]: UNREACHABLE")
        sync = runner.compute_sync_status()["hosts"][host]
        self.assertEqual(sync["ssh_status"], "offline")
        self.assertEqual(sync["sync_status"], "drift")
        runner._extract_discover_summary(json.dumps({"msg": [host + " Ubuntu 24.04", "nft: nftables"]}))
        data = dict(host=host, listening=[22])
        runner._extract_probe_data("__FW_PROBE_B64__:" + base64.b64encode(json.dumps(data).encode()).decode())
        sync = runner.compute_sync_status()["hosts"][host]
        self.assertEqual(sync["ssh_status"], "online")
        self.assertEqual(sync["sync_status"], "drift")
        self.assertTrue(sync["needs_apply"])
        self.assertIn("无法读取", sync["diff_summary"])
        audit(0, '  chain forward_backup { comment "chain forward {"')
        sync = runner.compute_sync_status()["hosts"][host]
        self.assertTrue(sync["needs_apply"])
        self.assertEqual(sync["sync_status"], "drift")
        self.assertIn("缺少 forward 链", sync["diff_summary"])
        audit(0)
        self.assertEqual(runner.compute_sync_status()["hosts"][host]["sync_status"], "synced")

    def test_old_results_cannot_mark_a_replaced_endpoint_synced_or_removed(self):
        host = next(h for h in db.list_hosts() if h["name"] == "test-app-01")
        plan = runner.compile_firewall_plan()
        marker = f'__FW_APPLIED__:test-app-01:{"a"*64}:LOAD=created'
        db.upsert_host({**host, "ip": "192.0.2.99"}, host_id=host["id"])
        self.assertEqual(runner._extract_applied_sha(marker, plan, 77), [])
        self.assertEqual(runner.compute_sync_status()["hosts"][host["name"]]["sync_status"], "never_applied")
        # A -> B -> A, including changes less than one second apart.
        db.upsert_host(host, host_id=host["id"])
        self.assertEqual(runner._extract_applied_sha(marker, plan, 77), [])
        self.assertEqual(runner._extract_applied_sha(marker, runner.compile_firewall_plan(), 78), [host["name"]])
        self.assertEqual(runner._extract_removed_hosts("__FW_REMOVED__:test-app-01", plan, 79), [])
        self.assertEqual(db.get_host(host["id"])["applied_task_id"], 78)
        self.assertEqual(runner._extract_applied_sha(marker, plan, 80), [])
        self.assertEqual(db.get_host(host["id"])["applied_task_id"], 78)
        db.delete_host(host["id"])
        new_id = db.upsert_host(host)
        self.assertEqual(runner._extract_applied_sha(marker, plan, 81), [])
        self.assertIsNone(db.get_host(new_id)["applied_task_id"])

    def test_disabled_policies_and_offline_readiness_are_scoped(self):
        for p in db.list_policies():
            db.delete_policy(p["id"])
        op = {"username": "tester", "role": "operator", "allowed_envs": ["test"]}
        admin = {"username": "admin", "role": "admin", "allowed_envs": ["*"]}
        p = dict(priority=10, name="prod-only", action="deny", direction="oneway", src_type="any",
                 src_value="", dst_type="env", dst_value="prod", proto="tcp", ports=[80], enabled=True)
        pid = db.upsert_policy(p)
        plan = runner.compile_firewall_plan()
        for h in ("prod-web-01", "test-app-01"):
            runner._extract_applied_sha(f'__FW_APPLIED__:{h}:{"a"*64}', plan, 10)
        db.upsert_policy({**p, "enabled": False}, policy_id=pid)
        db.upsert_policy({**p, "enabled": False, "name": "test-only", "dst_type": "tag", "dst_value": "web"})
        db.upsert_policy({**p, "enabled": False, "name": "prod-host", "dst_type": "host", "dst_value": "prod-db-01"})
        self.assertEqual([p["name"] for p in app_mod.api_list_policies(user=op)["items"]], ["test-only"])
        self.assertNotIn(str(pid), app_mod.api_sync_status(user=op)["policies"])
        self.assertEqual(app_mod.api_dashboard(user=op)["kpi"]["total_policies"], 1)
        self.assertEqual(app_mod.api_sync_status(user=admin)["policies"][str(pid)]["status"], "pending_disable")
        scoped = app_mod.api_offline_status(user=op)
        self.assertEqual((scoped["total_hosts"], scoped["online_hosts"], scoped["pending_hosts"]), (1, 1, 0))
        self.assertTrue(scoped["warnings"])
        self.assertFalse(scoped["safe_to_stop"])
        global_state = app_mod.api_offline_status(user=admin)
        self.assertEqual((global_state["total_hosts"], global_state["pending_hosts"]), (3, 2))
        self.assertFalse(global_state["safe_to_stop"])
        for host in db.list_hosts():
            runner._extract_applied_sha(f'__FW_APPLIED__:{host["name"]}:{"b"*64}', runner.compile_firewall_plan(), 11)
        self.assertTrue(app_mod.api_offline_status(user=admin)["safe_to_stop"])

    def test_sync_cache_expires_without_db_writes(self):
        host = "test-app-01"
        now = int(time.time())
        with patch("time.time", return_value=now):
            for ip, hours in (("192.0.2.7", 1), ("2001:db8::7", 2)):
                tid = db.create_task("block_ip", host, {})
                db.finish_task(tid, "success")
                db.add_block_history(ip, hours, host, "", tid)
            seq = db.get_write_seq()
            self.assertEqual(len(runner.compute_sync_status()["hosts"][host]["active_block_ips"]), 2)
        with patch("time.time", return_value=now + 3600):
            self.assertEqual(runner.compute_sync_status()["hosts"][host]["active_block_ips"], ["2001:db8::7"])
        with patch("time.time", return_value=now + 7200):
            self.assertEqual(runner.compute_sync_status()["hosts"][host]["active_block_ips"], [])
        self.assertEqual(seq, db.get_write_seq())

    def test_batch_logs_only_observed_loads_and_skips_changed_endpoints(self):
        import io
        from unittest.mock import Mock

        tid = db.create_task("block_ip", "all", {})
        db.finish_task(tid, "success")
        db.add_block_history("192.0.2.7", 1, "all", "test", tid)
        task = db.create_task("apply", "all", {})

        def run_batch(*args, **kwargs):
            host = next(h for h in db.list_hosts() if h["name"] == "prod-web-01")
            db.upsert_host({**host, "ip": "192.0.2.5"}, host_id=host["id"])
            proc = Mock()
            proc.wait.return_value = 0
            proc.stdout = io.StringIO(
                f'__FW_APPLIED__:test-app-01:{"a"*64}:LOAD=skipped\n'
                f'__FW_APPLIED__:prod-db-01:{"b"*64}:CONFLICT=ufw:LOAD=created\n'
                f'__FW_APPLIED__:prod-web-01:{"c"*64}:LOAD=reloaded\n'
            )
            return proc

        with patch.object(runner.subprocess, "Popen", side_effect=run_batch):
            runner._execute_task(task, "apply", "all", {})
        sync = runner.compute_sync_status()["hosts"]
        self.assertEqual(sync["test-app-01"]["active_block_ips"], ["192.0.2.7"])
        self.assertEqual(sync["prod-db-01"]["active_block_ips"], [])
        self.assertEqual(sync["prod-db-01"]["sync_status"], "drift")
        self.assertEqual(sync["prod-web-01"]["sync_status"], "never_applied")
        row = db.get_task(task)
        self.assertEqual(row["status"], "failed")
        self.assertIn("跳过旧结果：prod-web-01", row["output"])
        self.assertIn("规则未重载", row["output"])
        self.assertIn("已新建规则表", row["output"])
        self.assertNotIn("已清空", row["output"])

    def test_ansible_tasks_yaml_and_runtime_dir(self):
        import shutil
        import yaml

        # Verify Ansible role tasks YAML parses cleanly after edits
        tasks_file = Path(__file__).resolve().parents[2] / "ansible-firewall" / "roles" / "firewall" / "tasks" / "main.yml"
        parsed_tasks = yaml.safe_load(tasks_file.read_text(encoding="utf-8"))
        self.assertIsInstance(parsed_tasks, list)
        self.assertTrue(any("CONFLICT=" in str(t) for t in parsed_tasks))

        # Verify _build_runtime_dir generates valid YAML group_vars and host_vars
        workdir = runner._build_runtime_dir(target="all")
        try:
            gv = yaml.safe_load((workdir / "playbooks" / "group_vars" / "all.yml").read_text(encoding="utf-8"))
            self.assertIn("fw_zones", gv)
            self.assertIn("mgmt_net", gv["fw_zones"])
            hv = yaml.safe_load((workdir / "playbooks" / "host_vars" / "prod-db-01.yml").read_text(encoding="utf-8"))
            self.assertIn("fw_host_rules", hv)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
