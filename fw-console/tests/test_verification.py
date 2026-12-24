import csv
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "fw-console"))
import app
import db
import runner
import verification as vf

spec = importlib.util.spec_from_file_location("collector", ROOT / "ansible-firewall/playbooks/verify.py")
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class VerificationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.enterContext(patch.multiple(db, DATA_DIR=base, DB_PATH=base / "test.db"))
        self.enterContext(patch.object(runner, "ANSIBLE_SRC_DIR", ROOT / "ansible-firewall"))
        self.enterContext(patch.dict(os.environ, {"SEMAPHORE_ADMIN": "tester"}))
        db.init_db()
        self.user = dict(username="tester", role="admin", allowed_envs=["*"])
        db.set_settings({"probe_ports": "443,3306"})
        for i, env in enumerate(("prod", "test")):
            for j in (1, 2):
                db.upsert_host(dict(name=env+str(j), ip=f"192.0.2.{10*i+j}", env_code=env,
                                    tags=["first"] if j == 1 else [], secret="not-in-reports"))
        self.default_id = next(p["id"] for p in db.list_policies() if p["dst_value"] == "test" and p["src_value"] == "prod")

    def apply(self, load="created", names=None):
        tid = db.create_task("apply", "all", {})
        plan = runner.compile_firewall_plan()
        for h in db.list_hosts():
            if names and h["name"] not in names:
                continue
            line = "__FW_APPLIED__:" + h["name"] + ":" + "a"*64 + ":LOAD=" + load
            self.assertEqual(runner._extract_applied_sha(line, plan, tid), [h["name"]])
        db.finish_task(tid, "success")
        return tid

    def exception(self, **opts):
        return db.upsert_policy({**dict(name="=Example", action="allow", priority=1, proto="tcp", ports=[443],
                                       src_type="env", src_value="test", dst_type="env", dst_value="prod"), **opts})

    def build(self, mode="incremental", **params):
        return vf.build(dict(mode=mode, **params), ["*"])

    def test_many_to_many_directions_priority_same_env_and_tags(self):
        pid = self.exception(src_type="tag", src_value="first")
        self.apply()
        full = self.build("full")
        self.assertEqual(full["preview"]["counts"]["pairs"], 12)
        self.assertEqual(full["preview"]["counts"]["total"], 24)
        self.assertTrue(all(r["src"] != r["dst"] for r in full["rows"]))
        opts = dict(src_env="test", dst_env="prod", ports=[443])
        one = self.build("environment", **opts)
        self.assertEqual(one["preview"]["counts"]["pairs"], 4)
        self.assertEqual(one["preview"]["counts"]["allow"], 2)
        both = self.build("environment", both=True, **opts)
        self.assertEqual(both["preview"]["counts"]["pairs"], 8)
        self.assertEqual(both["preview"]["counts"]["deny"], 6)
        policy = self.build("policy", policy_id=self.default_id, ports=[443])
        self.assertEqual(policy["rows"], both["rows"])
        self.assertEqual(sum(r["policy_id"] == pid for r in policy["rows"]), 2)
        same = self.build("environment", src_env="prod", dst_env="prod", both=True)
        self.assertEqual(same["preview"]["counts"]["pairs"], 2)

    def test_incremental_add_remove_move_port_and_scope(self):
        self.assertFalse(self.build()["rows"])
        self.apply()
        pid = self.exception(ports=[8443])
        self.assertEqual(self.build()["preview"]["counts"]["pairs"], 12)
        self.apply("reloaded")
        rows = self.build()["rows"]
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(r["port"] == 8443 and r["before"] == "deny" and r["expected"] == "allow" for r in rows))
        db.upsert_policy(dict(db.get_policy(pid), ports=[9443], src_type="host", src_value="test1"), pid)
        self.assertEqual(self.build()["rows"], rows)  # edits are still a draft
        tid = self.apply("reloaded", ["prod2"])
        change = self.build()
        self.assertEqual(change["preview"]["deployment_id"], tid)
        self.assertEqual({(r["src"], r["dst"], r["port"], r["expected"]) for r in change["rows"]},
                         {("test1", "prod2", 8443, "deny"), ("test2", "prod2", 8443, "deny"),
                          ("test1", "prod2", 9443, "allow")})
        db.delete_policy(pid)
        self.apply("reloaded", ["prod2"])
        self.assertEqual([r["port"] for r in self.build()["rows"]], [9443])
        self.apply("skipped", ["prod2"])
        self.assertEqual(self.build()["rows"], [])

    def test_legacy_upgrade_recovers_only_matching_baseline_without_applying(self):
        self.apply()
        before = db.list_hosts()
        with db.get_conn() as conn:
            conn.execute("DROP TABLE verification_plans")
            conn.execute("DROP TABLE verification_reports")
        db.init_db()
        vf.seed_baselines()
        self.assertEqual(db.list_hosts(), before)
        self.assertFalse(self.build()["rows"])
        self.assertIn("缺少下发前记录", str(self.build()["preview"]["warnings"]))
        self.assertEqual(self.build("full")["preview"]["counts"]["ready"], 24)
        self.exception()
        self.apply("reloaded")
        self.assertEqual(len(self.build()["rows"]), 4)
        db.update_host_applied_state("prod1", "", clear=True)
        self.assertNotIn(1, db.verification_plans())

    def test_policy_zone_range_management_and_blocks(self):
        db.upsert_zone("mgmt_net", "管理", ["192.0.2.11/32"], "")
        pid = self.exception(src_type="zone", src_value="mgmt_net", ports=[22, "442-444", "3000-3999"])
        self.apply()
        plan = self.build("policy", policy_id=pid)
        self.assertEqual(plan["preview"]["ports"], [22, 442, 443, 444, 3000, 3306, 3999])
        self.assertEqual(self.build("policy", policy_id=pid, ports=[3500, 5123])["preview"]["ports"], [3500])
        self.assertEqual([r["rule"] for r in plan["rows"] if r["port"] == 22], ["ssh-from-mgmt"]*2)
        db.add_block_history("192.0.2.11", 1, "prod1", "test", db.create_task("block_ip", "prod1", {}))
        db.finish_task(db.list_tasks()[0]["id"], "success")
        rows = self.build("policy", policy_id=pid, ports=[22])["rows"]
        self.assertEqual({r["dst"]: r["expected"] for r in rows}, {"prod1": "deny", "prod2": "allow"})
        with self.assertRaisesRegex(ValueError, "应急封禁"):
            vf.check_current(plan)

    def test_stop_drift_and_duplicate_addresses_are_not_success(self):
        self.apply()
        plan = self.build("full")
        with patch.object(runner.threading, "Thread") as thread:
            tid = runner.start_verification(plan, self.user)
        self.assertTrue(runner.stop_task(tid))
        with patch.object(runner, "_verification_phase") as phase:
            runner._execute_verification(*thread.call_args.kwargs["args"])
            phase.assert_not_called()
        self.assertEqual(db.get_task(tid)["status"], "failed")
        self.assertIsNone(db.verification_json(tid))
        db.update_host_health("prod2", "drift")
        with self.assertRaisesRegex(ValueError, "漂移"):
            vf.check_current(plan)
        db.upsert_host(dict(name="other", ip="192.0.2.1", env_code="qa"))
        cases = self.build("environment", src_env="test", dst_env="prod")["rows"]
        self.assertTrue(all(r["skip"] for r in cases))

    def test_matrix_for_45_hosts_respects_authorization_and_delta(self):
        with db.get_conn() as conn:
            conn.execute("DELETE FROM hosts")
        for i in range(45):
            env = ("prod", "test", "qa")[i // 15]
            db.upsert_host(dict(name=f"node{i}", ip=f"192.0.2.{i+1}", env_code=env))
        self.apply()
        full = self.build("full")["preview"]
        self.assertEqual(full["counts"]["pairs"], 45 * 44)
        self.assertEqual(len(full["matrix"]), 9)
        restricted = vf.build({"mode": "full"}, ["test", "prod"])["preview"]
        self.assertEqual(restricted["counts"]["pairs"], 30 * 29)
        self.assertNotIn("qa", restricted["environments"])
        self.exception(ports=[8443])
        self.apply("reloaded", names=["node0", "node1"])
        self.assertEqual(len(self.build()["rows"]), 30)

    def test_udp_and_missing_listeners_do_not_initiate_connections(self):
        pid = self.exception(proto="udp", ports=[53])
        self.apply()
        plan = self.build("policy", policy_id=pid)
        def unexpected(*_):
            self.fail("unexpected remote action")
        report = vf.evaluate(plan, unexpected, 1, 0)
        self.assertEqual(report["counts"]["unknown"], 4)
        def no_listeners(phase, data):
            self.assertEqual(phase, "prepare")
            return {"prod1": {"ports": []}, "prod2": {"ports": None}}
        report = vf.evaluate(self.build("full"), no_listeners, 2, 0)
        self.assertEqual(report["counts"]["unknown"], report["counts"]["total"])
        self.assertFalse(report["counts"]["pass"])

    def test_only_fresh_correlated_evidence_counts(self):
        self.exception(src_type="host", src_value="test1")
        self.apply()
        plan = self.build("environment", src_env="test", dst_env="prod", ports=[443])
        def phase(name, data):
            if name == "prepare":
                return {n: {"ports": [443], "cursor": "s=123;i=456"} for n in data}
            if name == "connect":
                # test1 is allowed; test2 must be blocked in both directions to prod hosts.
                return {"test1": [[0, "open", 41201], [2, "timeout", 41202], [1, "open", 41100]],
                        "test2": [[1, "timeout", 41203], [3, "open", 41204]]}
            self.assertEqual(data["prod1"]["checks"], [[1, "192.0.2.12", 41203, 443]])
            return {"prod1": [1, 2]}
        report = vf.evaluate(plan, phase, 1, 0)
        self.assertEqual([r["status"] for r in report["details"]], ["pass", "pass", "unknown", "fail"])
        self.assertEqual(report["matrix"][0]["fail"], 1)
        self.assertEqual(report["counts"]["unknown"], 1)

    def test_target_journal_requires_exact_tuple_new_cursor_and_local_delivery(self):
        data = {"cursor": "s=123", "ip": "192.0.2.1", "checks": [[1, "192.0.2.11", 45201, 443]]}
        entry = "fw_managed drop: IN=eth0 OUT= SRC=192.0.2.11 DST=192.0.2.1 PROTO=TCP SPT=45201 DPT=443"
        for line, expected in [(entry, [1]), (entry.replace("45201", "45202"), []),
                               (entry.replace("OUT= ", "OUT=br0 "), []), (entry.replace("TCP", "UDP"), []),
                               (entry.replace("fw_managed", "other"), []), ("", [])]:
            with patch.object(collector, "listeners", return_value={443}), patch.object(collector, "read", return_value=line) as read:
                self.assertEqual(collector.drops(data), expected)
                self.assertIn("--after-cursor=s=123", read.call_args.args)
        with patch.object(collector, "read", return_value="LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\nLISTEN 0 10 127.0.0.1:80 *:*"):
            self.assertEqual(collector.listeners("192.0.2.1"), {443})

    def test_preview_bound_run_roles_retention_and_reports(self):
        self.exception()
        self.apply()
        preview = app.api_verification_preview(app.VerificationReq(mode="full"), self.user)
        req = app.VerificationRunReq(mode="full", plan_id=preview["plan_id"])
        with patch.object(runner.threading, "Thread") as thread:
            tid = app.api_verification_run(req, self.user)["task_id"]
            with self.assertRaises(HTTPException):
                app.api_verification_run(req, self.user)
        def results(t, workdir, name, data):
            self.assertEqual(t, tid)
            if name == "prepare":
                return {n: {"ports": [443, 3306]} for n in data}
            return {n: [[i, "open", 45678] for i, _, _ in items["checks"]] for n, items in data.items()}
        with patch.object(runner, "_verification_phase", side_effect=results):
            runner._execute_verification(*thread.call_args.kwargs["args"])
        task = db.get_task(tid)
        self.assertEqual(task["status"], "success", task)
        self.assertNotIn("not-in-reports", str(task))
        viewer = dict(role="viewer", allowed_envs=["test", "prod"])
        response = app.api_diagnosis_report(tid, viewer)
        report = json.loads(response.body)
        self.assertEqual(len(report["details"]), 24)
        self.assertGreater(report["counts"]["fail"], 0)
        self.assertNotIn("not-in-reports", str(report))
        text = app.api_diagnosis_report(tid, viewer, "csv").body.decode("utf-8-sig")
        self.assertEqual(len(list(csv.reader(io.StringIO(text)))), 25)
        self.assertIn("'=Example", text)
        restricted = dict(role="operator", allowed_envs=["test"])
        for fn in [app.api_diagnosis_report, app.api_get_task, app.api_stop_task]:
            with self.assertRaises(HTTPException):
                fn(tid, restricted)
        self.assertNotIn(tid, [t["id"] for t in app.api_list_tasks(user=restricted)["items"]])
        self.assertEqual(app.api_verification_preview(app.VerificationReq(mode="full"), restricted)["counts"]["pairs"], 2)
        with self.assertRaises(HTTPException):
            app.api_verification_preview(app.VerificationReq(mode="environment", src_env="prod", dst_env="test"), restricted)
        db.cleanup_old_records(keep_tasks=0)
        self.assertIsNone(db.verification_json(tid))

    def test_no_unsolicited_or_stale_verification(self):
        with self.assertRaises(ValidationError):
            app.VerificationReq(mode="full", targets=["192.0.2.99"])
        with self.assertRaises(HTTPException):
            app.api_run_task(app.RunTaskReq(action="verify"), self.user)
        with self.assertRaises(HTTPException):
            app.require_roles("admin", "operator")({"role": "viewer"})
        self.apply()
        preview = app.api_verification_preview(app.VerificationReq(), self.user)
        req = app.VerificationRunReq(plan_id=preview["plan_id"])
        self.assertEqual(preview["mode"], "incremental")
        with patch.object(runner.threading, "Thread") as thread:
            tid = app.api_verification_run(req, self.user)["task_id"]
        host = db.list_hosts()[0]
        db.upsert_host(dict(host, ip="192.0.2.78"), host["id"])
        with self.assertRaises(HTTPException) as stale:
            app.api_verification_run(req, self.user)
        self.assertEqual(stale.exception.status_code, 409)
        with patch.object(runner, "_verification_phase") as phase:
            runner._execute_verification(*thread.call_args.kwargs["args"])
            phase.assert_not_called()
        self.assertEqual(db.get_task(tid)["status"], "failed")
        self.assertIsNone(db.verification_json(tid))

    @unittest.skipUnless(shutil.which("ansible-playbook"), "requires ansible-core")
    def test_real_playbook_transports_only_structured_evidence(self):
        tid = db.create_task("verify", "test", {})
        workdir = runner._build_runtime_dir(target="test1", verifying=True)
        self.addCleanup(shutil.rmtree, workdir, ignore_errors=True)
        (workdir / "inventory/hosts.ini").write_text(
            f"[all_managed]\ntest1 ansible_connection=local ansible_remote_tmp={workdir}/tmp\n")
        # No connections. Exercise argv, stdin, no_log, the remote script and marker decoding.
        data = {"test1": {"ip": "192.0.2.11", "checks": []}}
        self.assertEqual(runner._verification_phase(tid, workdir, "connect", data), {"test1": []})
