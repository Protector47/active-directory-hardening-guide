import contextlib
import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "adcheck"))
import adcheck

FIXTURES = ROOT / "tools" / "adcheck" / "fixtures"
D = "S-1-5-21-100-200-300"


class CheckerTests(unittest.TestCase):
    def setUp(self):
        self.good = adcheck.load_json(FIXTURES / "good.json")
        self.bad = adcheck.load_json(FIXTURES / "bad.json")

    def result(self, n, data=None, approvals=None):
        cid = "ADH-%02d" % n
        report = adcheck.evaluate(self.good if data is None else data, approvals, [cid])
        return report["results"][0]

    def status(self, n, expected, data=None, approvals=None):
        r = self.result(n, data, approvals)
        self.assertEqual(r["status"], expected, r)
        return r

    def p(self, name):
        return next(p for p in self.good["principals"] if p["name"] == name)

    def cfg(self, index=0):
        return self.good["domainControllers"][index]["configuration"]

    def ago(self, days):
        now = datetime(2026, 12, 31, 5, 0, tzinfo=timezone.utc)
        return (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def test_good_fixture_passes_all_automated_controls(self):
        report = adcheck.evaluate(self.good)
        self.assertEqual(report["summary"]["pass"], len(adcheck.RULES))
        self.assertEqual(adcheck.exit_code(report, "low"), 0)

    def test_bad_fixture_fails_all_automated_controls(self):
        report = adcheck.evaluate(self.bad)
        self.assertEqual(report["summary"]["fail"], len(adcheck.RULES))

    def test_checker_rules_exist_in_catalog(self):
        metadata = adcheck.load_json(adcheck.METADATA)
        self.assertTrue(set(adcheck.RULES) <= set(metadata))

    def test_manual_controls_are_not_reported_as_passed(self):
        report = adcheck.evaluate(self.good)
        manual = [r for r in report["results"] if r["id"] not in adcheck.RULES]
        self.assertTrue(manual)
        self.assertTrue(all(r["status"] == "manual" for r in manual))

    def test_missing_sections_are_unknown(self):
        minimal = {k: self.good[k] for k in ("schemaVersion", "collectedAt", "domain")}
        report = adcheck.evaluate(minimal)
        for r in report["results"]:
            expected = "unknown" if r["id"] in adcheck.RULES else "manual"
            if r["id"] in ("ADH-46", "ADH-52"):
                expected = "pass"
            self.assertEqual(r["status"], expected, r)

    def test_null_sections_are_unknown(self):
        self.good["domain"] = {}
        for key in list(self.good):
            if key not in ("schemaVersion", "collectedAt", "domain"):
                self.good[key] = None
        report = adcheck.evaluate(self.good)
        self.assertEqual(report["summary"]["pass"], 0)

    def test_domain_admin_upper_limit(self):
        g = self.good["groups"]["domainAdmins"]
        for i in range(4):
            g["members"].append({"name": "extra%d" % i, "sid": D + "-%d" % (2000+i), "type": "user"})
        g["count"] = len(g["members"])
        self.status(1, "fail")

    def test_domain_admin_minimum(self):
        g = self.good["groups"]["domainAdmins"]
        g["members"] = g["members"][:1]
        g["count"] = 1
        self.status(1, "fail")

    def test_non_user_domain_admin(self):
        g = self.good["groups"]["domainAdmins"]
        g["members"].append({"name": "WS01$", "sid": D+"-1300", "type": "computer"})
        g["count"] += 1
        self.status(1, "fail")

    def test_group_count_mismatch(self):
        self.good["groups"]["domainAdmins"]["count"] = 9
        self.status(1, "unknown")

    def test_child_domain_skips_forest_groups(self):
        for key in ("enterpriseAdmins", "schemaAdmins"):
            self.good["groups"][key] = {"applicable": False, "count": 0, "members": []}
        self.status(1, "pass")

    def test_disabled_administrator(self):
        self.p("adm-alice")["enabled"] = False
        self.status(1, "fail")

    def test_approved_operator(self):
        g = self.good["groups"]["dnsAdmins"]
        g.update(count=1, members=[{"name": "alice", "sid": D+"-1201", "type": "user"}])
        self.status(2, "fail")
        self.status(2, "pass", approvals={"ADH-02": [D+"-1201"]})

    def test_admin_sdholder_untrusted_owner(self):
        self.good["permissions"]["adminSDHolder"]["owner"] = D+"-1201"
        self.status(4, "fail")

    def test_deny_acl_is_not_flagged(self):
        entry = {"sid": D+"-513", "type": "Deny", "rights": 0x10000000, "objectType": adcheck.ZERO}
        self.good["permissions"]["adminSDHolder"]["entries"].append(entry)
        self.status(4, "pass")

    def test_replication_approval(self):
        e = {"sid": D+"-1201", "type": "Allow", "rights": 256,
             "objectType": "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"}
        self.good["permissions"]["domainRoot"]["entries"].append(e)
        self.status(5, "fail")
        self.status(5, "pass", approvals={"ADH-05": [D+"-1201"]})

    def test_unrelated_extended_right_is_not_replication(self):
        e = {"sid": D+"-1201", "type": "Allow", "rights": 256,
             "objectType": "11111111-1111-1111-1111-111111111111"}
        self.good["permissions"]["domainRoot"]["entries"].append(e)
        self.status(5, "pass")

    def test_aes256_only_is_allowed(self):
        for i in range(2):
            self.cfg(i)["settings"]["supportedEncTypes"] = 16
        self.status(11, "pass")

    def test_signed_kerberos_mask_fails(self):
        self.cfg()["settings"]["supportedEncTypes"] = -1
        self.status(11, "fail")

    def test_unset_account_encryption_uses_domain_default(self):
        self.p("alice")["encryptionTypes"] = None
        self.status(12, "pass")

    def test_disabled_weak_account_is_ignored(self):
        p = self.p("alice")
        p.update(enabled=False, encryptionTypes=4)
        self.status(12, "pass")

    def test_krbtgt_at_rotation_limit(self):
        self.p("krbtgt")["passwordLastSet"] = self.ago(180)
        self.status(13, "pass")
        self.p("krbtgt")["passwordLastSet"] = self.ago(181)
        self.status(13, "fail")

    def test_krbtgt_missing(self):
        self.good["principals"] = [p for p in self.good["principals"] if p["name"] != "krbtgt"]
        self.status(13, "unknown")

    def test_krbtgt_future_timestamp(self):
        self.p("krbtgt")["passwordLastSet"] = self.ago(-5)
        self.status(13, "unknown")

    def test_rodc_krbtgt_age(self):
        p = copy.deepcopy(self.p("krbtgt"))
        p.update(name="krbtgt_1234", sid=D+"-1600", enabled=True, passwordLastSet=self.ago(300))
        self.good["principals"].append(p)
        self.status(13, "fail")

    def test_fresh_service_account_still_needs_gmsa_review(self):
        self.p("alice")["servicePrincipalNames"] = ["HTTP/app.example.test"]
        self.status(14, "pass")
        self.status(15, "fail")
        self.status(15, "pass", approvals={"ADH-15": ["ALICE"]})

    def test_privileged_service_account_cannot_be_approved(self):
        self.p("adm-alice")["servicePrincipalNames"] = ["HTTP/app.example.test"]
        self.status(14, "fail", approvals={"ADH-14": ["adm-alice"]})

    def test_domain_controller_delegation_is_allowed(self):
        self.assertTrue(self.p("DC01$")["userAccountControl"] & 0x80000)
        self.status(16, "pass")

    def test_workstation_unconstrained_delegation(self):
        self.p("WS01$")["userAccountControl"] |= 0x80000
        self.status(16, "fail")

    def test_disabled_delegation_account_is_ignored(self):
        p = self.p("alice")
        p.update(enabled=False, userAccountControl=512 | 2 | 0x80000)
        self.status(16, "pass")

    def test_resource_delegation_on_disabled_object(self):
        self.p("Guest")["resourceDelegation"] = [D+"-1201"]
        self.status(18, "fail")

    def test_missing_registry_value_is_unknown(self):
        self.cfg()["settings"]["ldapServerIntegrity"] = None
        self.status(24, "unknown")

    def test_unreadable_registry_does_not_use_defaults(self):
        self.cfg()["registryReadable"] = False
        self.status(37, "unknown")

    def test_secure_default_for_absent_dsrm_setting(self):
        self.cfg()["settings"]["dsrmLogonBehavior"] = None
        self.status(37, "pass")

    def test_channel_binding_compatibility_mode_fails(self):
        self.cfg()["settings"]["ldapChannelBinding"] = 1
        self.status(25, "fail")

    def test_partial_collection_preserves_findings(self):
        self.cfg(0)["settings"]["ldapServerIntegrity"] = 0
        self.good["domainControllers"][1]["configuration"] = None
        r = self.status(24, "unknown")
        self.assertEqual(len(r["details"]), 1)
        self.assertIn("dc02", r["message"])

    def test_no_domain_controllers(self):
        self.good["domainControllers"] = []
        self.status(35, "unknown")

    def test_boolean_is_not_accepted_as_integer(self):
        self.cfg()["settings"]["ldapServerIntegrity"] = True
        self.status(24, "unknown")

    def test_laps_overdue(self):
        self.p("WS01$")["lapsExpiration"] = self.ago(6)
        self.status(27, "pass")
        self.p("WS01$")["lapsExpiration"] = self.ago(8)
        self.status(27, "fail")

    def test_laps_disabled_computer_ignored(self):
        self.p("WS01$").update(enabled=False, lapsExpiration=None)
        self.status(27, "pass")

    def test_laps_missing_field_unknown(self):
        del self.p("WS01$")["lapsExpiration"]
        self.status(27, "unknown")

    def test_weaker_fine_grained_policy(self):
        self.good["fineGrainedPolicies"][0]["minLength"] = 6
        self.status(30, "fail")

    def test_missing_resultant_policy(self):
        self.good["resultantAdminPolicies"] = []
        self.status(30, "unknown")

    def test_permanent_lockout_allowed(self):
        self.good["passwordPolicy"]["lockoutMinutes"] = 0
        self.status(32, "pass")

    def test_short_lockout_fails(self):
        self.good["passwordPolicy"]["lockoutMinutes"] = 5
        self.status(32, "fail")

    def test_supported_server_2016_expires(self):
        for d in self.good["domainControllers"]:
            d["operatingSystem"] = "Windows Server 2016"
        self.status(33, "pass")
        self.good["collectedAt"] = "2027-01-13T00:00:00Z"
        for i in range(2):
            self.cfg(i)["latestHotfix"] = "2027-01-10T00:00:00Z"
        self.status(33, "fail")

    def test_absent_spooler(self):
        self.cfg()["spooler"] = {"state": "Absent", "startMode": "Absent"}
        self.status(35, "pass")

    def test_stopped_but_enabled_spooler(self):
        self.cfg()["spooler"]["startMode"] = "Manual"
        self.status(35, "fail")

    def test_readonly_second_controller(self):
        self.good["domainControllers"][1]["isReadOnly"] = True
        self.status(38, "fail")

    def test_no_enterprise_ca(self):
        self.good["certificateServices"] = {"authorities": [], "templates": []}
        for n in range(39, 44):
            self.status(n, "not_applicable")

    def test_ca_flags_unreadable(self):
        self.good["certificateServices"]["authorities"][0]["policyReadable"] = False
        self.status(41, "unknown")

    def test_other_ca_flags_do_not_fail(self):
        self.good["certificateServices"]["authorities"][0]["editFlags"] = 0x1
        self.status(41, "pass")

    def test_server_only_certificate_template(self):
        t = self.good["certificateServices"]["templates"][0]
        t.update(subjectFlags=1, enrollmentFlags=0, extendedKeyUsage=["1.3.6.1.5.5.7.3.1"])
        self.status(39, "pass")
        self.status(40, "pass")

    def test_empty_certificate_usage_requires_review(self):
        t = self.good["certificateServices"]["templates"][0]
        t.update(subjectFlags=1, enrollmentFlags=0, extendedKeyUsage=[])
        self.status(39, "fail")
        self.status(40, "fail")

    def test_smartcard_certificate_template(self):
        t = self.good["certificateServices"]["templates"][0]
        t.update(subjectFlags=1, enrollmentFlags=0, extendedKeyUsage=["1.3.6.1.4.1.311.20.2.2"])
        self.status(40, "fail")

    def test_non_control_plane_gpo_not_evaluated(self):
        self.good["groupPolicies"].append({
            "name": "Delegated workstation policy", "distinguishedName": "CN=Other",
            "controlPlane": False, "acl": None})
        self.status(44, "pass")

    def test_internal_trust_ignores_sid_filtering(self):
        self.good["trusts"][0].update(intraForest=True, sidFiltering=False)
        self.status(47, "pass")

    def test_new_account_without_logon(self):
        self.p("alice").update(lastLogon=None, created=self.ago(3))
        self.status(48, "pass")
        self.p("alice")["created"] = self.ago(91)
        self.status(48, "fail")

    def test_windows_2025_functional_level(self):
        self.good["domain"].update(functionalLevel=10, forestFunctionalLevel=10)
        self.status(52, "pass")

    def test_directory_audit_success_only(self):
        self.cfg()["audit"]["directoryChanges"] = "success"
        self.status(54, "pass")

    def test_unparsed_audit_setting_unknown(self):
        self.cfg()["audit"]["directoryChanges"] = None
        self.status(54, "unknown")

    def test_malformed_principal_is_unknown(self):
        self.good["principals"].append("invalid")
        self.status(12, "unknown")

    def test_invalid_acl_type_unknown(self):
        self.good["permissions"]["domainRoot"]["entries"][0]["type"] = "Other"
        self.status(5, "unknown")

    def test_invalid_snapshot_headers(self):
        for data in ([], {}, {"schemaVersion": 2}, dict(self.good, schemaVersion=True),
                     dict(self.good, collectedAt="yesterday"),
                     dict(self.good, collectedAt="2026-12-31T00:00:00"),
                     dict(self.good, domain=[])):
            with self.subTest(data=type(data).__name__):
                with self.assertRaises(adcheck.InputError):
                    adcheck.evaluate(data)

    def test_unknown_selection(self):
        with self.assertRaises(adcheck.InputError):
            adcheck.evaluate(self.good, selected=["ADH-99"])

    def test_threshold_selection(self):
        report = {"results": [{"status": "fail", "severity": "medium"}]}
        self.assertEqual(adcheck.exit_code(report, "high"), 0)
        self.assertEqual(adcheck.exit_code(report, "medium"), 1)
        self.assertEqual(adcheck.exit_code(report, "low"), 1)
        self.assertEqual(adcheck.exit_code(report, "never"), 0)

    def test_unknown_threshold_behavior(self):
        report = {"results": [{"status": "unknown", "severity": "high"}]}
        self.assertEqual(adcheck.exit_code(report), 1)
        self.assertEqual(adcheck.exit_code(report, unknown="ignore"), 0)

    def test_terminal_control_characters_removed(self):
        self.good["domain"]["name"] = "example\x1b[31m"
        self.assertNotIn("\x1b", adcheck.render_text(adcheck.evaluate(self.good)))


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.good = FIXTURES / "good.json"
        self.bad = FIXTURES / "bad.json"

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = adcheck.main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()

    def write(self, name, content):
        path = self.dir / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_text_output(self):
        code, out, err = self.run_cli(self.good)
        self.assertEqual(code, 0, err)
        self.assertIn("ADH-01", out)
        self.assertIn("Summary:", out)

    def test_json_output(self):
        code, out, _ = self.run_cli(self.bad, "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["domain"], "example.test")

    def test_sarif_output(self):
        code, out, _ = self.run_cli(self.bad, "--format", "sarif")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["version"], "2.1.0")
        run = data["runs"][0]
        self.assertEqual(len(run["results"]), len(adcheck.RULES))
        for result in run["results"]:
            self.assertEqual(run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"], result["ruleId"])

    def test_clean_sarif_has_no_results(self):
        code, out, _ = self.run_cli(self.good, "--format", "sarif")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["runs"][0]["results"], [])

    def test_select_controls(self):
        code, out, _ = self.run_cli(self.bad, "--format", "json", "--control", "ADH-01", "--control", "ADH-35")
        self.assertEqual(code, 1)
        self.assertEqual([r["id"] for r in json.loads(out)["results"]], ["ADH-01", "ADH-35"])

    def test_never_fail(self):
        code, _, _ = self.run_cli(self.bad, "--fail-on", "never")
        self.assertEqual(code, 0)

    def test_missing_file(self):
        code, _, err = self.run_cli(self.dir / "missing.json")
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_invalid_json(self):
        for content in ("{", '{"a":1,"a":2}', '{"a":NaN}'):
            with self.subTest(content=content):
                code, _, _ = self.run_cli(self.write("bad.json", content))
                self.assertEqual(code, 2)

    def test_utf8_bom(self):
        path = self.dir / "bom.json"
        path.write_text(self.good.read_text(), encoding="utf-8-sig")
        self.assertEqual(self.run_cli(path)[0], 0)

    def test_output_file(self):
        path = self.dir / "report.json"
        code, out, _ = self.run_cli(self.good, "--output", path, "--format", "json")
        self.assertEqual((code, out), (0, ""))
        self.assertEqual(json.loads(path.read_text())["schemaVersion"], 1)

    def test_output_cannot_overwrite_input(self):
        path = self.write("snapshot.json", self.good.read_text())
        code, _, _ = self.run_cli(path, "--output", path)
        self.assertEqual(code, 2)
        self.assertEqual(path.read_text(), self.good.read_text())

    def test_approvals_file(self):
        path = self.write("approvals.json", json.dumps({"ADH-17": ["svc-legacy"]}))
        code, _, err = self.run_cli(self.bad, "--control", "ADH-17", "--approvals", path)
        self.assertEqual(code, 0, err)

    def test_invalid_approvals(self):
        for data in ([], {"ADH-13": ["krbtgt"]}, {"ADH-17": "svc"}, {"ADH-99": []}):
            with self.subTest(data=data):
                path = self.write("approvals.json", json.dumps(data))
                self.assertEqual(self.run_cli(self.good, "--approvals", path)[0], 2)

    def test_script_entrypoint(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "tools/adcheck/adcheck.py"), str(self.good), "--format", "json"],
            capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["summary"]["fail"], 0)


if __name__ == "__main__":
    unittest.main()
