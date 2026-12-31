#!/usr/bin/env python3
"""Run the collector against mocked Active Directory and check its JSON."""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "adcheck"))
import adcheck


def main():
    pwsh = shutil.which("pwsh")
    if not pwsh:
        print("pwsh is required for this test", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "snapshot.json"
        mock = ROOT / "tests" / "collector_mock.ps1"
        collector = ROOT / "tools" / "collect" / "Invoke-ADHardeningSnapshot.ps1"

        def quote(path):
            return "'" + str(path).replace("'", "''") + "'"

        command = (
            "$ErrorActionPreference = 'Stop'; "
            + ". " + quote(mock) + "; "
            + "& " + quote(collector) + " -OutputPath " + quote(output)
        )
        proc = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", command],
                              capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            print(proc.stdout, proc.stderr, file=sys.stderr)
            return 1
        snapshot = json.loads(output.read_text(encoding="utf-8"))
        for key in ("principals", "fineGrainedPolicies", "resultantAdminPolicies",
                    "groupPolicies", "trusts", "replicationFailures", "domainControllers"):
            if not isinstance(snapshot.get(key), list):
                raise AssertionError("%s must be a JSON array" % key)
        assert len(snapshot["principals"]) == 2
        assert snapshot["groups"]["domainAdmins"]["count"] == 1
        assert snapshot["domainControllers"][0]["configuration"]["spooler"]["startMode"] == "Disabled"
        assert snapshot["groupPolicies"][0]["controlPlane"] is True
        assert snapshot["certificateServices"]["authorities"][0]["policyReadable"] is True

        # The Linux runner has no auditpol.exe. On Windows, mocked auditing may also fail
        # because auditpol is not mocked; accept only that expected collection error.
        errors = snapshot["errors"]
        unexpected = [e for e in errors if e["section"] != "dc01.example.test.audit"]
        if unexpected:
            raise AssertionError(unexpected)

        report = adcheck.evaluate(snapshot)
        assert report["results"]

        # Existing output must not be overwritten.
        before = output.read_bytes()
        second = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", command],
                                capture_output=True, text=True, check=False)
        assert second.returncode != 0, "collector overwrote an existing snapshot"
        assert output.read_bytes() == before

    print("Collector integration test passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
