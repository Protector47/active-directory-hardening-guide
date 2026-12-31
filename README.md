<img src="assets/logo.svg" alt="Protector47 logo" width="80">

![Active Directory Hardening Guide](assets/banner.svg)

# Active Directory Hardening Guide

This repository contains 60 controls for securing on-premises Active Directory Domain Services on Windows Server. It includes a read-only PowerShell collector and an offline Python checker.

The scope is Windows Server AD DS. [identity-hardening-guide](https://github.com/Protector47/identity-hardening-guide) covers Entra ID and Okta. [linux-server-hardening-guide](https://github.com/Protector47/linux-server-hardening-guide) covers Linux servers.

## Who it is for

Use this guide if you administer or review your organization's Active Directory domain. It is intended for directory administrators, system owners, and security reviewers.

## Repository layout

| Path | Contents |
| --- | --- |
| [controls/](controls/) | Control catalog in YAML, grouped by domain |
| [guides/](guides/) | Rollout, configuration review, monitoring, and recovery guides |
| [tools/collect/](tools/collect/Invoke-ADHardeningSnapshot.ps1) | Read-only PowerShell snapshot collector |
| [tools/adcheck/](tools/adcheck/) | Offline checker, control metadata, and synthetic fixtures |
| [detections/](detections/) | Event alerting table and Sigma detection rules |
| [templates/](templates/) | Access review, krbtgt rotation, exception, and recovery exercise records |
| [scripts/](scripts/) | Catalog and repository validation |

## Using the catalog

Each control has an ID, domain, severity, rationale, implementation steps, read-only verification steps, and references. Start with critical and high severity controls. Test changes in a pilot before applying them to the domain.

Replace placeholders such as `<domain-sid>` with values from your domain. Run verification commands from a privileged administration workstation.

See the [full control index](guides/control-index.md) for automated and manual checks.

| Domain | Controls | Count | Automated |
| --- | --- | ---: | ---: |
| [Tiered administration and privileged groups](controls/01-privileged-access.yaml) | ADH-01 to ADH-06 | 6 | 5 |
| [Privileged access workstations](controls/02-privileged-workstations.yaml) | ADH-07 to ADH-10 | 4 | 0 |
| [Kerberos and service accounts](controls/03-kerberos.yaml) | ADH-11 to ADH-20 | 10 | 10 |
| [Authentication and transport](controls/04-authentication-transport.yaml) | ADH-21 to ADH-26 | 6 | 6 |
| [Passwords and Windows LAPS](controls/05-passwords-laps.yaml) | ADH-27 to ADH-32 | 6 | 5 |
| [Domain controller hardening](controls/06-domain-controllers.yaml) | ADH-33 to ADH-38 | 6 | 6 |
| [Certificate services](controls/07-ad-cs.yaml) | ADH-39 to ADH-43 | 5 | 5 |
| [Group Policy and directory delegation](controls/08-gpo-delegation.yaml) | ADH-44 to ADH-48 | 5 | 4 |
| [Legacy protocols and directory versions](controls/09-legacy-protocols.yaml) | ADH-49 to ADH-52 | 4 | 4 |
| [Monitoring and detection](controls/10-monitoring.yaml) | ADH-53 to ADH-57 | 5 | 3 |
| [Backup and recovery](controls/11-recovery.yaml) | ADH-58 to ADH-60 | 3 | 1 |

## Quick start

Run the collector in Windows PowerShell 5.1 or later on a workstation with the RSAT ActiveDirectory module. Remote collection uses WinRM.

~~~powershell
New-Item -ItemType Directory -Path .\exports -Force | Out-Null
.\tools\collect\Invoke-ADHardeningSnapshot.ps1 -OutputPath .\exports\ad-snapshot-2026-12-31.json
~~~

To collect directory data without querying domain controller hosts:

~~~powershell
.\tools\collect\Invoke-ADHardeningSnapshot.ps1 -Server dc01.example.test -OutputPath .\exports\ad-snapshot-directory.json -SkipRemote
~~~

Copy the snapshot to the review system. The checker requires Python 3.10 or later and uses only the standard library.

~~~bash
python3 tools/adcheck/adcheck.py exports/ad-snapshot-2026-12-31.json --fail-on high
python3 tools/adcheck/adcheck.py exports/ad-snapshot-2026-12-31.json --format json --output exports/report.json
python3 tools/adcheck/adcheck.py exports/ad-snapshot-2026-12-31.json --format sarif --output exports/report.sarif
~~~

Try the included synthetic data:

~~~bash
python3 tools/adcheck/adcheck.py tools/adcheck/fixtures/good.json
python3 tools/adcheck/adcheck.py tools/adcheck/fixtures/bad.json --fail-on critical
~~~

Exit code 0 means no finding met the failure threshold. Exit code 1 means a finding or unknown result met that threshold. Exit code 2 means the input or command was invalid. Use `--unknown ignore` to exclude unknown results from the exit code; they still appear in the report.

The default threshold is `high`. Lower severity findings remain in the report. Manual controls still require verification.

Snapshots contain directory names and configuration details. Keep them in restricted storage and do not commit them to a repository.

## Checker behavior

The checker evaluates 49 controls automatically and lists the other 11 as manual. Account and patch ages are calculated relative to the snapshot collection time.

For review findings, pass an [approvals file](guides/04-service-accounts-delegation.md#record-approved-entries) with `--approvals`. Keep a separate record of why each approval was granted.

Some registry values are absent when Windows uses a default or when a policy comes from another source. The checker reports unspecified LDAP and Kerberos settings as unknown. Newer Windows Server versions can enforce certain defaults without creating a registry value; confirm those settings through effective Group Policy.

Review [the collector guide](tools/collect/README.md) for collection limits.

## Guides

- [Plan and roll out directory changes](guides/01-rollout.md)
- [Build a tiered administration model](guides/02-tiered-administration.md)
- [Migrate Kerberos to AES and rotate krbtgt](guides/03-kerberos-migration.md)
- [Review service accounts and delegation](guides/04-service-accounts-delegation.md)
- [Reduce NTLM and legacy protocol use](guides/05-legacy-authentication.md)
- [Deploy Windows LAPS and password policies](guides/06-laps-passwords.md)
- [Maintain domain controllers and Group Policy](guides/07-domain-controllers-group-policy.md)
- [Review Active Directory Certificate Services configuration](guides/08-certificate-services-review.md)
- [Set up monitoring](guides/09-monitoring.md)
- [Prepare for directory recovery](guides/10-recovery.md)

## Development

~~~bash
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
python3 scripts/validate_catalog.py
~~~

## License

[MIT](LICENSE)

Maintained by [Protector47](https://github.com/Protector47)

https://www.protector47.com/
