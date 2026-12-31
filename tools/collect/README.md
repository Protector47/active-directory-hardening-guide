# Snapshot collector

Invoke-ADHardeningSnapshot.ps1 reads configuration from one Active Directory domain and writes a local JSON file. It requires Windows PowerShell 5.1 or later and the ActiveDirectory module.

The script does not change directory objects, policies, services, or registry values. It refuses to overwrite an existing output file. It does not request passwords, password hashes, LAPS passwords, or managed service account secrets.

Use an account that can read the required directory metadata. Remote domain controller checks generally need administrative access to those domain controllers. The script does not accept or prompt for alternate credentials; run it under the appropriate account through your normal administration process.

## Collected data

| Section | Contents |
| --- | --- |
| domain | Domain identity, functional levels, and computer join quota |
| principals | User, computer, and managed service account flags, encryption settings, SPNs, delegation, and LAPS expiration metadata |
| groups | Recursive membership and counts for privileged and compatibility groups |
| passwordPolicy | Default domain password and lockout policy |
| fineGrainedPolicies | Fine-grained password policies |
| resultantAdminPolicies | Password policy applied to each collected administrator |
| permissions | AdminSDHolder and domain root permissions |
| groupPolicies | GPO inventory and permissions for GPOs linked to the domain root and Domain Controllers OU |
| domainControllers | Host configuration, patch dates, service state, firewall, and audit policy |
| certificateServices | Enterprise CA policy flags and published template configuration |
| trusts | Trust and SID filtering settings |
| errors | Sections or hosts that could not be read |

## Limits

- Run once per domain. Enterprise Admins and Schema Admins are collected only when running in the forest root.
- Negative or missing permissions should be checked by a reviewer because directory ACLs do not include every effective permission.
- GPO checks do not include site-linked GPOs or SYSVOL permissions.
- Only enterprise CAs are discovered automatically. Custom CA policy modules require manual review.
- Audit policy collection parses English output from auditpol. Unrecognized output is recorded as null.
- An empty LAPS timestamp can indicate missing read permission as well as missing deployment.
- Win32_ServerFeature coverage depends on the installed Windows Server version. Internet access and browsing restrictions require a separate review.
- Backup, recovery, privileged workstation, and incident response controls are manual checks.

If collection fails for a section, the script records the error and writes null where possible. Continue reviewing the errors field even when the checker reports passing results.
