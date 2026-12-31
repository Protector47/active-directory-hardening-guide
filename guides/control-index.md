# Control index

All thresholds described as local baselines can be adjusted to match the organization's approved policy.

## Tiered administration and privileged groups

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-01 | [Limit top-level administrative groups](../controls/01-privileged-access.yaml) | critical | Automated |
| ADH-02 | [Review other privileged groups](../controls/01-privileged-access.yaml) | high | Automated |
| ADH-03 | [Place human administrators in Protected Users](../controls/01-privileged-access.yaml) | high | Automated |
| ADH-04 | [Review AdminSDHolder and adminCount](../controls/01-privileged-access.yaml) | high | Automated |
| ADH-05 | [Restrict directory replication permissions](../controls/01-privileged-access.yaml) | critical | Automated |
| ADH-06 | [Separate administrative accounts by tier](../controls/01-privileged-access.yaml) | critical | Manual |

## Privileged access workstations

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-07 | [Use dedicated privileged access workstations](../controls/02-privileged-workstations.yaml) | high | Manual |
| ADH-08 | [Enforce logon restrictions between tiers](../controls/02-privileged-workstations.yaml) | high | Manual |
| ADH-09 | [Enable credential protection on administrative devices](../controls/02-privileged-workstations.yaml) | high | Manual |
| ADH-10 | [Limit the duration of privileged access](../controls/02-privileged-workstations.yaml) | medium | Manual |

## Kerberos and service accounts

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-11 | [Allow only AES encryption for Kerberos](../controls/03-kerberos.yaml) | high | Automated |
| ADH-12 | [Remove weak encryption settings from accounts](../controls/03-kerberos.yaml) | high | Automated |
| ADH-13 | [Rotate the krbtgt password on a schedule](../controls/03-kerberos.yaml) | critical | Automated |
| ADH-14 | [Review service principal names on user accounts](../controls/03-kerberos.yaml) | high | Automated |
| ADH-15 | [Move supported services to group managed service accounts](../controls/03-kerberos.yaml) | medium | Automated |
| ADH-16 | [Remove unconstrained delegation outside domain controllers](../controls/03-kerberos.yaml) | critical | Automated |
| ADH-17 | [Review constrained delegation](../controls/03-kerberos.yaml) | high | Automated |
| ADH-18 | [Review resource-based constrained delegation](../controls/03-kerberos.yaml) | high | Automated |
| ADH-19 | [Require Kerberos preauthentication](../controls/03-kerberos.yaml) | high | Automated |
| ADH-20 | [Mark privileged users as sensitive and unable to delegate](../controls/03-kerberos.yaml) | high | Automated |

## Authentication and transport

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-21 | [Require NTLMv2 for remaining NTLM authentication](../controls/04-authentication-transport.yaml) | high | Automated |
| ADH-22 | [Audit NTLM authentication](../controls/04-authentication-transport.yaml) | medium | Automated |
| ADH-23 | [Restrict NTLM after dependency migration](../controls/04-authentication-transport.yaml) | high | Automated |
| ADH-24 | [Require LDAP signing](../controls/04-authentication-transport.yaml) | high | Automated |
| ADH-25 | [Enforce LDAP channel binding](../controls/04-authentication-transport.yaml) | high | Automated |
| ADH-26 | [Require SMB signing](../controls/04-authentication-transport.yaml) | high | Automated |

## Passwords and Windows LAPS

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-27 | [Deploy Windows LAPS to domain computers](../controls/05-passwords-laps.yaml) | critical | Automated |
| ADH-28 | [Restrict access to LAPS passwords](../controls/05-passwords-laps.yaml) | high | Manual |
| ADH-29 | [Set the default domain password policy](../controls/05-passwords-laps.yaml) | high | Automated |
| ADH-30 | [Apply fine-grained password policies](../controls/05-passwords-laps.yaml) | high | Automated |
| ADH-31 | [Disable weak account password settings](../controls/05-passwords-laps.yaml) | high | Automated |
| ADH-32 | [Configure account lockout and recovery](../controls/05-passwords-laps.yaml) | medium | Automated |

## Domain controller hardening

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-33 | [Patch domain controllers and retire unsupported systems](../controls/06-domain-controllers.yaml) | critical | Automated |
| ADH-34 | [Keep browsing and unrelated software off domain controllers](../controls/06-domain-controllers.yaml) | high | Automated |
| ADH-35 | [Disable Print Spooler on domain controllers](../controls/06-domain-controllers.yaml) | high | Automated |
| ADH-36 | [Restrict network and interactive access to domain controllers](../controls/06-domain-controllers.yaml) | high | Automated |
| ADH-37 | [Manage Directory Services Restore Mode passwords](../controls/06-domain-controllers.yaml) | high | Automated |
| ADH-38 | [Check replication health and time synchronization](../controls/06-domain-controllers.yaml) | medium | Automated |

## Certificate services

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-39 | [Review certificate template permissions](../controls/07-ad-cs.yaml) | critical | Automated |
| ADH-40 | [Review subject names and extended key usages](../controls/07-ad-cs.yaml) | high | Automated |
| ADH-41 | [Check CA policy module flags](../controls/07-ad-cs.yaml) | critical | Automated |
| ADH-42 | [Require approval for sensitive certificate issuance](../controls/07-ad-cs.yaml) | high | Automated |
| ADH-43 | [Separate certificate authority administration](../controls/07-ad-cs.yaml) | high | Automated |

## Group Policy and directory delegation

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-44 | [Restrict Group Policy editing and linking](../controls/08-gpo-delegation.yaml) | critical | Automated |
| ADH-45 | [Review GPO contents and remove unused policies](../controls/08-gpo-delegation.yaml) | medium | Manual |
| ADH-46 | [Limit domain join permissions](../controls/08-gpo-delegation.yaml) | medium | Automated |
| ADH-47 | [Review domain and forest trusts](../controls/08-gpo-delegation.yaml) | high | Automated |
| ADH-48 | [Disable stale accounts and secure built-in accounts](../controls/08-gpo-delegation.yaml) | medium | Automated |

## Legacy protocols and directory versions

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-49 | [Disable SMBv1](../controls/09-legacy-protocols.yaml) | critical | Automated |
| ADH-50 | [Disable legacy multicast name resolution](../controls/09-legacy-protocols.yaml) | medium | Automated |
| ADH-51 | [Restrict anonymous access](../controls/09-legacy-protocols.yaml) | medium | Automated |
| ADH-52 | [Use supported domain and forest functional levels](../controls/09-legacy-protocols.yaml) | medium | Automated |

## Monitoring and detection

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-53 | [Enable advanced auditing on domain controllers](../controls/10-monitoring.yaml) | high | Automated |
| ADH-54 | [Audit changes to sensitive directory objects](../controls/10-monitoring.yaml) | high | Automated |
| ADH-55 | [Centralize logs and monitor collection health](../controls/10-monitoring.yaml) | high | Automated |
| ADH-56 | [Monitor privileged access and authentication events](../controls/10-monitoring.yaml) | high | Manual |
| ADH-57 | [Enable certificate authority auditing](../controls/10-monitoring.yaml) | high | Manual |

## Backup and recovery

| ID | Control | Severity | Check |
| --- | --- | --- | --- |
| ADH-58 | [Back up domain controllers to protected storage](../controls/11-recovery.yaml) | critical | Manual |
| ADH-59 | [Maintain and exercise a forest recovery plan](../controls/11-recovery.yaml) | critical | Manual |
| ADH-60 | [Enable the Active Directory Recycle Bin](../controls/11-recovery.yaml) | medium | Automated |
