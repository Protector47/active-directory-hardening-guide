# Active Directory event alerts

Collect Security events from every domain controller. Collect certificate events from every CA. Replace inventory placeholders with local account SIDs and approved administrative devices.

The thresholds below are starting values. Review normal activity before setting production thresholds.

| Event ID | Meaning | Alert on | Control |
| --- | --- | --- | --- |
| 1102 | Security audit log cleared | Any clearing of the Security log on a domain controller or CA | ADH-55 |
| 4624 | Successful logon | Tier 0 account signs in from a device outside the approved workstation inventory | ADH-08, ADH-56 |
| 4625 | Failed logon | Repeated failures for one account or failures across many accounts from one source | ADH-32, ADH-56 |
| 4662 | Directory object operation | Replication extended rights used by a principal other than a domain controller or approved synchronization account | ADH-05 |
| 4719 | System audit policy changed | Any change outside an approved maintenance ticket | ADH-53 |
| 4720 | User account created | Account created in a control-plane OU or created by an unexpected administrator | ADH-56 |
| 4722 | User account enabled | Built-in Guest, krbtgt, or a dormant administrative account is enabled | ADH-48 |
| 4728 | Member added to security-enabled global group | Addition to Domain Admins or another monitored global privileged group | ADH-01 |
| 4732 | Member added to security-enabled local group | Addition to built-in Administrators or operator groups on a domain controller | ADH-02 |
| 4738 | User account changed | Changes to delegation, password requirement, or encryption-related account flags | ADH-12, ADH-16 |
| 4742 | Computer account changed | Delegation changes on a computer, especially a domain controller | ADH-16, ADH-18 |
| 4756 | Member added to security-enabled universal group | Addition to Enterprise Admins, Schema Admins, or another privileged universal group | ADH-01 |
| 4768 | Kerberos TGT requested | Preauthentication type 0 for an account, or DES or RC4 authentication | ADH-11, ADH-19 |
| 4769 | Kerberos service ticket requested | RC4 or DES service tickets after the AES migration; sudden increase in requests from one client | ADH-11, ADH-14 |
| 4771 | Kerberos preauthentication failed | Repeated failures from one source, or failures for a dormant privileged account | ADH-32 |
| 4776 | Domain controller validated credentials | New source using NTLM, or NTLM use by an administrative account | ADH-22, ADH-23 |
| 4724 | Account password reset | krbtgt reset without a matching change record | ADH-13 |
| 4781 | Account name changed | Renaming a privileged account outside an approved change | ADH-56 |
| 4817 | Auditing settings changed on an object | Change to auditing on a control-plane directory object | ADH-54 |
| 4867 | Forest trust information modified | Any change to forest trust information outside an approved change | ADH-47 |
| 4886 | CA received a certificate request | Requests for sensitive templates from unexpected accounts | ADH-57 |
| 4887 | CA approved and issued a certificate | Sensitive certificate issued without the expected approval record | ADH-42, ADH-57 |
| 4888 | CA denied a certificate request | Repeated denied requests from one account | ADH-57 |
| 4890 | CA settings changed | Any change to CA settings outside an approved change | ADH-41, ADH-57 |
| 5136 | Directory object modified | Changes to delegation attributes, AdminSDHolder, privileged group attributes, GPOs, or certificate templates | ADH-54 |
| 5137 | Directory object created | New GPO or certificate-related object created by an unexpected account | ADH-44 |
| 5141 | Directory object deleted | Deletion of a GPO, trust, or control-plane object | ADH-54 |
| 4670 | Permissions changed on an object | Permission changes on domain root, AdminSDHolder, privileged groups, or control-plane GPOs | ADH-04, ADH-05 |

## Correlation details

For event 4662, inspect the Properties field for these replication rights:

- 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2
- 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2
- 89e95b76-444d-4c62-991a-0facbeda640c

Exclude only known domain controller and synchronization account SIDs.

For events 4728, 4732, and 4756, filter on TargetSid. Group names vary with localization. Look up the member by resolving MemberSid, because MemberName can be empty.

For Kerberos events, encryption values 0x1 and 0x3 are DES, 0x11 and 0x12 are AES, and 0x17 and 0x18 are RC4.

For event 4776, a successful validation normally has Status 0x0. Separate failed and successful events during review.

Event 5136 requires directory object auditing. If the alert receives no events, check the object's auditing entries and the audit policy.

## NTLM operational log

Collect Microsoft-Windows-NTLM/Operational from domain controllers, servers, and administrative workstations. On domain controllers, use the NTLM authentication audit events to identify accounts and servers that still depend on NTLM.

Review successful and failed authentication separately. Record each remaining dependency with an owner and a removal date.
