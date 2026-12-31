# krbtgt rotation change record

Do not record passwords or key material in this document.

| Field | Value |
| --- | --- |
| Change ticket | |
| Domain | |
| Account | krbtgt |
| Reason | Scheduled / incident / forest recovery |
| Maintenance owner | |
| PDC emulator | |
| Previous password change time | |
| Maximum ticket lifetime | |
| Latest verified backup | |

## Before the change

- [ ] Replication is healthy across all domain controllers.
- [ ] Monitoring contacts have been notified.
- [ ] Recovery procedure and responsible staff are available.
- [ ] Dependencies on read-only domain controllers and trusts have been reviewed.

## Resets

| Step | Time with time zone | Operator | Replication verified by | Result |
| --- | --- | --- | --- | --- |
| First reset | | | | |
| Replication complete | | | | |
| Ticket renewal waiting period complete | | | | |
| Second reset | | | | |
| Final replication check | | | | |

## After the change

- [ ] Authentication checks succeeded.
- [ ] Events 4768, 4771, and related authentication failures were reviewed.
- [ ] New password change time appears in a fresh snapshot.
- [ ] Incident commander approved any deviation from the normal waiting period.

Notes and closure approval:
