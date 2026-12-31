# Privileged access review

| Field | Value |
| --- | --- |
| Domain or forest | |
| Review date | |
| Reviewer | |
| Snapshot collection time | |
| Previous review | |

## Membership

| Account and SID | Group or delegated permission | Tier | Owner | Justification | Decision | Ticket |
| --- | --- | --- | --- | --- | --- | --- |
| | | | | | | |
| | | | | | | |

Decision: retain, remove, or suspend pending investigation.

## Permission checks

- [ ] AdminSDHolder ACL matches the approved baseline.
- [ ] Accounts with adminCount=1 have a current privilege or a recorded cleanup action.
- [ ] Domain root replication permissions are limited to approved principals.
- [ ] Human administrators are in Protected Users or have an approved exception.
- [ ] Control-plane GPO permissions are restricted to tier 0.
- [ ] Enterprise Admins and Schema Admins are empty or membership is covered by an active change.

## Completion

| Action | Responsible person | Completed date | Verified by |
| --- | --- | --- | --- |
| | | | |

Reviewer approval:
