# Prepare for directory recovery

## Backups

Take system state backups of writable domain controllers in each domain. Keep a copy isolated from normal domain administration.

Encrypt backup data and store decryption keys outside the production directory. Check backup failures daily.

## Forest recovery plan

Write the recovery plan before an incident. Include:

- Who declares a forest recovery and who leads it.
- How to isolate restored systems from the remaining network.
- Which backup to select and how to determine whether it predates the incident.
- The order for restoring the forest root and other domains.
- DNS, operations master roles, replication, and trust recovery.
- krbtgt, administrative account, trust, and DSRM password resets.
- Certificate authority restoration.
- Rebuilding remaining domain controllers.
- Criteria for reconnecting applications and users.

Store a copy where responders can read it when Active Directory is unavailable.

## Incident preparation

Keep clean workstations for incident response and an out-of-band contact list. Preserve relevant logs from domain controllers, certificate authorities, and identity management systems.

Define who can disable accounts and isolate systems. Coordinate credential resets with application owners so that required services can return in a controlled order.

## Exercises

Restore into an isolated environment at least once a year. Do not connect restored domain controllers to production during the exercise.

Verify DNS, authentication, directory queries, Group Policy, and replication in the restored environment. Record recovery time and problems encountered.

Use [the recovery exercise record](../templates/recovery-exercise.md) to track corrective actions. Close those actions before the next exercise.

## Single-object restoration

Use the Active Directory Recycle Bin for accidental deletion of individual objects when appropriate. Review restored objects and their permissions.

The Recycle Bin does not replace system state backups or a forest recovery plan.
