# Plan and roll out directory changes

## Before changing anything

Run this review separately for each domain. Start with the forest root, then collect the other domains. Record the domain controllers, certificate authorities, synchronization servers, backup servers, and management systems that can administer the control plane.

Take a baseline snapshot and store it with restricted access. Check replication and confirm that a recent system state backup exists before changing authentication settings.

## Order of work

1. Review privileged membership and remove access that has no owner (ADH-01 through ADH-06).
2. Secure domain controllers, deploy Windows LAPS, and prepare privileged access workstations.
3. Enable monitoring and collect authentication data for a full business cycle.
4. Update certificate services and review Group Policy permissions.
5. Test Kerberos, NTLM, LDAP, and SMB changes with a pilot group.
6. Enforce protocol changes in stages and retain the approved rollback settings.
7. Test restoration and update the forest recovery plan.

## Pilot and enforcement

Use a dedicated GPO for each major change instead of adding unrelated settings to the Default Domain Policy. Name an owner for every GPO.

For each rollout, write down the systems included, the expected authentication events, and the condition for stopping. Keep the pilot running long enough to include scheduled jobs and month-end applications.

If a system fails, limit any rollback to that system or dependency. Record an exception with an expiry date using [the exception template](../templates/exception-request.md).

## Repeat reviews

Collect a new snapshot after each change and compare the results. Review critical and high findings weekly until they are closed. Run the full review monthly.

The checker cannot verify staffing, backup isolation, workstation use, or recovery exercises. Complete the manual checks in the catalog as well.
