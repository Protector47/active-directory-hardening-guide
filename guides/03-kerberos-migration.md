# Migrate Kerberos to AES and rotate krbtgt

## Find legacy encryption

Collect events 4768 and 4769 from all domain controllers. Record the account, service, client address, and encryption type for RC4 and DES tickets.

Also review Kerberos-Key-Distribution-Center events after installing updates that change default encryption behavior. Group findings by application and assign an owner to each dependency.

Some older accounts do not have AES keys because their passwords have not changed since before AES was available. Reset those passwords through the normal account process during a maintenance window.

## Change encryption settings

1. Set a pilot group of users and services to AES128 and AES256.
2. Check trusts, read-only domain controllers, and non-Windows applications that use Kerberos.
3. Update DefaultDomainSupportedEncTypes on all domain controllers.
4. Enforce the domain-wide Kerberos encryption policy after the pilot succeeds.
5. Restart the affected systems as required by the policy and collect another snapshot.

The value 24 combines AES128 (8) and AES256 (16). If your deployment uses additional current encryption types, review the checker results and update its baseline only after documenting that decision.

## Rotate krbtgt

Use [the krbtgt change record](../templates/krbtgt-rotation-change.md).

1. Check replication and resolve any errors.
2. Confirm that backups and recovery credentials are available.
3. Perform the first reset on the PDC emulator using the approved procedure.
4. Wait for replication to complete on all domain controllers, including read-only domain controllers.
5. Allow clients to renew their tickets. Microsoft's documented Kerberos ticket lifetime is normally 10 hours; check your actual ticket policy and allow at least the maximum lifetime.
6. Perform the second reset only after the waiting period and another replication check.
7. Confirm replication again and monitor authentication failures.

If the directory incident requires immediate invalidation of old tickets, follow Microsoft's forest recovery guidance. An urgent double reset can interrupt authentication, so the incident lead must approve the timing.

Never enable the krbtgt account as part of routine rotation.
