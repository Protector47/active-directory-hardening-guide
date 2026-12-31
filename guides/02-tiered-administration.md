# Build a tiered administration model

## Define the control plane

List every system and identity that can control Active Directory. Include domain controllers, enterprise CAs, identity synchronization servers, backup administrators for those systems, and the virtualization hosts that run them.

Assign servers and applications to a separate tier. Put user workstations and their support accounts in another tier. Use distinct administrative accounts for each tier and a standard account for daily work.

## Clean up privileged groups

Query groups by SID. Include nested membership and users whose primary group is privileged.

Review these groups together:

- Domain Admins, Enterprise Admins, and Schema Admins.
- Built-in Administrators and the operator groups.
- DnsAdmins, Cert Publishers, and Group Policy Creator Owners.
- Custom groups that can write to control-plane OUs, GPOs, or directory objects.

Record the owner and justification for each remaining member in [the access review form](../templates/privileged-access-review.md).

## Review permissions

Save the current ACLs for AdminSDHolder, the domain root, and GPOs linked to the domain root or Domain Controllers OU. Compare each entry with the previous approved review.

Do not clear adminCount simply because a user is absent from Domain Admins. Check other protected groups and delegated rights first. If the account is no longer privileged, restore inheritance only through a reviewed change.

The collector checks explicit directory permissions. It does not calculate every effective permission through nested groups. Review nested group entries manually.

## Enforce workstation separation

Prepare privileged access workstations before applying deny-logon policies. Test local logon, Remote Desktop, WinRM, scheduled tasks, and service accounts.

Apply restrictions to a pilot set of accounts. Keep an emergency console procedure and test that it works. After rollout, alert on administrative sign-ins that originate outside the approved workstation list.

## Protected Users pilot

Check that the selected users have AES keys and that their administrative applications support Kerberos. Add one user, test normal administration, and then add the remaining human administrators.

Do not add service accounts or computers to Protected Users. The restrictions can interrupt services that depend on other authentication methods.
