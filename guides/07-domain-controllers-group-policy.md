# Maintain domain controllers and Group Policy

## Domain controller baseline

Use a dedicated GPO linked to the Domain Controllers OU. Keep only the roles needed for directory services, DNS, time, and approved management or security agents.

Disable Print Spooler and check that it remains stopped after a restart. Restrict management connections to privileged access workstations.

Administer domain controllers without using those servers for web browsing or email. Use outbound firewall rules to limit connections to approved services.

## Patching

Patch one domain controller at a time. Before maintenance, check replication, DNS, and available free space. After maintenance, repeat those checks before moving to the next domain controller.

The collector records the most recent hotfix date reported by Get-HotFix. This is only an indication of update activity. Use the patch management system to confirm that the required cumulative updates are installed.

## DSRM

Keep a separate record for each domain controller's DSRM password rotation. Do not put the password itself in that record.

If Windows LAPS manages DSRM, check who can retrieve and decrypt the stored password. If rotation is manual, update the protected recovery store at the same time.

## Group Policy review

Review who can edit GPOs, who can link them, and who can modify the corresponding SYSVOL files. Include policies linked at sites and parent OUs, because those can also affect domain controllers.

The automated check covers GPOs linked directly to the domain root and the Domain Controllers OU. It does not inspect SYSVOL file permissions or site links.

Back up a GPO before editing or deleting it. Check Group Policy Preferences for stored credentials. Remove old scripts after confirming their owners.

## Delegated administration

Delegate routine tasks on specific OUs. Set the domain's machine account quota to zero and provide a managed process for joining computers.

Review delegated permissions quarterly. Remove permissions inherited from groups that no longer have an active purpose.
