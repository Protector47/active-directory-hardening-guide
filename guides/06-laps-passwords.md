# Deploy Windows LAPS and password policies

## Prepare Windows LAPS

Confirm that managed computers have Windows LAPS support. Extend the Active Directory schema if passwords will be stored in Active Directory.

Create separate policies for control-plane servers, other servers, and user workstations. Grant managed computers permission to update their own LAPS attributes in the appropriate OUs.

Enable encrypted password storage where supported by the domain and devices. Choose a password length and rotation interval, and configure post-authentication actions.

## Restrict readers

Run Find-LapsADExtendedRights on each managed computer OU. Review both inherited and explicit permissions.

A server support team should not be able to read control-plane passwords. Remove broad access before enabling storage, then rotate passwords if previous access was too broad.

## Migrate from legacy LAPS

Keep the legacy policy only as long as required for migration. Confirm that devices have written Windows LAPS metadata before removing legacy configuration.

The collector reads expiration timestamps only. It does not read password attributes. A missing timestamp can also mean that the collecting user cannot read that attribute, so compare results with the permissions of the collection account.

Domain controllers do not use ordinary local administrator accounts. Manage their DSRM passwords separately or through the Windows LAPS DSRM policy.

## Password settings

Set the default domain password policy in the Default Domain Policy. Apply stricter fine-grained password policies to human administrators and remaining service user accounts.

Check resultant policies for individual administrators. Review precedence, assigned users, and assigned security groups. Fine-grained password policies apply to users and global security groups.

If an account has reversible encryption enabled, clear the setting and change its password. Changing the policy does not by itself replace an existing stored password.

## Lockouts

Choose a lockout threshold with the help desk. Monitor repeated failures and fix services that keep trying old passwords.

Document exceptions for emergency accounts and test access to those accounts without weakening the default policy.
