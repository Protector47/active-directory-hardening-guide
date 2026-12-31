# Review service accounts and delegation

## Build the inventory

Export users with service principal names and match each account to an application owner. Include disabled accounts in the inventory if they may be re-enabled.

For each service, record:

- The application and its owner.
- The hosts that run the service.
- The current account type and password rotation method.
- Required directory and server permissions.
- Any delegation settings.

## Move to managed accounts

Check application support for gMSA. Create a separate gMSA for each service and restrict managed password retrieval to the hosts running that service.

Test the application, then disable the old account. Delete it after the agreed retention period. Remove SPNs that are no longer assigned to a service.

If an application cannot use gMSA, store a unique long password in an approved vault and apply a fine-grained password policy.

## Review delegation

Treat the three delegation types separately.

| Type | Data to review |
| --- | --- |
| Unconstrained | TrustedForDelegation flag, userAccountControl bit 0x80000 |
| Constrained | msDS-AllowedToDelegateTo and the protocol transition flag 0x1000000 |
| Resource-based constrained | msDS-AllowedToActOnBehalfOfOtherIdentity on the receiving object |

Domain controllers normally have the unconstrained delegation flag. Review other objects before removing anything, but do not leave this setting on application servers without an approved replacement plan.

For constrained and resource-based entries, record the source account, destination service, owner, and business need. Remove retired entries. Check who has permission to modify the receiving object as well as the current delegation value.

## Record approved entries

The offline checker accepts an approvals file:

~~~json
{
  "ADH-17": ["svc-reporting"],
  "ADH-18": ["S-1-5-21-100-200-300-1400"]
}
~~~

An approval suppresses the matching review finding for that control. Prefer SIDs because account names can change. An approval applies to the whole object, so compare the current delegation settings with the approved record during every review.

Keep the approvals file under change control with the corresponding exception records.
