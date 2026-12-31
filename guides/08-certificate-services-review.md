# Review Active Directory Certificate Services configuration

This review is for owners of an enterprise certificate authority. Save a configuration record during each review and compare it with the previous approved record.

## Inventory

List enterprise CAs and the templates published by each one. Include standalone CAs in the manual inventory because the collector enumerates enterprise enrollment services.

Unpublish templates that are no longer needed. Keep backup copies of CA configuration according to the organization's retention policy.

## Template permissions

For each published template, inspect the owner and Security tab.

- Write and Full Control permissions should belong to control-plane PKI administrators.
- Enroll and Autoenroll permissions should match the users or computers that need the certificate.
- Broad enrollment for authentication certificates needs an owner and a documented issuance policy.

The checker identifies direct permissions for common broad groups. It does not expand custom nested groups or calculate all inherited effective permissions.

## Subject and usage settings

Check whether the template builds the subject from Active Directory or accepts a subject supplied in the request.

Review extended key usages and application policies. An empty usage list needs review because it does not limit the certificate to a specific purpose.

## CA policy flags

Read the active policy module setting without changing it:

~~~powershell
certutil -config "ca.example.test\Example-CA" -getreg policy\EditFlags
~~~

Check whether EDITF_ATTRIBUTESUBJECTALTNAME2 (0x40000) is set. Record the result and compare other flags with the approved CA baseline.

The collector reads the default Microsoft policy module. If the CA uses another policy module, review that CA manually.

## Issuance approval

Enable manager approval for sensitive templates. Restrict the certificate manager role and separate approval duties from ordinary requesters.

Review pending and recently issued certificates with the CA owner. Remove expired or unused approvals from the operating procedure.

## CA roles and auditing

Review CA administrators, certificate managers, backup operators, and local administrators on the CA host.

Enable CA auditing and forward events to central logging. Include CA configuration and recovery material in the forest recovery plan.
