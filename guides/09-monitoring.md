# Set up monitoring

## Enable auditing

Configure advanced audit policies on all domain controllers. Enable the setting that forces advanced audit subcategory policy to override older audit categories.

Use auditpol to read the effective policy. The collector parses English auditpol output. On localized domain controllers it returns unknown values for settings it cannot interpret.

## Add directory object auditing

Directory Service Changes auditing also needs auditing entries on directory objects. Add these entries to sensitive objects such as AdminSDHolder, privileged groups, control-plane GPOs, and certificate templates.

Check event volume after enabling object auditing. Adjust the scope if necessary without removing coverage from control-plane objects.

## Forward logs

Forward logs from every domain controller and certificate authority. Monitor the forwarding process itself.

Set local Security log sizes to retain events during a forwarding interruption. The checker uses 128 MiB as a minimum local baseline; increase this value for busy domain controllers.

## Deploy alerts

Use [the event alerting table](../detections/event-alerts.md) to select alerts. Replace the example account names and other placeholders in the [Sigma rules](../detections/sigma/) with values from your environment.

Several Sigma backends handle threshold rules differently. Check the backend's support before deploying correlation rules.

## Validate coverage

Perform an approved change in a test domain, such as adding a test user to a monitored group. Confirm that the event reaches the logging system and triggers the alert.

Record the test date, reviewer, and result. Repeat the test after changing audit policy or log forwarding.
