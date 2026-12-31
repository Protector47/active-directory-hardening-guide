# Reduce NTLM and legacy protocol use

## Audit first

Enable NTLM auditing on every domain controller. Enable incoming auditing on servers and outgoing auditing on privileged workstations.

Forward Microsoft-Windows-NTLM/Operational logs and Security event 4776 to the central logging system. Event 4776 alone does not identify every NTLM dependency, so use both sources.

Group the logs by source, destination, and application. Assign each dependency to an owner.

## Remove dependencies

Correct applications that connect by IP address when they can use a DNS name. Check DNS records and service principal names with the application owner.

Update or replace devices that support only older authentication protocols. Use short-lived exceptions for dependencies that cannot be changed immediately.

## Restrict in stages

Start with privileged access workstations and administrative accounts. Then restrict NTLM on pilot servers. Apply domain-wide restrictions after testing.

The checker reports ADH-23 as passing when a domain controller has any enabled NTLM restriction. Review the effective Group Policy as well. The intended final setting is to deny all NTLM pass-through authentication except approved exceptions.

## LDAP and SMB

Review Directory Service events for unsigned LDAP binds. Check LDAP event 2887 summaries and event 2889 details.

Move directory clients to signed LDAP or LDAPS. For LDAPS, validate the server certificate and its chain. Enable LDAP channel binding after checking client library support.

Require SMB signing for client and server roles. Enable SMBv1 auditing before disabling SMBv1, and replace devices that still need it.

## Other name resolution services

Disable LLMNR through DNS Client policy. Disable NetBIOS through DHCP or adapter configuration. Check each adapter because receiving settings from DHCP can differ between networks.

After changing these settings, collect a snapshot and confirm that the same values appear on every domain controller.
