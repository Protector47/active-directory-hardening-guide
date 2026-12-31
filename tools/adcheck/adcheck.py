#!/usr/bin/env python3
"""Evaluate an Active Directory configuration snapshot offline."""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = {"low": 0, "medium": 1, "high": 2, "critical": 3}
RULES = {}
METADATA = Path(__file__).with_name("controls.json")

WRITE = 0x00000020 | 0x00040000 | 0x00080000 | 0x10000000 | 0x40000000
EXTENDED = 0x00000100
GENERIC_ALL = 0x10000000
ZERO = "00000000-0000-0000-0000-000000000000"
REPLICATION = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
    "89e95b76-444d-4c62-991a-0facbeda640c",
}
ENROLLMENT = {
    "0e10c968-78fb-11d2-90d4-00c04f79dc55",
    "a05b8cc2-17bc-4802-a710-e7c15ab866a2",
}
AUTH_EKU = {
    "1.3.6.1.5.5.7.3.2",
    "1.3.6.1.4.1.311.20.2.1",
    "1.3.6.1.5.2.3.4",
    "2.5.29.37.0",
    "1.3.6.1.4.1.311.20.2.2",
}


class InputError(ValueError):
    """The snapshot or command input is invalid."""


class Unknown(Exception):
    """Required snapshot data was not collected."""


class NotApplicable(Exception):
    """The control does not apply to this domain."""


def rule(number):
    def decorate(fn):
        RULES["ADH-%02d" % number] = fn
        return fn
    return decorate


def parse_time(value):
    if not isinstance(value, str):
        raise Unknown("timestamp is missing or invalid")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Unknown("timestamp is invalid: %s" % value) from exc
    if result.tzinfo is None:
        raise Unknown("timestamp has no time zone")
    return result.astimezone(timezone.utc)


def integer(value, label="value"):
    if isinstance(value, bool) or not isinstance(value, int):
        raise Unknown("%s is missing or is not an integer" % label)
    return value


def boolean(value, label="value"):
    if not isinstance(value, bool):
        raise Unknown("%s is missing or is not a boolean" % label)
    return value


def sequence(value, label="value"):
    if not isinstance(value, list):
        raise Unknown("%s is missing or is not a list" % label)
    return value


def mapping(value, label="value"):
    if not isinstance(value, dict):
        raise Unknown("%s is missing or is not an object" % label)
    return value


def required(obj, key):
    obj = mapping(obj)
    if key not in obj or obj[key] is None:
        raise Unknown("missing %s" % key)
    return obj[key]


def number(obj, key):
    return integer(mapping(obj).get(key), key)


def flag(obj, key):
    return boolean(mapping(obj).get(key), key)


class Context:
    def __init__(self, snapshot, approvals=None):
        self.s = snapshot
        self.now = parse_time(snapshot.get("collectedAt"))
        self.approvals = approvals or {}
        self.current = None

    def get(self, key, kind=list):
        value = required(self.s, key)
        if kind is list:
            return sequence(value, key)
        return mapping(value, key)

    def domain(self):
        return self.get("domain", dict)

    def sid(self, rid):
        return "%s-%d" % (required(self.domain(), "sid"), rid)

    def principals(self):
        return [mapping(p, "principal") for p in self.get("principals")]

    def users(self, enabled=True):
        return [
            p for p in self.principals()
            if required(p, "type") == "user" and (not enabled or flag(p, "enabled"))
        ]

    def active(self):
        return [p for p in self.principals() if flag(p, "enabled")]

    def group(self, key, optional=False):
        groups = self.get("groups", dict)
        g = mapping(required(groups, key), key)
        if not flag(g, "applicable"):
            return []
        members = [mapping(m, "group member") for m in sequence(required(g, "members"), key)]
        count = number(g, "count")
        if count != len(members):
            raise Unknown("%s count does not match its members" % key)
        return members

    def group_applicable(self, key):
        g = mapping(required(self.get("groups", dict), key), key)
        return flag(g, "applicable")

    def admins(self):
        result = {}
        for key in ("domainAdmins", "enterpriseAdmins", "schemaAdmins", "administrators"):
            for m in self.group(key):
                result[required(m, "sid")] = m
        return list(result.values())

    def admin_users(self):
        admin_sids = {m["sid"] for m in self.admins()}
        return [p for p in self.users() if required(p, "sid") in admin_sids]

    def trusted(self, controllers=False):
        result = {"S-1-5-18", "S-1-5-32-544"}
        result.update(self.sid(r) for r in (500, 512, 518, 519))
        if controllers:
            result.update({"S-1-5-9", self.sid(516), self.sid(498)})
            result.update(
                required(p, "sid") for p in self.principals()
                if flag(p, "isDomainController")
            )
        return result

    def broad(self):
        result = {"S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-546"}
        result.update(self.sid(r) for r in (513, 514, 515))
        return result

    def age(self, value):
        return (self.now - parse_time(value)).total_seconds() / 86400

    def approved(self, obj):
        allowed = {str(x).casefold() for x in self.approvals.get(self.current, [])}
        if isinstance(obj, dict):
            return any(
                str(obj.get(k, "")).casefold() in allowed
                for k in ("name", "sid", "distinguishedName") if obj.get(k)
            )
        return str(obj).casefold() in allowed

    def findings(self, objects, message):
        return [
            "%s: %s" % (label(p), message)
            for p in objects if not self.approved(p)
        ]

    def dc(self):
        dcs = [mapping(d, "domain controller") for d in self.get("domainControllers")]
        if not dcs:
            raise Unknown("no domain controllers were collected")
        return dcs

    def each_dc(self, check):
        found, missing = [], []
        for d in self.dc():
            name = str(required(d, "name"))
            try:
                cfg = mapping(required(d, "configuration"), "configuration")
                found.extend("%s: %s" % (name, msg) for msg in check(d, cfg))
            except Unknown as exc:
                missing.append("%s: %s" % (name, exc))
        if missing:
            raise PartialUnknown(found, missing)
        return found

    def setting(self, cfg, key, default=Unknown):
        if not flag(cfg, "registryReadable"):
            raise Unknown("registry settings were not fully collected")
        settings = mapping(required(cfg, "settings"), "settings")
        if key not in settings:
            raise Unknown("missing %s" % key)
        value = settings[key]
        if value is None and default is not Unknown:
            return default
        return integer(value, key)

    def dc_setting(self, key, test, expected, default=Unknown):
        def check(_d, cfg):
            value = self.setting(cfg, key, default)
            return [] if test(value) else ["%s is %s; expected %s" % (key, value, expected)]
        return self.each_dc(check)


class PartialUnknown(Unknown):
    def __init__(self, findings, missing):
        self.findings = findings
        super().__init__("; ".join(missing))


def label(obj):
    return str(required(obj, "name"))


def uac(p):
    return number(p, "userAccountControl")


def has(p, bit):
    return bool(uac(p) & bit)


def is_krbtgt(p):
    name = label(p).casefold()
    return name == "krbtgt" or name.startswith("krbtgt_")


def aes_only(value):
    value &= 0xFFFFFFFF
    return bool(value & 0x18) and not bool(value & ~0x18)


def acl_entries(acl):
    acl = mapping(acl, "ACL")
    owner = required(acl, "owner")
    entries = sequence(required(acl, "entries"), "ACL entries")
    result = []
    for entry in entries:
        entry = mapping(entry, "ACL entry")
        sid = required(entry, "sid")
        kind = required(entry, "type")
        if kind not in ("Allow", "Deny"):
            raise Unknown("invalid ACL entry type")
        rights = number(entry, "rights") & 0xFFFFFFFF
        obj = entry.get("objectType") or ZERO
        if kind == "Allow":
            result.append((sid, rights, str(obj).lower()))
    return owner, result


def broad_write(rights, obj=ZERO):
    # Include object-specific writes because they can change sensitive attributes.
    return bool(rights & WRITE)


def enrollment(rights, obj):
    if rights & GENERIC_ALL:
        return True
    return bool(rights & EXTENDED) and (obj == ZERO or obj in ENROLLMENT)


@rule(1)
def top_admins(c):
    out = []
    members = c.group("domainAdmins")
    if not 2 <= len(members) <= 5:
        out.append("Domain Admins has %d members; expected 2 to 5" % len(members))
    for m in members:
        if required(m, "type") not in ("user",):
            out.append("%s: Domain Admins contains a non-user principal" % label(m))
    for key in ("enterpriseAdmins", "schemaAdmins"):
        out.extend(c.findings(c.group(key), "%s has standing membership" % key))
    disabled = {p["sid"] for p in c.principals() if not flag(p, "enabled")}
    out.extend("%s: disabled account remains in Domain Admins" % label(m)
               for m in members if m.get("sid") in disabled)
    return out


@rule(2)
def other_admins(c):
    out = []
    for key in ("accountOperators", "serverOperators", "printOperators",
                "backupOperators", "dnsAdmins"):
        out.extend(c.findings(c.group(key), "member of %s requires review" % key))
    permitted = c.trusted()
    permitted.update(c.sid(r) for r in (512,))
    permitted.update(p["sid"] for p in c.users() if p["sid"] in {m["sid"] for m in c.group("domainAdmins")})
    # Domain Admins is represented by its group SID in Administrators.
    admins = c.group("administrators")
    da = {m["sid"] for m in c.group("domainAdmins")}
    for m in admins:
        if m["sid"] not in permitted and m["sid"] not in da and not c.approved(m):
            out.append("%s: additional member of built-in Administrators" % label(m))
    return out


@rule(3)
def protected_users(c):
    protected = {m["sid"] for m in c.group("protectedUsers")}
    return c.findings(
        [p for p in c.admin_users() if p["sid"] not in protected],
        "administrator is not in Protected Users",
    )


def check_write_acl(c, acl, trusted):
    owner, entries = acl_entries(acl)
    out = []
    if owner not in trusted and not c.approved(owner):
        out.append("owner %s is outside the control plane" % owner)
    seen = set()
    for sid, rights, obj in entries:
        if sid not in trusted and broad_write(rights, obj) and not c.approved(sid):
            if sid not in seen:
                out.append("%s has write or ownership permissions" % sid)
                seen.add(sid)
    return out


@rule(4)
def admin_sd_holder(c):
    perms = c.get("permissions", dict)
    out = check_write_acl(c, required(perms, "adminSDHolder"), c.trusted())
    protected = {m["sid"] for m in c.admins()}
    for key in ("accountOperators", "serverOperators", "printOperators",
                "backupOperators", "certPublishers", "dnsAdmins", "groupPolicyCreators"):
        protected.update(m["sid"] for m in c.group(key))
    for p in c.active():
        if flag(p, "adminCount") and p["sid"] not in protected and not is_krbtgt(p):
            if not c.approved(p):
                out.append("%s: adminCount is set; review remaining or former privileges" % label(p))
    return out


@rule(5)
def replication(c):
    perms = c.get("permissions", dict)
    owner, entries = acl_entries(required(perms, "domainRoot"))
    trusted = c.trusted(controllers=True)
    out = []
    if owner not in trusted and not c.approved(owner):
        out.append("domain root owner %s is outside the control plane" % owner)
    for sid, rights, obj in entries:
        risky = bool(rights & (GENERIC_ALL | 0x00040000 | 0x00080000))
        if rights & EXTENDED and (obj == ZERO or obj in REPLICATION):
            risky = True
        if risky and sid not in trusted and not c.approved(sid):
            msg = "%s has replication or full control permissions on the domain root" % sid
            if msg not in out:
                out.append(msg)
    return out


@rule(11)
def kerberos(c):
    def check(_d, cfg):
        out = []
        for key in ("supportedEncTypes", "defaultDomainSupportedEncTypes"):
            value = c.setting(cfg, key)
            if not aes_only(value):
                out.append("%s is %s; expected AES only (8, 16, or 24)" % (key, value))
        return out
    return c.each_dc(check)


@rule(12)
def account_encryption(c):
    out = []
    for p in c.active():
        enc = p.get("encryptionTypes")
        weak = has(p, 0x200000)
        if enc is not None:
            weak = weak or bool(integer(enc, "encryptionTypes") & 7)
        if weak and not c.approved(p):
            out.append("%s: DES or RC4 is explicitly enabled" % label(p))
    return out


@rule(13)
def krbtgt(c):
    accounts = [
        p for p in c.principals()
        if p.get("sid") == c.sid(502) or is_krbtgt(p)
    ]
    if not any(p.get("sid") == c.sid(502) or label(p).lower() == "krbtgt" for p in accounts):
        raise Unknown("krbtgt account was not collected")
    out = []
    for p in accounts:
        # Disabled krbtgt is normal; evaluate the primary account regardless.
        if label(p).lower() != "krbtgt" and not flag(p, "enabled"):
            continue
        age = c.age(required(p, "passwordLastSet"))
        if age < -1:
            raise Unknown("%s password timestamp is after collection time" % label(p))
        if age > 180:
            out.append("%s: password is %d days old; limit is 180" % (label(p), int(age)))
    return out


def service_users(c):
    return [
        p for p in c.users()
        if sequence(required(p, "servicePrincipalNames"), "servicePrincipalNames")
        and not is_krbtgt(p)
    ]


@rule(14)
def spn_users(c):
    admins = {m["sid"] for m in c.admins()}
    out = []
    for p in service_users(c):
        if p["sid"] in admins:
            # Privileged service accounts still need review even if the SPN is approved.
            out.append("%s: user with an SPN is a privileged administrator" % label(p))
        if not p.get("passwordLastSet"):
            out.append("%s: service account has no recorded password change" % label(p))
        elif c.age(p["passwordLastSet"]) > 180 and not c.approved(p):
            out.append("%s: service account password is older than 180 days" % label(p))
    return out


@rule(15)
def managed_services(c):
    users = service_users(c)
    return c.findings(users, "user account has an SPN; review migration to a managed service account")


@rule(16)
def unconstrained(c):
    return c.findings(
        [p for p in c.active() if has(p, 0x80000) and not flag(p, "isDomainController")],
        "unconstrained delegation is enabled",
    )


@rule(17)
def constrained(c):
    out = []
    for p in c.active():
        targets = sequence(required(p, "delegatedTo"), "delegatedTo")
        transition = has(p, 0x1000000)
        if (targets or transition) and not c.approved(p):
            detail = ", ".join(str(t) for t in targets) if targets else "no targets recorded"
            if transition:
                detail += "; protocol transition enabled"
            out.append("%s: review constrained delegation (%s)" % (label(p), detail))
    return out


@rule(18)
def resource_delegation(c):
    out = []
    for p in c.principals():
        entries = sequence(required(p, "resourceDelegation"), "resourceDelegation")
        if entries and not c.approved(p):
            out.append("%s: review resource-based delegation for %s" % (
                label(p), ", ".join(str(e) for e in entries)))
    return out


@rule(19)
def preauth(c):
    return c.findings(
        [p for p in c.active() if has(p, 0x400000)],
        "Kerberos preauthentication is disabled",
    )


@rule(20)
def sensitive_admins(c):
    return c.findings(
        [p for p in c.admin_users() if not has(p, 0x100000)],
        "administrator is not marked sensitive and unable to delegate",
    )


@rule(21)
def ntlmv2(c):
    def check(_d, cfg):
        out = []
        lm = c.setting(cfg, "lmCompatibilityLevel")
        no_lm = c.setting(cfg, "noLMHash", default=1)
        if lm != 5:
            out.append("lmCompatibilityLevel is %d; expected 5" % lm)
        if no_lm != 1:
            out.append("LAN Manager hash storage is enabled")
        return out
    return c.each_dc(check)


@rule(22)
def ntlm_audit(c):
    return c.dc_setting("ntlmAudit", lambda v: v == 7, "7 (audit all)", default=0)


@rule(23)
def ntlm_restrict(c):
    return c.dc_setting("ntlmRestrict", lambda v: v in (1, 2, 3, 4), "an enabled NTLM restriction", default=0)


@rule(24)
def ldap_signing(c):
    return c.dc_setting("ldapServerIntegrity", lambda v: v == 2, "2 (require signing)")


@rule(25)
def ldap_channel(c):
    return c.dc_setting("ldapChannelBinding", lambda v: v == 2, "2 (always)")


@rule(26)
def smb_signing(c):
    def check(_d, cfg):
        out = []
        for key in ("smbServerSigning", "smbClientSigning"):
            if not flag(cfg, key):
                out.append("%s is not required" % key)
        return out
    return c.each_dc(check)


@rule(27)
def laps(c):
    out = []
    for p in c.active():
        if p["type"] != "computer" or flag(p, "isDomainController"):
            continue
        if "lapsExpiration" not in p:
            raise Unknown("Windows LAPS metadata is missing")
        expiration = p["lapsExpiration"]
        if expiration is None:
            detail = "legacy LAPS only" if p.get("legacyLapsExpiration") else "no Windows LAPS metadata"
            message = "%s: %s" % (label(p), detail)
        elif c.age(expiration) > 7:
            message = "%s: Windows LAPS password rotation is overdue" % label(p)
        else:
            continue
        if not c.approved(p):
            out.append(message)
    return out


def policy_checks(p, name, minimum=14):
    out = []
    if number(p, "minLength") < minimum:
        out.append("%s: minimum password length is below %d" % (name, minimum))
    if flag(p, "reversibleEncryption"):
        out.append("%s: reversible encryption is enabled" % name)
    return out


@rule(29)
def password_policy(c):
    p = c.get("passwordPolicy", dict)
    out = policy_checks(p, "default policy")
    if number(p, "historyCount") < 24:
        out.append("default policy: password history is below 24")
    if not flag(p, "complexityEnabled"):
        out.append("default policy: password complexity is disabled")
    return out


@rule(30)
def fine_grained(c):
    out = []
    policies = c.get("fineGrainedPolicies")
    for p in policies:
        out.extend(policy_checks(p, label(p)))
    resultant = {required(p, "sid"): p for p in c.get("resultantAdminPolicies")}
    for admin in c.admin_users():
        p = resultant.get(admin["sid"])
        if p is None:
            raise Unknown("resultant password policy missing for %s" % label(admin))
        if p.get("policy") is None:
            out.append("%s: no fine-grained password policy applies" % label(admin))
        else:
            out.extend(policy_checks(p, label(admin), minimum=16))
    return out


@rule(31)
def weak_passwords(c):
    out = []
    for p in c.users():
        if has(p, 0x20) or has(p, 0x80):
            out.append("%s: reversible encryption or password-not-required flag is set" % label(p))
        elif has(p, 0x10000) and not c.approved(p):
            out.append("%s: password never expires" % label(p))
    return out


@rule(32)
def lockout(c):
    p = c.get("passwordPolicy", dict)
    out = []
    threshold = number(p, "lockoutThreshold")
    if not 1 <= threshold <= 10:
        out.append("lockout threshold is %d; expected 1 to 10" % threshold)
    for key in ("lockoutMinutes", "observationMinutes"):
        value = p.get(key)
        if value is None and key == "lockoutMinutes" and threshold:
            continue  # Administrative unlock is required.
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise Unknown("missing or invalid %s" % key)
        if key == "lockoutMinutes" and value == 0 and threshold:
            continue
        if value < 15:
            out.append("%s is below 15 minutes" % key)
    return out


@rule(33)
def patching(c):
    out = []
    for d in c.dc():
        os_name = str(required(d, "operatingSystem"))
        match = re.search(r"Windows Server (20\d\d)", os_name, re.I)
        if not match:
            raise Unknown("%s: operating system release is unknown" % label(d))
        year = int(match.group(1))
        if year < 2016 or (year == 2016 and c.now >= datetime(2027, 1, 13, tzinfo=timezone.utc)):
            out.append("%s: %s is out of support" % (label(d), os_name))
    def check(_d, cfg):
        age = c.age(required(cfg, "latestHotfix"))
        return ["latest recorded hotfix is %d days old" % int(age)] if age > 45 else []
    try:
        out.extend(c.each_dc(check))
    except PartialUnknown as exc:
        raise PartialUnknown(out + exc.findings, [str(exc)]) from exc
    return out


@rule(34)
def dc_roles(c):
    def check(_d, cfg):
        features = sequence(required(cfg, "installedFeatures"), "installedFeatures")
        unwanted = []
        for feature in features:
            name = str(feature).casefold()
            if any(term in name for term in ("web server", "remote desktop session host", "print and document")):
                unwanted.append("unrelated role installed: %s" % feature)
        return unwanted
    return c.each_dc(check)


@rule(35)
def spooler(c):
    def check(_d, cfg):
        sp = mapping(required(cfg, "spooler"), "spooler")
        state, start = required(sp, "state"), required(sp, "startMode")
        if state == "Absent" and start == "Absent":
            return []
        if state != "Stopped" or start != "Disabled":
            return ["Print Spooler state is %s and startup mode is %s" % (state, start)]
        return []
    return c.each_dc(check)


@rule(36)
def firewall(c):
    def check(_d, cfg):
        fw = mapping(required(cfg, "firewall"), "firewall")
        return ["%s firewall profile is disabled" % profile
                for profile in ("Domain", "Private", "Public") if not flag(fw, profile)]
    return c.each_dc(check)


@rule(37)
def dsrm(c):
    return c.dc_setting("dsrmLogonBehavior", lambda v: v in (0, 1), "0 or 1", default=0)


@rule(38)
def replication_health(c):
    out = []
    writable = [d for d in c.dc() if not flag(d, "isReadOnly")]
    if len(writable) < 2:
        out.append("fewer than two writable domain controllers")
    for f in c.get("replicationFailures"):
        out.append("%s: replication failure with %s (%s failures)" % (
            required(f, "server"), f.get("partner"), f.get("failures")))
    return out


def certificates(c):
    data = c.get("certificateServices", dict)
    cas = sequence(required(data, "authorities"), "authorities")
    templates = sequence(required(data, "templates"), "templates")
    if not cas:
        raise NotApplicable("no enterprise certificate authorities are published")
    return cas, [mapping(t, "certificate template") for t in templates]


def authentication_template(t):
    usages = set(sequence(required(t, "extendedKeyUsage"), "extendedKeyUsage"))
    return not usages or bool(usages & AUTH_EKU)


def template_broad_enrollment(c, t):
    _owner, entries = acl_entries(required(t, "acl"))
    return sorted({sid for sid, rights, obj in entries
                   if sid in c.broad() and enrollment(rights, obj)})


@rule(39)
def template_permissions(c):
    _cas, templates = certificates(c)
    out = []
    for t in templates:
        acl = required(t, "acl")
        for issue in check_write_acl(c, acl, c.trusted()):
            if not c.approved(t):
                out.append("%s: %s" % (label(t), issue))
        broad = template_broad_enrollment(c, t)
        approved = bool(number(t, "enrollmentFlags") & 2)
        if broad and authentication_template(t) and not approved and not c.approved(t):
            out.append("%s: broad authentication enrollment without manager approval (%s)" % (
                label(t), ", ".join(broad)))
    return out


@rule(40)
def template_subjects(c):
    _cas, templates = certificates(c)
    out = []
    for t in templates:
        if number(t, "subjectFlags") & 1 and authentication_template(t):
            if not (number(t, "enrollmentFlags") & 2) and not c.approved(t):
                out.append("%s: requester supplies the subject without manager approval" % label(t))
    return out


@rule(41)
def ca_flags(c):
    cas, _templates = certificates(c)
    out, missing = [], []
    for ca in cas:
        try:
            if not flag(ca, "policyReadable"):
                raise Unknown("%s: CA policy flags were not collected" % label(ca))
            flags = number(ca, "editFlags")
            if flags & 0x40000:
                out.append("%s: EDITF_ATTRIBUTESUBJECTALTNAME2 is enabled" % label(ca))
        except Unknown as exc:
            missing.append(str(exc))
    if missing:
        raise PartialUnknown(out, missing)
    return out


@rule(42)
def template_approval(c):
    _cas, templates = certificates(c)
    out = []
    sensitive_name = re.compile(r"admin|subca|enrollmentagent|kerberos|smartcardlogon", re.I)
    for t in templates:
        name = label(t)
        sensitive = bool(sensitive_name.search(name)) or bool(number(t, "subjectFlags") & 1 and authentication_template(t))
        agent = "1.3.6.1.4.1.311.20.2.1" in sequence(required(t, "extendedKeyUsage"))
        if (sensitive or agent) and not (number(t, "enrollmentFlags") & 2) and not c.approved(t):
            out.append("%s: sensitive template does not require manager approval" % name)
    return out


@rule(43)
def ca_separation(c):
    certificates(c)
    out = c.findings(c.group("certPublishers"), "Cert Publishers membership requires review")
    return out


@rule(44)
def gpo_permissions(c):
    out = []
    gpos = c.get("groupPolicies")
    trust = c.trusted(controllers=True)
    for gpo in gpos:
        if flag(gpo, "controlPlane"):
            out.extend("%s: %s" % (label(gpo), issue)
                       for issue in check_write_acl(c, required(gpo, "acl"), trust))
    out.extend(c.findings(
        [m for m in c.group("groupPolicyCreators") if m["sid"] not in trust],
        "Group Policy Creator Owners membership requires review",
    ))
    return out


@rule(46)
def join_quota(c):
    value = number(c.domain(), "machineAccountQuota")
    return [] if value == 0 else ["machine account quota is %d; expected 0" % value]


@rule(47)
def trusts(c):
    out = []
    for t in c.get("trusts"):
        if not flag(t, "intraForest") and not flag(t, "sidFiltering") and not c.approved(t):
            out.append("%s: SID filtering is disabled on an external trust" % label(t))
    return out


@rule(48)
def stale(c):
    out = []
    for p in c.active():
        if is_krbtgt(p):
            continue
        if p.get("sid") == c.sid(501):
            out.append("%s: Guest account is enabled" % label(p))
        timestamp = p.get("lastLogon") or required(p, "created")
        if c.age(timestamp) > 90 and not c.approved(p):
            out.append("%s: no sign-in recorded in more than 90 days" % label(p))
    return out


@rule(49)
def smb1(c):
    return c.each_dc(lambda _d, cfg: ["SMBv1 is enabled"] if flag(cfg, "smb1Enabled") else [])


@rule(50)
def multicast(c):
    def check(_d, cfg):
        out = []
        if c.setting(cfg, "llmnr", default=1) != 0:
            out.append("LLMNR is not disabled by policy")
        options = sequence(required(cfg, "netbiosOptions"), "netbiosOptions")
        if any(integer(v, "NetBIOS option") != 2 for v in options):
            out.append("NetBIOS is not explicitly disabled on every enabled adapter")
        return out
    return c.each_dc(check)


@rule(51)
def anonymous(c):
    def check(_d, cfg):
        out = []
        if c.setting(cfg, "restrictAnonymousSAM", default=1) != 1:
            out.append("anonymous SAM enumeration is allowed")
        if c.setting(cfg, "everyoneIncludesAnonymous", default=0) != 0:
            out.append("Everyone permissions apply to anonymous users")
        return out
    out = c.each_dc(check)
    for m in c.group("preWindows2000"):
        if m["sid"] in c.broad() and not c.approved(m):
            out.append("%s: broad membership in Pre-Windows 2000 Compatible Access" % label(m))
    return out


@rule(52)
def functional(c):
    d = c.domain()
    out = []
    for key in ("functionalLevel", "forestFunctionalLevel"):
        value = number(d, key)
        if value < 7:
            out.append("%s is %d; expected Windows Server 2016 (7) or later" % (key, value))
    return out


def audit_check(c, requirements):
    def check(_d, cfg):
        audit = mapping(required(cfg, "audit"), "audit")
        out = []
        for key, accepted in requirements.items():
            value = required(audit, key)
            if value not in accepted:
                out.append("%s auditing is %s" % (key, value))
        return out
    return c.each_dc(check)


@rule(53)
def advanced_audit(c):
    full = {"both"}
    requirements = {key: full for key in (
        "credentialValidation", "kerberosServiceTickets", "kerberosAuthentication",
        "directoryAccess", "userManagement", "groupManagement", "logon")}
    out = []
    try:
        out.extend(audit_check(c, requirements))
    except PartialUnknown as exc:
        out.extend(exc.findings)
        missing = [str(exc)]
    else:
        missing = []
    try:
        out.extend(c.dc_setting("advancedAuditOverride", lambda v: v == 1, "1", default=0))
    except PartialUnknown as exc:
        out.extend(exc.findings)
        missing.append(str(exc))
    if missing:
        raise PartialUnknown(out, missing)
    return out


@rule(54)
def directory_audit(c):
    return audit_check(c, {"directoryChanges": {"success", "both"}})


@rule(55)
def log_size(c):
    def check(_d, cfg):
        size = number(cfg, "securityLogBytes")
        return [] if size >= 128 * 1024 * 1024 else ["Security log is smaller than 128 MiB"]
    return c.each_dc(check)


@rule(60)
def recycle(c):
    value = boolean(required(c.s, "recycleBinEnabled"), "recycleBinEnabled")
    return [] if value else ["Active Directory Recycle Bin is disabled"]


def load_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise InputError("duplicate JSON key: %s" % key)
            result[key] = value
        return result

    def invalid_constant(value):
        raise InputError("invalid JSON constant: %s" % value)

    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"),
                          object_pairs_hook=unique, parse_constant=invalid_constant)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise InputError("cannot read %s: %s" % (path, exc)) from exc


def validate_snapshot(snapshot):
    if not isinstance(snapshot, dict):
        raise InputError("snapshot must be a JSON object")
    if type(snapshot.get("schemaVersion")) is not int or snapshot["schemaVersion"] != 1:
        raise InputError("unsupported snapshot schemaVersion; expected 1")
    try:
        parse_time(snapshot.get("collectedAt"))
    except Unknown as exc:
        raise InputError(str(exc)) from exc
    if not isinstance(snapshot.get("domain"), dict):
        raise InputError("snapshot must contain a domain object")


def load_approvals(path, metadata):
    if path is None:
        return {}
    data = load_json(path)
    if not isinstance(data, dict):
        raise InputError("approvals must map control IDs to lists of identifiers")
    for key, values in data.items():
        if key not in metadata or key not in APPROVABLE:
            raise InputError("control %s does not support approvals" % key)
        if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
            raise InputError("approvals for %s must be a list of nonempty strings" % key)
    return data


# Approval is limited to inventory and delegated-access reviews.
APPROVABLE = {
    "ADH-%02d" % n for n in (2, 4, 5, 14, 15, 17, 18, 27, 31, 39, 40, 42, 43, 44, 47, 48, 51)
}


def evaluate(snapshot, approvals=None, selected=None):
    validate_snapshot(snapshot)
    metadata = load_json(METADATA)
    approvals = approvals or {}
    if selected:
        unknown = set(selected) - set(metadata)
        if unknown:
            raise InputError("unknown control IDs: %s" % ", ".join(sorted(unknown)))
    c = Context(snapshot, approvals)
    results = []
    for cid, meta in sorted(metadata.items()):
        if selected and cid not in selected:
            continue
        c.current = cid
        details = []
        message = ""
        if cid not in RULES:
            status = "manual"
            message = "Verify using the control catalog."
        else:
            try:
                details = RULES[cid](c)
                status = "fail" if details else "pass"
            except PartialUnknown as exc:
                status = "unknown"
                details = exc.findings
                message = str(exc)
            except Unknown as exc:
                status = "unknown"
                message = str(exc)
            except NotApplicable as exc:
                status = "not_applicable"
                message = str(exc)
            except (TypeError, KeyError, AttributeError, ValueError) as exc:
                status = "unknown"
                message = "invalid data for this control: %s" % exc
        results.append({
            "id": cid,
            "title": meta["title"],
            "domain": meta["domain"],
            "severity": meta["severity"],
            "status": status,
            "details": details,
            "message": message,
        })
    counts = {s: sum(r["status"] == s for r in results)
              for s in ("pass", "fail", "unknown", "manual", "not_applicable")}
    return {
        "schemaVersion": 1,
        "domain": snapshot["domain"].get("name"),
        "collectedAt": snapshot["collectedAt"],
        "summary": counts,
        "results": results,
    }


def safe_text(value):
    # Prevent control characters in directory data from altering terminal output.
    return "".join(ch if ch >= " " and ch != "\x7f" else "?" for ch in str(value))


def render_text(report):
    lines = ["Active Directory check: %s" % safe_text(report["domain"]),
             "Collected: %s" % safe_text(report["collectedAt"])]
    for r in report["results"]:
        lines.append("%s [%s] %s %s" % (
            r["id"], r["severity"].upper(), r["status"].upper(), safe_text(r["title"])))
        for detail in r["details"]:
            lines.append("  - " + safe_text(detail))
        if r["message"]:
            lines.append("  - " + safe_text(r["message"]))
    lines.append("Summary: " + ", ".join("%s=%d" % item for item in report["summary"].items()))
    return "\n".join(lines) + "\n"


def render_sarif(report, source):
    rules, results = [], []
    for r in report["results"]:
        rules.append({
            "id": r["id"],
            "name": r["id"].replace("-", ""),
            "shortDescription": {"text": r["title"]},
            "properties": {"severity": r["severity"], "domain": r["domain"]},
        })
        if r["status"] not in ("fail", "unknown"):
            continue
        text = "; ".join(r["details"] + ([r["message"]] if r["message"] else []))
        results.append({
            "ruleId": r["id"],
            "ruleIndex": len(rules) - 1,
            "level": "error" if r["severity"] in ("high", "critical") else "warning",
            "message": {"text": r["title"] + ": " + text},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": Path(source).as_uri()
                           if Path(source).is_absolute() else Path(source).as_posix()}}}],
            "properties": {"status": r["status"], "severity": r["severity"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "adcheck",
                "version": "1.0.0",
                "informationUri": "https://github.com/Protector47/active-directory-hardening-guide",
                "rules": rules,
            }},
            "results": results,
        }],
    }


def exit_code(report, fail_on="high", unknown="fail"):
    if fail_on == "never":
        return 0
    threshold = SEVERITIES[fail_on]
    for r in report["results"]:
        failing = r["status"] == "fail" or (r["status"] == "unknown" and unknown == "fail")
        if failing and SEVERITIES[r["severity"]] >= threshold:
            return 1
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", help="JSON snapshot written by the PowerShell collector")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--fail-on", choices=("low", "medium", "high", "critical", "never"), default="high")
    parser.add_argument("--unknown", choices=("fail", "ignore"), default="fail",
                        help="whether unknown results affect the exit code (default: fail)")
    parser.add_argument("--control", action="append", help="evaluate only this control ID; repeat to select more")
    parser.add_argument("--approvals", help="JSON file of approved identifiers for review controls")
    parser.add_argument("--output", help="write the report to a file instead of standard output")
    args = parser.parse_args(argv)
    try:
        snapshot = load_json(args.snapshot)
        metadata = load_json(METADATA)
        approvals = load_approvals(args.approvals, metadata)
        report = evaluate(snapshot, approvals, args.control)
        if args.format == "text":
            output = render_text(report)
        elif args.format == "json":
            output = json.dumps(report, indent=2) + "\n"
        else:
            output = json.dumps(render_sarif(report, args.snapshot), indent=2) + "\n"
        if args.output:
            target = Path(args.output).resolve()
            protected = {Path(args.snapshot).resolve(), METADATA.resolve()}
            if args.approvals:
                protected.add(Path(args.approvals).resolve())
            if target in protected:
                raise InputError("output path must not overwrite an input file")
            target.write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
        return exit_code(report, args.fail_on, args.unknown)
    except (InputError, OSError) as exc:
        print("error: %s" % safe_text(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
