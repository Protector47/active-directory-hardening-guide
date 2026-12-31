#Requires -Version 5.1
<#
.SYNOPSIS
Exports a read-only configuration snapshot of one on-premises Active Directory domain.

.DESCRIPTION
Reads directory metadata, permissions, certificate template configuration, and
domain controller settings. It does not change Active Directory, Group Policy,
services, registry settings, or local accounts.

The only write is the local JSON output file. The script never requests user
passwords, password hashes, LAPS password attributes, or managed service account
passwords. The output still contains account names and configuration details.
Store it in a restricted location.

Run on a domain management workstation with the ActiveDirectory module (RSAT).
Remote domain controller collection uses WinRM. If a remote host or section
cannot be read, its value is null and the error is recorded. The offline checker
reports missing data as unknown.

.PARAMETER Server
Domain controller to query. Defaults to the PDC emulator of the current domain.

.PARAMETER OutputPath
Path for the JSON snapshot. Refuses to overwrite an existing file.

.PARAMETER SkipRemote
Skip remote domain controller and certificate authority queries. Directory data
is still collected.

.EXAMPLE
.\Invoke-ADHardeningSnapshot.ps1 -OutputPath .\ad-snapshot.json
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$Server,

    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [Parameter()]
    [switch]$SkipRemote
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (Test-Path -LiteralPath $OutputPath) {
    throw "Output file already exists: $OutputPath"
}
$outputFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if (-not (Test-Path -LiteralPath (Split-Path -Parent $outputFile) -PathType Container)) {
    throw "Output directory does not exist."
}

Import-Module ActiveDirectory -ErrorAction Stop

$script:CollectionErrors = New-Object System.Collections.Generic.List[object]

function Write-CollectionError {
    param([string]$Area, [string]$Message)
    $script:CollectionErrors.Add([ordered]@{ section = $Area; message = $Message })
    Write-Warning ($Area + ': ' + $Message)
}

function Get-PropertyValue {
    param($InputObject, [string]$Name)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) { return ,$InputObject[$Name] }
        return $null
    }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $property) {
        $value = $property.Value
        if ($null -ne $value -and $value.GetType().FullName -eq 'Microsoft.ActiveDirectory.Management.ADPropertyValueCollection') {
            return ,([object[]]@($value))
        }
        return ,$value
    }
    return $null
}

function ConvertTo-NumberValue {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Array]) {
        $items = @($Value)
        if ($items.Count -eq 0) { return $null }
        $Value = $items[0]
    }
    return [long]$Value
}

function ConvertTo-TextList {
    param($Value)
    $result = New-Object System.Collections.Generic.List[string]
    if ($null -ne $Value) {
        foreach ($item in @($Value)) {
            if ($null -ne $item) { $result.Add([string]$item) }
        }
    }
    return ,([string[]]$result.ToArray())
}

function ConvertTo-UtcText {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Year -le 1601) { return $null }
        return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    $number = ConvertTo-NumberValue $Value
    if ($null -eq $number -or $number -le 0 -or $number -eq [long]::MaxValue) { return $null }
    return [datetime]::FromFileTimeUtc($number).ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function ConvertTo-Minute {
    param($Value)
    if ($null -eq $Value) { return $null }
    return [double]([timespan]$Value).TotalMinutes
}

function Invoke-ReadSection {
    param([string]$Area, [scriptblock]$Action, [switch]$List)
    try {
        if ($List) {
            $items = New-Object System.Collections.Generic.List[object]
            & $Action | ForEach-Object {
                if ($null -ne $_) {
                    if ($_ -is [array]) {
                        foreach ($item in $_) { $items.Add($item) }
                    }
                    else { $items.Add($_) }
                }
            }
            return ,([object[]]$items.ToArray())
        }
        return (& $Action)
    }
    catch {
        Write-CollectionError -Area $Area -Message $_.Exception.Message
        return $null
    }
}

if (-not $Server) {
    $initialDomain = Get-ADDomain
    $Server = [string]$initialDomain.PDCEmulator
}
$adDomain = Get-ADDomain -Server $Server
$adForest = Get-ADForest -Server $Server
$rootDse = Get-ADRootDSE -Server $Server
$domainDn = [string]$adDomain.DistinguishedName
$domainSid = [string]$adDomain.DomainSID
$configDn = [string]$rootDse.configurationNamingContext
$isRoot = $domainDn -eq [string]$adForest.RootDomain -or $adDomain.DNSRoot -eq $adForest.RootDomain

function Get-DirectoryAcl {
    param([string]$DistinguishedName)
    $object = Get-ADObject -Server $Server -Identity $DistinguishedName -Properties nTSecurityDescriptor
    $descriptor = $object.nTSecurityDescriptor
    if ($null -eq $descriptor) { throw "Security descriptor could not be read for $DistinguishedName" }
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($ace in $descriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $entries.Add([ordered]@{
            sid = [string]$ace.IdentityReference.Value
            type = [string]$ace.AccessControlType
            rights = [long]$ace.ActiveDirectoryRights
            objectType = [string]$ace.ObjectType
            inherited = [bool]$ace.IsInherited
        })
    }
    return [ordered]@{
        owner = [string]$descriptor.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        entries = [object[]]$entries.ToArray()
    }
}

function Get-PolicyData {
    param($Policy)
    [ordered]@{
        minLength = [int]$Policy.MinPasswordLength
        historyCount = [int]$Policy.PasswordHistoryCount
        complexityEnabled = [bool]$Policy.ComplexityEnabled
        reversibleEncryption = [bool]$Policy.ReversibleEncryptionEnabled
        lockoutThreshold = [int]$Policy.LockoutThreshold
        lockoutMinutes = ConvertTo-Minute $Policy.LockoutDuration
        observationMinutes = ConvertTo-Minute $Policy.LockoutObservationWindow
    }
}

$domainRoot = Get-ADObject -Server $Server -Identity $domainDn -Properties 'ms-DS-MachineAccountQuota', gPLink

$snapshot = [ordered]@{
    schemaVersion = 1
    collectedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    domain = [ordered]@{
        name = [string]$adDomain.DNSRoot
        sid = $domainSid
        functionalLevel = ConvertTo-NumberValue $rootDse.domainFunctionality
        forestFunctionalLevel = ConvertTo-NumberValue $rootDse.forestFunctionality
        isForestRoot = [bool]$isRoot
        machineAccountQuota = ConvertTo-NumberValue (Get-PropertyValue $domainRoot 'ms-DS-MachineAccountQuota')
    }
}

$controllers = @(Get-ADDomainController -Server $Server -Filter *)
$controllerSids = @{}
foreach ($controller in $controllers) {
    $computer = Get-ADComputer -Server $Server -Identity $controller.ComputerObjectDN
    $controllerSids[[string]$computer.SID] = $true
}

$principalData = Invoke-ReadSection -List -Area 'principals' -Action {
    $attributes = @(
        'sAMAccountName', 'objectSid', 'objectClass', 'userAccountControl', 'adminCount',
        'pwdLastSet', 'whenCreated', 'lastLogonTimestamp', 'servicePrincipalName',
        'msDS-SupportedEncryptionTypes', 'msDS-AllowedToDelegateTo',
        'msDS-AllowedToActOnBehalfOfOtherIdentity', 'primaryGroupID',
        'msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime'
    )
    $objects = @(Get-ADObject -Server $Server -LDAPFilter '(|(objectClass=user)(objectClass=computer))' -Properties $attributes -ResultPageSize 500)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($object in $objects) {
        $classes = ConvertTo-TextList (Get-PropertyValue $object 'objectClass')
        $kind = 'user'
        if ($classes -contains 'computer') { $kind = 'computer' }
        if (($classes -contains 'msDS-GroupManagedServiceAccount') -or ($classes -contains 'msDS-ManagedServiceAccount')) {
            $kind = 'managedServiceAccount'
        }
        $uacValue = ConvertTo-NumberValue (Get-PropertyValue $object 'userAccountControl')
        if ($null -eq $uacValue) { $uacValue = 0 }
        $sid = [string](Get-PropertyValue $object 'objectSid')
        $rbcd = New-Object System.Collections.Generic.List[string]
        $rbcdBytes = Get-PropertyValue $object 'msDS-AllowedToActOnBehalfOfOtherIdentity'
        if ($null -ne $rbcdBytes -and @($rbcdBytes).Count -gt 0) {
            $raw = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList ([byte[]]$rbcdBytes), 0
            if ($null -ne $raw.DiscretionaryAcl) {
                foreach ($ace in $raw.DiscretionaryAcl) {
                    if ($ace.AceType -eq [System.Security.AccessControl.AceType]::AccessAllowed) {
                        $rbcd.Add([string]$ace.SecurityIdentifier.Value)
                    }
                }
            }
        }
        $adminFlag = ConvertTo-NumberValue (Get-PropertyValue $object 'adminCount')
        $list.Add([ordered]@{
            name = [string](Get-PropertyValue $object 'sAMAccountName')
            sid = $sid
            distinguishedName = [string]$object.DistinguishedName
            type = $kind
            enabled = (($uacValue -band 2) -eq 0)
            userAccountControl = $uacValue
            adminCount = ($adminFlag -eq 1)
            passwordLastSet = ConvertTo-UtcText (Get-PropertyValue $object 'pwdLastSet')
            created = ConvertTo-UtcText (Get-PropertyValue $object 'whenCreated')
            lastLogon = ConvertTo-UtcText (Get-PropertyValue $object 'lastLogonTimestamp')
            primaryGroupId = ConvertTo-NumberValue (Get-PropertyValue $object 'primaryGroupID')
            servicePrincipalNames = ConvertTo-TextList (Get-PropertyValue $object 'servicePrincipalName')
            encryptionTypes = ConvertTo-NumberValue (Get-PropertyValue $object 'msDS-SupportedEncryptionTypes')
            delegatedTo = ConvertTo-TextList (Get-PropertyValue $object 'msDS-AllowedToDelegateTo')
            resourceDelegation = [string[]]$rbcd.ToArray()
            isDomainController = $controllerSids.ContainsKey($sid)
            lapsExpiration = ConvertTo-UtcText (Get-PropertyValue $object 'msLAPS-PasswordExpirationTime')
            legacyLapsExpiration = ConvertTo-UtcText (Get-PropertyValue $object 'ms-Mcs-AdmPwdExpirationTime')
        })
    }
    $list.ToArray() | ForEach-Object { $_ }
}
$snapshot['principals'] = $principalData

$groupDefinitions = [ordered]@{
    domainAdmins = "$domainSid-512"
    enterpriseAdmins = "$domainSid-519"
    schemaAdmins = "$domainSid-518"
    protectedUsers = "$domainSid-525"
    certPublishers = "$domainSid-517"
    administrators = 'S-1-5-32-544'
    accountOperators = 'S-1-5-32-548'
    serverOperators = 'S-1-5-32-549'
    printOperators = 'S-1-5-32-550'
    backupOperators = 'S-1-5-32-551'
    preWindows2000 = 'S-1-5-32-554'
    dnsAdmins = $null
    groupPolicyCreators = "$domainSid-520"
}

$groups = [ordered]@{}
foreach ($key in $groupDefinitions.Keys) {
    if (-not $isRoot -and ($key -eq 'enterpriseAdmins' -or $key -eq 'schemaAdmins')) {
        $groups[$key] = [ordered]@{ applicable = $false; count = 0; members = @() }
        continue
    }
    $groupSid = $groupDefinitions[$key]
    $groups[$key] = Invoke-ReadSection -Area ('groups.' + $key) -Action {
        if ($null -eq $groupSid) {
            $found = @(Get-ADGroup -Server $Server -LDAPFilter '(sAMAccountName=DnsAdmins)' -Properties objectSid)
            if ($found.Count -eq 0) {
                return [ordered]@{ applicable = $false; count = 0; members = @() }
            }
            $group = $found[0]
        }
        else {
            $group = Get-ADGroup -Server $Server -Identity $groupSid -Properties objectSid, member
        }
        $dn = [string]$group.DistinguishedName
        $escapedDn = $dn.Replace('\', '\5c').Replace('(', '\28').Replace(')', '\29').Replace('*', '\2a')
        $memberFilter = '(memberOf:1.2.840.113556.1.4.1941:=' + $escapedDn + ')'
        $memberObjects = @(Get-ADObject -Server $Server -LDAPFilter $memberFilter -Properties objectSid, sAMAccountName)
        $map = [ordered]@{}
        foreach ($member in $memberObjects) {
            $memberSid = [string]$member.objectSid
            $map[$memberSid] = [ordered]@{
                name = [string]$member.sAMAccountName
                sid = $memberSid
                type = [string]$member.ObjectClass
            }
        }
        if ($groupSid -and $groupSid.StartsWith("$domainSid-") -and $null -ne $principalData) {
            $rid = [int]($groupSid.Split('-')[-1])
            foreach ($principal in $principalData) {
                if ($principal.primaryGroupId -eq $rid -and -not $map.Contains($principal.sid)) {
                    $map[$principal.sid] = [ordered]@{
                        name = $principal.name
                        sid = $principal.sid
                        type = $principal.type
                    }
                }
            }
        }
        [ordered]@{
            applicable = $true
            count = $map.Count
            members = [object[]]@($map.Values)
        }
    }
}
$snapshot['groups'] = $groups

$snapshot['passwordPolicy'] = Invoke-ReadSection -Area 'passwordPolicy' -Action {
    Get-PolicyData -Policy (Get-ADDefaultDomainPasswordPolicy -Server $Server)
}

$snapshot['fineGrainedPolicies'] = Invoke-ReadSection -List -Area 'fineGrainedPolicies' -Action {
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($policy in @(Get-ADFineGrainedPasswordPolicy -Server $Server -Filter * -Properties AppliesTo)) {
        $data = Get-PolicyData -Policy $policy
        $data['name'] = [string]$policy.Name
        $data['precedence'] = [int]$policy.Precedence
        $data['appliesTo'] = ConvertTo-TextList $policy.AppliesTo
        $list.Add($data)
    }
    $list.ToArray() | ForEach-Object { $_ }
}

$snapshot['resultantAdminPolicies'] = Invoke-ReadSection -List -Area 'resultantAdminPolicies' -Action {
    $list = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($key in @('domainAdmins', 'enterpriseAdmins', 'schemaAdmins', 'administrators')) {
        $group = $groups[$key]
        if ($null -eq $group) { throw "Cannot determine administrators because group $key was not collected." }
        foreach ($member in @($group.members)) {
            if ($seen.ContainsKey($member.sid)) { continue }
            $seen[$member.sid] = $true
            $principal = @($principalData | Where-Object { $_.sid -eq $member.sid })
            if ($principal.Count -eq 0 -or $principal[0].type -ne 'user') { continue }
            $policy = Get-ADUserResultantPasswordPolicy -Server $Server -Identity $member.sid
            if ($null -ne $policy) {
                $list.Add([ordered]@{
                    sid = $member.sid
                    policy = [string]$policy.Name
                    minLength = [int]$policy.MinPasswordLength
                    reversibleEncryption = [bool]$policy.ReversibleEncryptionEnabled
                })
            }
            else {
                $list.Add([ordered]@{
                    sid = $member.sid
                    policy = $null
                    minLength = $null
                    reversibleEncryption = $null
                })
            }
        }
    }
    $list.ToArray() | ForEach-Object { $_ }
}

$snapshot['permissions'] = [ordered]@{
    adminSDHolder = Invoke-ReadSection -Area 'permissions.adminSDHolder' -Action {
        Get-DirectoryAcl -DistinguishedName "CN=AdminSDHolder,CN=System,$domainDn"
    }
    domainRoot = Invoke-ReadSection -Area 'permissions.domainRoot' -Action {
        Get-DirectoryAcl -DistinguishedName $domainDn
    }
}

$snapshot['groupPolicies'] = Invoke-ReadSection -List -Area 'groupPolicies' -Action {
    $linked = @{}
    $dcOu = Get-ADObject -Server $Server -Identity "OU=Domain Controllers,$domainDn" -Properties gPLink
    foreach ($container in @($domainRoot, $dcOu)) {
        $links = [string](Get-PropertyValue $container 'gPLink')
        foreach ($matchLink in [regex]::Matches($links, '\[LDAP://([^;\]]+);\d+\]', 'IgnoreCase')) {
            $linked[$matchLink.Groups[1].Value.ToLowerInvariant()] = $true
        }
    }
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($gpo in @(Get-ADObject -Server $Server -SearchBase "CN=Policies,CN=System,$domainDn" -SearchScope OneLevel -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName)) {
        $dn = [string]$gpo.DistinguishedName
        $controlPlane = $linked.ContainsKey($dn.ToLowerInvariant())
        $acl = $null
        if ($controlPlane) { $acl = Get-DirectoryAcl -DistinguishedName $dn }
        $list.Add([ordered]@{
            name = [string](Get-PropertyValue $gpo 'displayName')
            distinguishedName = $dn
            controlPlane = $controlPlane
            acl = $acl
        })
    }
    $list.ToArray() | ForEach-Object { $_ }
}

$snapshot['trusts'] = Invoke-ReadSection -List -Area 'trusts' -Action {
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($trust in @(Get-ADTrust -Server $Server -Filter * -Properties SIDFilteringQuarantined, SIDFilteringForestAware, SelectiveAuthentication, IntraForest)) {
        $list.Add([ordered]@{
            name = [string]$trust.Name
            intraForest = [bool]$trust.IntraForest
            sidFiltering = ([bool]$trust.SIDFilteringQuarantined -or [bool]$trust.SIDFilteringForestAware)
            selectiveAuthentication = [bool]$trust.SelectiveAuthentication
        })
    }
    $list.ToArray() | ForEach-Object { $_ }
}

$snapshot['recycleBinEnabled'] = Invoke-ReadSection -Area 'recycleBinEnabled' -Action {
    $feature = Get-ADOptionalFeature -Server $Server -Identity 'Recycle Bin Feature'
    [bool](@($feature.EnabledScopes | Where-Object { $_ }).Count -gt 0)
}

$snapshot['replicationFailures'] = Invoke-ReadSection -List -Area 'replicationFailures' -Action {
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($controller in $controllers) {
        foreach ($failure in @(Get-ADReplicationFailure -Server $Server -Target $controller.HostName)) {
            $list.Add([ordered]@{
                server = [string]$controller.HostName
                partner = [string]$failure.Partner
                failures = [int]$failure.FailureCount
            })
        }
    }
    $list.ToArray() | ForEach-Object { $_ }
}

$hostReader = {
    $errors = New-Object System.Collections.Generic.List[object]

    function Read-RegistryNumber {
        param([string]$Path, [string]$Name)
        try {
            if (Test-Path -LiteralPath $Path) {
                $item = Get-Item -LiteralPath $Path -ErrorAction Stop
                $value = $item.GetValue($Name, $null)
                if ($null -eq $value) { return $null }
                return [long]$value
            }
            return $null
        }
        catch {
            $errors.Add([ordered]@{ section = $Path + '\' + $Name; message = $_.Exception.Message })
            return $null
        }
    }

    $data = [ordered]@{}
    $registryMap = [ordered]@{
        supportedEncTypes = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters', 'SupportedEncTypes')
        defaultDomainSupportedEncTypes = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters', 'DefaultDomainSupportedEncTypes')
        lmCompatibilityLevel = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'LmCompatibilityLevel')
        noLMHash = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'NoLMHash')
        ntlmAudit = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0', 'AuditNTLMInDomain')
        ntlmRestrict = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0', 'RestrictNTLMInDomain')
        ldapServerIntegrity = @('HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters', 'LDAPServerIntegrity')
        ldapChannelBinding = @('HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters', 'LdapEnforceChannelBinding')
        dsrmLogonBehavior = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'DSRMAdminLogonBehavior')
        llmnr = @('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast')
        restrictAnonymous = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'RestrictAnonymous')
        restrictAnonymousSAM = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'RestrictAnonymousSAM')
        everyoneIncludesAnonymous = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'EveryoneIncludesAnonymous')
        advancedAuditOverride = @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'SCENoApplyLegacyAuditPolicy')
    }
    $settings = [ordered]@{}
    foreach ($key in $registryMap.Keys) {
        $definition = $registryMap[$key]
        $settings[$key] = Read-RegistryNumber -Path $definition[0] -Name $definition[1]
    }
    $data['registryReadable'] = ($errors.Count -eq 0)
    $data['settings'] = $settings

    try {
        $service = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='Spooler'" -ErrorAction Stop)
        if ($service.Count -eq 0) {
            $data['spooler'] = [ordered]@{ state = 'Absent'; startMode = 'Absent' }
        }
        else {
            $data['spooler'] = [ordered]@{ state = [string]$service[0].State; startMode = [string]$service[0].StartMode }
        }
    }
    catch {
        $data['spooler'] = $null
        $errors.Add([ordered]@{ section = 'spooler'; message = $_.Exception.Message })
    }

    try {
        $smbServer = Get-SmbServerConfiguration -ErrorAction Stop
        $data['smbServerSigning'] = [bool]$smbServer.RequireSecuritySignature
        $data['smb1Enabled'] = [bool]$smbServer.EnableSMB1Protocol
    }
    catch {
        $data['smbServerSigning'] = $null
        $data['smb1Enabled'] = $null
        $errors.Add([ordered]@{ section = 'smbServer'; message = $_.Exception.Message })
    }
    try {
        $data['smbClientSigning'] = [bool](Get-SmbClientConfiguration -ErrorAction Stop).RequireSecuritySignature
    }
    catch {
        $data['smbClientSigning'] = $null
        $errors.Add([ordered]@{ section = 'smbClient'; message = $_.Exception.Message })
    }

    try {
        $dates = @(Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | ForEach-Object { [datetime]$_.InstalledOn } | Sort-Object -Descending)
        if ($dates.Count -gt 0) {
            $data['latestHotfix'] = $dates[0].ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
        else { $data['latestHotfix'] = $null }
    }
    catch {
        $data['latestHotfix'] = $null
        $errors.Add([ordered]@{ section = 'hotfixes'; message = $_.Exception.Message })
    }

    try {
        $roles = @(Get-CimInstance -ClassName Win32_ServerFeature -ErrorAction Stop | ForEach-Object { [string]$_.Name })
        $data['installedFeatures'] = $roles
    }
    catch {
        $data['installedFeatures'] = $null
        $errors.Add([ordered]@{ section = 'features'; message = $_.Exception.Message })
    }

    try {
        $firewall = [ordered]@{}
        foreach ($firewallProfile in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            $firewall[[string]$firewallProfile.Name] = ([string]$firewallProfile.Enabled -eq 'True')
        }
        $data['firewall'] = $firewall
    }
    catch {
        $data['firewall'] = $null
        $errors.Add([ordered]@{ section = 'firewall'; message = $_.Exception.Message })
    }

    try {
        $adapters = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)
        $data['netbiosOptions'] = [object[]]@($adapters | ForEach-Object { [int]$_.TcpipNetbiosOptions })
    }
    catch {
        $data['netbiosOptions'] = $null
        $errors.Add([ordered]@{ section = 'netbios'; message = $_.Exception.Message })
    }

    try {
        $categories = [ordered]@{
            credentialValidation = '{0CCE923F-69AE-11D9-BED3-505054503030}'
            kerberosServiceTickets = '{0CCE9240-69AE-11D9-BED3-505054503030}'
            kerberosAuthentication = '{0CCE9242-69AE-11D9-BED3-505054503030}'
            directoryAccess = '{0CCE923B-69AE-11D9-BED3-505054503030}'
            directoryChanges = '{0CCE923C-69AE-11D9-BED3-505054503030}'
            userManagement = '{0CCE9235-69AE-11D9-BED3-505054503030}'
            groupManagement = '{0CCE9237-69AE-11D9-BED3-505054503030}'
            logon = '{0CCE9215-69AE-11D9-BED3-505054503030}'
        }
        $audit = [ordered]@{}
        foreach ($category in $categories.Keys) {
            $auditOutput = & auditpol.exe /get ('/subcategory:' + $categories[$category]) /r 2>&1
            if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $category" }
            $rows = @($auditOutput | ConvertFrom-Csv)
            $audit[$category] = $null
            if ($rows.Count -gt 0 -and $rows[0].PSObject.Properties['Inclusion Setting']) {
                switch ([string]$rows[0].'Inclusion Setting') {
                    'Success and Failure' { $audit[$category] = 'both' }
                    'Success' { $audit[$category] = 'success' }
                    'Failure' { $audit[$category] = 'failure' }
                    'No Auditing' { $audit[$category] = 'none' }
                }
            }
        }
        $data['audit'] = $audit
    }
    catch {
        $data['audit'] = $null
        $errors.Add([ordered]@{ section = 'audit'; message = $_.Exception.Message })
    }

    try {
        $log = Get-WinEvent -ListLog Security -ErrorAction Stop
        $data['securityLogBytes'] = [long]$log.MaximumSizeInBytes
    }
    catch {
        $data['securityLogBytes'] = $null
        $errors.Add([ordered]@{ section = 'securityLog'; message = $_.Exception.Message })
    }

    $data['errors'] = [object[]]$errors.ToArray()
    return $data
}

$dcList = New-Object System.Collections.Generic.List[object]
foreach ($controller in $controllers) {
    $hostName = [string]$controller.HostName
    $dcData = [ordered]@{
        name = $hostName
        operatingSystem = [string]$controller.OperatingSystem
        isReadOnly = [bool]$controller.IsReadOnly
        configuration = $null
    }
    if (-not $SkipRemote) {
        $configuration = Invoke-ReadSection -Area ('domainControllers.' + $hostName) -Action {
            if ($hostName -eq [System.Net.Dns]::GetHostName() -or
                $hostName.Split('.')[0] -eq $env:COMPUTERNAME -or
                ($hostName -eq $env:COMPUTERNAME)) {
                & $hostReader
            }
            else {
                Invoke-Command -ComputerName $hostName -ScriptBlock $hostReader -ErrorAction Stop
            }
        }
        if ($null -ne $configuration) {
            # Convert deserialized data to a plain ordered dictionary.
            $plain = [ordered]@{}
            if ($configuration -is [System.Collections.IDictionary]) {
                foreach ($key in $configuration.Keys) { $plain[$key] = $configuration[$key] }
            }
            else {
                foreach ($property in $configuration.PSObject.Properties) {
                    if ($property.MemberType -eq 'NoteProperty') {
                        $plain[$property.Name] = $property.Value
                    }
                }
            }
            $hostErrors = Get-PropertyValue $configuration 'errors'
            if ($null -eq $hostErrors) { $hostErrors = @() }
            foreach ($entry in $hostErrors) {
                if ($null -ne $entry) {
                    Write-CollectionError -Area ($hostName + '.' + [string](Get-PropertyValue $entry 'section')) -Message ([string](Get-PropertyValue $entry 'message'))
                }
            }
            $plain.Remove('errors')
            $dcData['configuration'] = $plain
        }
    }
    $dcList.Add($dcData)
}
$snapshot['domainControllers'] = [object[]]$dcList.ToArray()

$snapshot['certificateServices'] = Invoke-ReadSection -Area 'certificateServices' -Action {
    $pki = "CN=Public Key Services,CN=Services,$configDn"
    $services = @(Get-ADObject -Server $Server -SearchBase "CN=Enrollment Services,$pki" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties certificateTemplates, dNSHostName, cn -ErrorAction Stop)
    $authorities = New-Object System.Collections.Generic.List[object]
    $published = @{}
    foreach ($service in $services) {
        $caName = [string]$service.Name
        $caHost = [string](Get-PropertyValue $service 'dNSHostName')
        foreach ($templateName in (ConvertTo-TextList (Get-PropertyValue $service 'certificateTemplates'))) {
            $published[$templateName.ToLowerInvariant()] = $true
        }
        $authority = [ordered]@{
            name = $caName
            host = $caHost
            policyReadable = $false
            editFlags = $null
        }
        if (-not $SkipRemote -and $caHost) {
            $caResult = Invoke-ReadSection -Area ('certificateServices.' + $caName) -Action {
                $readCa = {
                    param([string]$CertificateAuthority)
                    $caPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\' + $CertificateAuthority
                    $policyPath = $caPath + '\PolicyModules'
                    if (-not (Test-Path -LiteralPath $caPath)) {
                        throw 'Certificate authority configuration key was not found.'
                    }
                    $active = (Get-Item -LiteralPath $policyPath -ErrorAction Stop).GetValue('Active')
                    if (-not $active) { throw 'Active certificate policy module was not found.' }
                    $modulePath = $policyPath + '\' + $active
                    $moduleKey = Get-Item -LiteralPath $modulePath -ErrorAction Stop
                    $flags = $moduleKey.GetValue('EditFlags', $null)
                    [ordered]@{
                        activePolicy = [string]$active
                        editFlags = if ($null -eq $flags) { 0 } else { [long]$flags }
                    }
                }
                Invoke-Command -ComputerName $caHost -ScriptBlock $readCa -ArgumentList $caName -ErrorAction Stop
            }
            if ($null -ne $caResult) {
                $activePolicy = [string](Get-PropertyValue $caResult 'activePolicy')
                if ($activePolicy -eq 'CertificateAuthority_MicrosoftDefault.Policy') {
                    $authority['policyReadable'] = $true
                    $authority['editFlags'] = ConvertTo-NumberValue (Get-PropertyValue $caResult 'editFlags')
                }
                else {
                    Write-CollectionError -Area ('certificateServices.' + $caName) -Message 'Custom certificate policy module requires manual review.'
                }
            }
        }
        $authorities.Add($authority)
    }

    $templates = New-Object System.Collections.Generic.List[object]
    if ($services.Count -gt 0) {
        $templateObjects = @(Get-ADObject -Server $Server -SearchBase "CN=Certificate Templates,$pki" -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', 'pKIExtendedKeyUsage', 'msPKI-Certificate-Application-Policy')
        foreach ($template in $templateObjects) {
            if (-not $published.ContainsKey(([string]$template.Name).ToLowerInvariant())) { continue }
            $eku = New-Object System.Collections.Generic.List[string]
            foreach ($attribute in @('pKIExtendedKeyUsage', 'msPKI-Certificate-Application-Policy')) {
                foreach ($usage in (ConvertTo-TextList (Get-PropertyValue $template $attribute))) {
                    if (-not $eku.Contains($usage)) { $eku.Add($usage) }
                }
            }
            $templates.Add([ordered]@{
                name = [string]$template.Name
                subjectFlags = [long](ConvertTo-NumberValue (Get-PropertyValue $template 'msPKI-Certificate-Name-Flag'))
                enrollmentFlags = [long](ConvertTo-NumberValue (Get-PropertyValue $template 'msPKI-Enrollment-Flag'))
                requiredSignatures = [long](ConvertTo-NumberValue (Get-PropertyValue $template 'msPKI-RA-Signature'))
                extendedKeyUsage = [string[]]$eku.ToArray()
                acl = Get-DirectoryAcl -DistinguishedName ([string]$template.DistinguishedName)
            })
        }
    }
    [ordered]@{
        authorities = [object[]]$authorities.ToArray()
        templates = [object[]]$templates.ToArray()
    }
}

$snapshot['errors'] = [object[]]$script:CollectionErrors.ToArray()
$json = ConvertTo-Json -InputObject $snapshot -Depth 15

# CreateNew prevents replacing a file created while collection was running.
$stream = [System.IO.File]::Open($outputFile, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
try {
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($json + [Environment]::NewLine)
    $stream.Write($bytes, 0, $bytes.Length)
}
finally {
    $stream.Dispose()
}
Write-Output ("Wrote snapshot to " + $outputFile)
