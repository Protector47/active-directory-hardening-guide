
$global:MockDomainSid = 'S-1-5-21-100-200-300'
function Import-Module { param($Name, $ErrorAction) }
function New-MockObject {
 param([hashtable]$Data)
 [pscustomobject]$Data
}
function Get-ADDomain {
 param($Server)
 [pscustomobject]@{ PDCEmulator='dc01.example.test'; DistinguishedName='DC=example,DC=test'; DomainSID=$global:MockDomainSid; DNSRoot='example.test' }
}
function Get-ADForest { param($Server) [pscustomobject]@{RootDomain='example.test'} }
function Get-ADRootDSE { param($Server) [pscustomobject]@{configurationNamingContext='CN=Configuration,DC=example,DC=test';domainFunctionality=7;forestFunctionality=7} }
function Get-ADDomainController {
 param($Server,$Filter)
 [pscustomobject]@{ComputerObjectDN='CN=DC01,OU=Domain Controllers,DC=example,DC=test';HostName='dc01.example.test';OperatingSystem='Windows Server 2022';IsReadOnly=$false}
}
function Get-ADComputer { param($Server,$Identity) [pscustomobject]@{SID='S-1-5-21-100-200-300-1000'} }


function Get-MockDescriptor {
 $sid = ([pscustomobject]@{Value='S-1-5-18'})
 $rule=[pscustomobject]@{IdentityReference=$sid;AccessControlType='Allow';ActiveDirectoryRights=983551;ObjectType=[guid]::Empty;IsInherited=$false}
 $d=[pscustomobject]@{Rule=$rule;Sid=$sid}
 $d | Add-Member ScriptMethod GetAccessRules {param($a,$b,$c) return $this.Rule}
 $d | Add-Member ScriptMethod GetOwner {param($c) return $this.Sid}
 return $d
}
function Get-ADObject {
 param($Server,$Identity,$Properties,$LDAPFilter,$ResultPageSize,$SearchBase,$SearchScope,$ErrorAction)
 $now=[datetime]::UtcNow.ToFileTimeUtc()
 if ($LDAPFilter -eq '(|(objectClass=user)(objectClass=computer))') {
   [pscustomobject]@{
    DistinguishedName='CN=Administrator,CN=Users,DC=example,DC=test'
    sAMAccountName='Administrator';objectSid='S-1-5-21-100-200-300-500'
    objectClass=@('top','person','organizationalPerson','user')
    userAccountControl=1049088;adminCount=1;pwdLastSet=$now;whenCreated=[datetime]::UtcNow
    lastLogonTimestamp=$now;servicePrincipalName=@();primaryGroupID=513
   }
   [pscustomobject]@{
    DistinguishedName='CN=DC01,OU=Domain Controllers,DC=example,DC=test'
    sAMAccountName='DC01$';objectSid='S-1-5-21-100-200-300-1000'
    objectClass=@('top','person','organizationalPerson','user','computer')
    userAccountControl=532480;adminCount=0;pwdLastSet=$now;whenCreated=[datetime]::UtcNow
    lastLogonTimestamp=$now;servicePrincipalName=@('HOST/dc01');primaryGroupID=516
    'msDS-SupportedEncryptionTypes'=24
   }
   return
 }
 if ($LDAPFilter -like '(memberOf:*') {
   [pscustomobject]@{objectSid='S-1-5-21-100-200-300-500';sAMAccountName='Administrator';ObjectClass='user'}
   return
 }
 if ($LDAPFilter -eq '(objectClass=groupPolicyContainer)') {
   [pscustomobject]@{DistinguishedName='CN={11111111-1111-1111-1111-111111111111},CN=Policies,CN=System,DC=example,DC=test';displayName='Default Domain Policy'}
   return
 }
 if ($LDAPFilter -eq '(objectClass=pKIEnrollmentService)') {
   [pscustomobject]@{Name='Example-CA';certificateTemplates=@('UserAuth');dNSHostName='ca.example.test'}
   return
 }
 if ($LDAPFilter -eq '(objectClass=pKICertificateTemplate)') {
   [pscustomobject]@{Name='UserAuth';DistinguishedName='CN=UserAuth,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test';'msPKI-Certificate-Name-Flag'=0;'msPKI-Enrollment-Flag'=2;'msPKI-RA-Signature'=0;pKIExtendedKeyUsage=@('1.3.6.1.5.5.7.3.2')}
   return
 }
 if ($Identity -eq 'DC=example,DC=test' -or $Identity -eq 'OU=Domain Controllers,DC=example,DC=test') {
   [pscustomobject]@{DistinguishedName=$Identity;'ms-DS-MachineAccountQuota'=0;gPLink='[LDAP://cn={11111111-1111-1111-1111-111111111111},cn=policies,cn=system,DC=example,DC=test;0]';nTSecurityDescriptor=(Get-MockDescriptor)}
   return
 }
 [pscustomobject]@{DistinguishedName=$Identity;nTSecurityDescriptor=(Get-MockDescriptor)}
}
function Get-ADGroup {
 param($Server,$Identity,$Properties,$LDAPFilter)
 [pscustomobject]@{DistinguishedName="CN=$Identity,CN=Users,DC=example,DC=test";objectSid=$Identity}
}
function Get-MockPolicy {
 [pscustomobject]@{Name='Admins';Precedence=10;AppliesTo=@('CN=Admins,DC=example,DC=test');MinPasswordLength=16;PasswordHistoryCount=24;ComplexityEnabled=$true;ReversibleEncryptionEnabled=$false;LockoutThreshold=5;LockoutDuration=[timespan]::FromMinutes(15);LockoutObservationWindow=[timespan]::FromMinutes(15)}
}
function Get-ADDefaultDomainPasswordPolicy {param($Server) Get-MockPolicy}
function Get-ADFineGrainedPasswordPolicy {param($Server,$Filter,$Properties) Get-MockPolicy}
function Get-ADUserResultantPasswordPolicy {param($Server,$Identity) Get-MockPolicy}
function Get-ADTrust {param($Server,$Filter,$Properties)}
function Get-ADOptionalFeature {param($Server,$Identity) [pscustomobject]@{EnabledScopes=@('CN=Partitions,CN=Configuration,DC=example,DC=test')}}
function Get-ADReplicationFailure {param($Server,$Target)}

function Invoke-Command {
 [CmdletBinding()]
 param($ComputerName,$ScriptBlock,$ArgumentList)
 if ($ComputerName -eq 'ca.example.test') {
   return [pscustomobject]@{activePolicy='CertificateAuthority_MicrosoftDefault.Policy';editFlags=0}
 }
 & {
  function Test-Path { param($LiteralPath) return $true }
  function Get-Item {
   param($LiteralPath,$ErrorAction)
   $o=[pscustomobject]@{}
   $o | Add-Member ScriptMethod GetValue {param($n,$d) if ($n -eq 'SupportedEncTypes') {return 24}; return $d}
   return $o
  }
  function Get-CimInstance {
   param($ClassName,$Filter,$ErrorAction)
   if ($ClassName -eq 'Win32_Service') { [pscustomobject]@{State='Stopped';StartMode='Disabled'} }
   if ($ClassName -eq 'Win32_ServerFeature') { [pscustomobject]@{Name='DNS Server'} }
   if ($ClassName -eq 'Win32_NetworkAdapterConfiguration') { [pscustomobject]@{TcpipNetbiosOptions=2} }
  }
  function Get-SmbServerConfiguration {param($ErrorAction) [pscustomobject]@{RequireSecuritySignature=$true;EnableSMB1Protocol=$false}}
  function Get-SmbClientConfiguration {param($ErrorAction) [pscustomobject]@{RequireSecuritySignature=$true}}
  function Get-HotFix {param($ErrorAction) [pscustomobject]@{InstalledOn=[datetime]::UtcNow}}
  function Get-NetFirewallProfile {param($PolicyStore,$ErrorAction) foreach($n in @('Domain','Private','Public')){[pscustomobject]@{Name=$n;Enabled='True'}}}
  function Get-WinEvent {param($ListLog,$ErrorAction) [pscustomobject]@{MaximumSizeInBytes=268435456}}
  & $ScriptBlock
 } | ConvertTo-Json -Depth 15 | ConvertFrom-Json
}
