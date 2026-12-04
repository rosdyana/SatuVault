#Requires -RunAsAdministrator

<#
.SYNOPSIS
Idempotently installs or repairs Devolutions Gateway for SatuVault's browser RDP on the IIS host.

.DESCRIPTION
Run it on the same server as the SatuVault IIS application (the gateway must be on this host, because it only
listens on loopback). The script:

  1. checks the prerequisites: Windows, the IIS site and application (the app folder comes from the IIS
     application's physical path), SatuVault.exe, appsettings.Production.json and KeyDirectory, the IIS WebSocket
     feature, and that -Port is free or used only by the gateway service
  2. installs the Devolutions Gateway service from -MsiPath, only when the service is missing
  3. creates the provisioner key pair with "SatuVault.exe gateway-keygen", only when it is missing or -ForceKey is given
  4. copies the public key to %ProgramData%\Devolutions\Gateway and writes gateway.json (other keys are kept)
  5. sets the service to Automatic, restarts it, and checks http://127.0.0.1:<Port>/jet/health
  6. sets SatuVault:Gateway in appsettings.Production.json and recycles the application pool
  7. prints a summary and the manual steps that remain

The gateway listens on http://127.0.0.1:<Port> only. It needs no TLS certificate and no firewall rule.
The script never downloads anything. Get the x64 MSI from
https://github.com/Devolutions/devolutions-gateway/releases and pass it with -MsiPath.

An existing provisioner key is never replaced unless -ForceKey is given. A config file is backed up
(.bak-<timestamp>) before it is changed. Re-running the script is safe.

Run it as Administrator on the IIS server, in Windows PowerShell 5.1 (powershell.exe). The WebAdministration
module is needed for the IIS steps and is only supported from 5.1.

Use the same -Identity and -Credential that were used for Install-SatuVault.ps1. The provisioner key is protected
for that identity (DPAPI machine scope for built-in identities, DPAPI user scope for Custom).

.PARAMETER SiteName
Name of the existing IIS site that hosts SatuVault, for example "Default Web Site".

.PARAMETER AppPath
IIS application alias under the site. Default "/satuvault". The application's physical path is the app folder.

.PARAMETER PoolName
Application pool name. Default "SatuVault".

.PARAMETER Identity
ApplicationPoolIdentity (default), NetworkService, or Custom. It must match the identity SatuVault was installed
with. Custom requires -Credential.

.PARAMETER Credential
Domain service account for -Identity Custom. The provisioner key is created as this account (DPAPI user scope).

.PARAMETER MsiPath
Path to the Devolutions Gateway x64 MSI. Needed only when the gateway service is not installed yet.

.PARAMETER Port
Loopback port of the gateway listener. Default 7171. The gateway is never bound to a network interface.

.PARAMETER ForceKey
Replace the provisioner key pair with "gateway-keygen --force". Use it to rotate the key. The gateway and
SatuVault both get the new key, and the app pool is recycled (unless -SkipAppConfig is given).

.PARAMETER SkipAppConfig
Do not edit appsettings.Production.json and do not recycle the app pool. If -ForceKey is also given, recycle
the app pool yourself, or SatuVault keeps signing with the old key.

.EXAMPLE
.\Install-Gateway.ps1 -SiteName "Default Web Site" -MsiPath C:\Temp\DevolutionsGateway-x86_64-2026.3.x.msi

.EXAMPLE
$cred = Get-Credential CORP\svc-satuvault
.\Install-Gateway.ps1 -SiteName "Default Web Site" -Identity Custom -Credential $cred -MsiPath C:\Temp\DevolutionsGateway-x86_64-2026.3.x.msi

.EXAMPLE
.\Install-Gateway.ps1 -SiteName "Default Web Site" -ForceKey
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SiteName,

    [string]$AppPath = '/satuvault',

    [string]$PoolName = 'SatuVault',

    [ValidateSet('ApplicationPoolIdentity', 'NetworkService', 'Custom')]
    [string]$Identity = 'ApplicationPoolIdentity',

    [System.Management.Automation.PSCredential]$Credential,

    [string]$MsiPath,

    [ValidateRange(1, 65535)]
    [int]$Port = 7171,

    [switch]$ForceKey,

    [switch]$SkipAppConfig
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:GatewayServiceName = 'DevolutionsGateway'
$script:GatewayConfigDir = Join-Path $env:ProgramData 'Devolutions\Gateway'
$script:GatewayConfigPath = Join-Path $script:GatewayConfigDir 'gateway.json'
$script:GatewayPubKeyCopy = Join-Path $script:GatewayConfigDir 'gateway-provisioner.pub.pem'
$script:Stamp = Get-Date -Format 'yyyyMMddHHmmss'
$script:AppDirFull = $null
$script:ExePath = $null
$script:SettingsPath = $null
$script:KeyDirectory = $null
$script:RebootNeeded = $false
$script:Changes = @()

# ----------------------------------------------------------------------------
# Output helpers
# ----------------------------------------------------------------------------

function Write-Step {
    param([string]$Title)
    Write-Host ''
    Write-Host "== $Title ==" -ForegroundColor Cyan
}

function Write-Status {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('ok', 'skip', 'warn', 'FAIL')][string]$Tag,
        [Parameter(Mandatory = $true)][string]$Message
    )
    $color = @{ ok = 'Green'; skip = 'Gray'; warn = 'Yellow'; FAIL = 'Red' }[$Tag]
    Write-Host ("[{0}] {1}" -f $Tag, $Message) -ForegroundColor $color
}

function Stop-Install {
    param([string]$Message, [string]$Fix)
    $text = "$Message. Fix: $Fix"
    Write-Status -Tag 'FAIL' -Message $text
    throw $text
}

function Add-Change {
    param([string]$Text)
    $script:Changes += $Text
}

# ----------------------------------------------------------------------------
# Generic helpers
# ----------------------------------------------------------------------------

function Resolve-KeyDirectory {
    # Mirrors Program.cs: Path.GetFullPath(KeyDirectory, ContentRootPath)
    param([string]$Value, [string]$BaseDir)
    if ([System.IO.Path]::IsPathRooted($Value)) { return [System.IO.Path]::GetFullPath($Value) }
    return [System.IO.Path]::GetFullPath((Join-Path $BaseDir $Value))
}

function Test-IsInside {
    param([string]$Child, [string]$Parent)
    $c = $Child.TrimEnd('\') + '\'
    $p = $Parent.TrimEnd('\') + '\'
    return $c.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-SettingValue {
    # Walks a dotted path through ConvertFrom-Json output. Returns $null when missing.
    param($Root, [string]$Path)
    $node = $Root
    foreach ($part in $Path.Split('.')) {
        if ($null -eq $node) { return $null }
        $prop = $node.PSObject.Properties[$part]
        if ($null -eq $prop) { return $null }
        $node = $prop.Value
    }
    return $node
}

function Get-IisValue {
    param([string]$Path, [string]$Name)
    $raw = Get-ItemProperty -Path $Path -Name $Name
    if ($null -ne $raw.PSObject.Properties[$Name]) { return $raw.PSObject.Properties[$Name].Value }
    if ($null -ne $raw.PSObject.Properties['Value']) { return $raw.PSObject.Properties['Value'].Value }
    return $raw
}

function Invoke-Icacls {
    param([string[]]$Arguments)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & icacls.exe @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($code -ne 0) {
        Stop-Install -Message "icacls failed on $($Arguments[0]) (exit $code): $($out -join ' ')" -Fix 'run as Administrator and check that the file exists'
    }
}

function Get-AccountName {
    # SIDs are used for the built-in accounts so the script works on localized Windows.
    switch ($Identity) {
        'ApplicationPoolIdentity' { return "IIS AppPool\$PoolName" }
        'NetworkService' { return '*S-1-5-20' }
        'Custom' { return $Credential.UserName }
    }
}

function Read-JsonFile {
    # Returns a hashtable: Exists (bool), Raw (text, '' when missing), Object (parsed, $null when missing or empty).
    # A file that is not valid JSON stops the script, so it is never overwritten by accident.
    param([string]$Path, [string]$Label)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return @{ Exists = $false; Raw = ''; Object = $null }
    }
    $raw = [System.IO.File]::ReadAllText($Path)
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return @{ Exists = $true; Raw = $raw; Object = $null }
    }
    $obj = $null
    try {
        $obj = ConvertFrom-Json -InputObject $raw
    } catch {
        Stop-Install -Message "$Label is not valid JSON ($Path)" -Fix "fix the JSON or move the file aside, then run again (the script does not overwrite a file it cannot read)"
    }
    return @{ Exists = $true; Raw = $raw; Object = $obj }
}

function Set-JsonProperty {
    param($Object, [string]$Name, $Value)
    if ($null -ne $Object.PSObject.Properties[$Name]) {
        $Object.PSObject.Properties[$Name].Value = $Value
    } else {
        Add-Member -InputObject $Object -NotePropertyName $Name -NotePropertyValue $Value
    }
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-GatewayService {
    # Matches the service by its name, or by its display name if the name differs.
    return (Get-Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $script:GatewayServiceName -or $_.DisplayName -like 'Devolutions Gateway*' } |
        Select-Object -First 1)
}

function Get-GatewayCim {
    param([string]$ServiceName)
    return (Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue)
}

function Get-GatewayProcessId {
    param([string]$ServiceName)
    $cim = Get-GatewayCim -ServiceName $ServiceName
    if ($null -eq $cim) { return 0 }
    return [int]$cim.ProcessId
}

function Get-GatewayVersion {
    param([string]$ServiceName)
    try {
        $cim = Get-GatewayCim -ServiceName $ServiceName
        if ($null -eq $cim) { return $null }
        $path = [string]$cim.PathName
        $exe = $null
        if ($path -match '^\s*"([^"]+)"') {
            $exe = $Matches[1]
        } elseif ($path -match '^\s*(\S+)') {
            $exe = $Matches[1]
        }
        if ($null -eq $exe -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { return $null }
        return (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
    } catch {
        return $null
    }
}

function Get-GatewayLogHint {
    # Points at the newest gateway log, if there is one, for use in Fix texts.
    $newest = Get-ChildItem -LiteralPath $script:GatewayConfigDir -Filter '*.log' -Recurse -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($null -eq $newest) { return "the gateway logs under $script:GatewayConfigDir (no *.log file found there yet)" }
    return "the newest gateway log $($newest.FullName)"
}

# ----------------------------------------------------------------------------
# Step 1: prerequisites
# ----------------------------------------------------------------------------

function Test-Prerequisite {
    if ([System.Environment]::OSVersion.Platform -ne 'Win32NT') {
        Stop-Install -Message 'this script runs on Windows only' -Fix 'run it on the IIS server in Windows PowerShell 5.1 (powershell.exe)'
    }
    Write-Status -Tag 'ok' -Message 'running on Windows'

    if (Get-Module -Name WebAdministration) {
        Write-Status -Tag 'skip' -Message 'WebAdministration already loaded'
    } else {
        try {
            Import-Module WebAdministration
        } catch {
            Stop-Install -Message 'WebAdministration module could not be loaded' -Fix 'run this script in Windows PowerShell 5.1 (powershell.exe) on the IIS server, with IIS management tools installed'
        }
        Write-Status -Tag 'ok' -Message 'WebAdministration module loaded'
    }

    if (-not (Test-Path -Path "IIS:\Sites\$SiteName")) {
        Stop-Install -Message "IIS site '$SiteName' not found" -Fix 'use the exact site name (Get-Website lists them)'
    }
    Write-Status -Tag 'ok' -Message "IIS site '$SiteName' found"

    $app = $null
    foreach ($candidate in @(Get-WebApplication -Site $SiteName)) {
        if ($candidate.path -eq $AppPath) { $app = $candidate }
    }
    if ($null -eq $app) {
        Stop-Install -Message "no application $AppPath under site '$SiteName'" -Fix 'run deploy\Install-SatuVault.ps1 first with the same -SiteName, or check -AppPath'
    }
    $script:AppDirFull = [System.IO.Path]::GetFullPath([System.Environment]::ExpandEnvironmentVariables([string]$app.PhysicalPath)).TrimEnd('\')
    Write-Status -Tag 'ok' -Message "application $AppPath uses $script:AppDirFull"

    if (-not (Test-Path -Path "IIS:\AppPools\$PoolName")) {
        Stop-Install -Message "application pool $PoolName not found" -Fix 'run deploy\Install-SatuVault.ps1 first, or pass the pool name with -PoolName'
    }
    Write-Status -Tag 'ok' -Message "application pool $PoolName found"

    $want = switch ($Identity) {
        'ApplicationPoolIdentity' { 'ApplicationPoolIdentity' }
        'NetworkService' { 'NetworkService' }
        'Custom' { 'SpecificUser' }
    }
    $have = [string](Get-IisValue -Path "IIS:\AppPools\$PoolName" -Name 'processModel.identityType')
    if ($have -eq $want) {
        Write-Status -Tag 'ok' -Message "pool identity matches -Identity $Identity"
    } else {
        Write-Status -Tag 'warn' -Message "pool $PoolName identity is '$have' but -Identity $Identity was given. The provisioner key is protected for -Identity, so check this matches the install (SatuVault cannot read a key made for another identity)"
    }

    $script:ExePath = Join-Path $script:AppDirFull 'SatuVault.exe'
    if (-not (Test-Path -LiteralPath $script:ExePath -PathType Leaf)) {
        Stop-Install -Message "SatuVault.exe not found in $script:AppDirFull" -Fix 'publish the app to that folder, or run deploy\Install-SatuVault.ps1 first'
    }
    Write-Status -Tag 'ok' -Message 'SatuVault.exe found'

    $script:SettingsPath = Join-Path $script:AppDirFull 'appsettings.Production.json'
    $settingsFile = Read-JsonFile -Path $script:SettingsPath -Label 'appsettings.Production.json'
    if (-not $settingsFile.Exists -or $null -eq $settingsFile.Object) {
        Stop-Install -Message 'appsettings.Production.json is missing or empty' -Fix 'create it as described in docs/DEPLOY-IIS.md section 2'
    }
    $keyDirRaw = [string](Get-SettingValue -Root $settingsFile.Object -Path 'SatuVault.KeyDirectory')
    if ([string]::IsNullOrWhiteSpace($keyDirRaw)) {
        Stop-Install -Message 'SatuVault:KeyDirectory is not set in appsettings.Production.json' -Fix 'set it (docs/DEPLOY-IIS.md section 2), then run Install-SatuVault.ps1'
    }
    $script:KeyDirectory = Resolve-KeyDirectory -Value $keyDirRaw -BaseDir $script:AppDirFull
    if (Test-IsInside -Child $script:KeyDirectory -Parent $script:AppDirFull) {
        Stop-Install -Message "KeyDirectory resolves inside the app folder ($script:KeyDirectory)" -Fix 'set SatuVault:KeyDirectory to a folder outside the site, e.g. D:\apps\satuvault-keys'
    }
    if (-not (Test-Path -LiteralPath $script:KeyDirectory -PathType Container)) {
        Stop-Install -Message "KeyDirectory $script:KeyDirectory does not exist" -Fix 'run deploy\Install-SatuVault.ps1 first (it creates the folder and sets its ACLs)'
    }
    Write-Status -Tag 'ok' -Message "KeyDirectory is $script:KeyDirectory (values from appsettings not shown)"

    # Browser RDP needs the IIS WebSocket Protocol to relay /ws/rdp. The script doesn't install features, so only report it.
    $webSockets = $null
    try {
        if (Get-Command -Name Get-WindowsFeature -ErrorAction SilentlyContinue) {
            $webSockets = [bool](Get-WindowsFeature -Name Web-WebSockets -ErrorAction Stop).Installed
        } elseif (Get-Command -Name Get-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
            $webSockets = (Get-WindowsOptionalFeature -Online -FeatureName IIS-WebSockets -ErrorAction Stop).State -eq 'Enabled'
        }
    } catch {
        $webSockets = $null
    }
    if ($webSockets -eq $true) {
        Write-Status -Tag 'ok' -Message 'IIS WebSocket Protocol installed (browser RDP and SSH)'
    } elseif ($webSockets -eq $false) {
        Write-Status -Tag 'warn' -Message 'IIS WebSocket Protocol is not installed: browser RDP will not work. Fix: Server: Install-WindowsFeature Web-WebSockets; client OS: Enable-WindowsOptionalFeature -Online -FeatureName IIS-WebSockets -All; then iisreset'
    } else {
        Write-Status -Tag 'warn' -Message 'could not check the IIS WebSocket Protocol feature; browser RDP needs Web-WebSockets (IIS-WebSockets on client Windows)'
    }
}

function Test-GatewayPort {
    $svc = Get-GatewayService
    $gatewayPid = 0
    if ($null -ne $svc) { $gatewayPid = Get-GatewayProcessId -ServiceName $svc.Name }

    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
    $foreign = @($listeners | Where-Object { [int]$_.OwningProcess -ne $gatewayPid })
    if ($foreign.Count -gt 0) {
        $owner = [int]$foreign[0].OwningProcess
        $ownerName = 'unknown process'
        $proc = Get-Process -Id $owner -ErrorAction SilentlyContinue
        if ($null -ne $proc) { $ownerName = $proc.ProcessName }
        Stop-Install -Message "port $Port is already in use by $ownerName (PID $owner)" -Fix 'stop that process, or choose another port with -Port'
    }
    if ($listeners.Count -gt 0) {
        Write-Status -Tag 'skip' -Message "port $Port is in use by the gateway service itself"
    } else {
        Write-Status -Tag 'ok' -Message "port $Port is free"
    }
}

# ----------------------------------------------------------------------------
# Step 2: gateway service
# ----------------------------------------------------------------------------

function Install-GatewayService {
    $svc = Get-GatewayService
    if ($null -ne $svc) {
        $version = Get-GatewayVersion -ServiceName $svc.Name
        $versionText = ''
        if ($null -ne $version) { $versionText = " (version $version)" }
        Write-Status -Tag 'skip' -Message "service '$($svc.Name)' is installed$versionText"
        if (-not [string]::IsNullOrEmpty($MsiPath)) {
            Write-Status -Tag 'warn' -Message '-MsiPath ignored: the gateway service is already installed'
        }
        return
    }

    if ([string]::IsNullOrEmpty($MsiPath)) {
        Stop-Install -Message 'the Devolutions Gateway service is not installed and -MsiPath was not given' -Fix 'download the x64 MSI from https://github.com/Devolutions/devolutions-gateway/releases and run again with -MsiPath <path-to-the-msi>'
    }
    if (-not (Test-Path -LiteralPath $MsiPath -PathType Leaf)) {
        Stop-Install -Message "MSI not found: $MsiPath" -Fix 'check the path and run again'
    }
    if ([System.IO.Path]::GetExtension($MsiPath) -ne '.msi') {
        Stop-Install -Message '-MsiPath is not a .msi file' -Fix 'pass the x64 .msi from https://github.com/Devolutions/devolutions-gateway/releases'
    }
    $msi = [System.IO.Path]::GetFullPath($MsiPath)
    $log = Join-Path $env:TEMP "DevolutionsGateway-install-$script:Stamp.log"

    Write-Status -Tag 'ok' -Message "installing from $msi (silent; log: $log)"
    $msiArgs = '/i "{0}" /qn /norestart /l*v "{1}"' -f $msi, $log
    $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru
    $code = $proc.ExitCode
    if ($code -eq 3010) {
        $script:RebootNeeded = $true
        Write-Status -Tag 'warn' -Message 'msiexec reports that a reboot is required (3010). Reboot the server soon.'
    } elseif ($code -ne 0) {
        Stop-Install -Message "msiexec failed (exit $code)" -Fix "read the MSI log $log (search for 'Return value 3')"
    }

    $svc = Get-GatewayService
    if ($null -eq $svc) {
        Stop-Install -Message "the service is still missing after the MSI install (msiexec exit $code)" -Fix "read the MSI log $log"
    }
    Write-Status -Tag 'ok' -Message "installed service '$($svc.Name)'"
    Add-Change "installed the Devolutions Gateway service from $msi"
}

# ----------------------------------------------------------------------------
# Step 3: provisioner key
# ----------------------------------------------------------------------------

function Invoke-GatewayKey {
    $keyPath = Join-Path $script:KeyDirectory 'gateway-provisioner.key'
    $pubPath = Join-Path $script:KeyDirectory 'gateway-provisioner.pub.pem'
    $hasKey = Test-Path -LiteralPath $keyPath -PathType Leaf
    $hasPub = Test-Path -LiteralPath $pubPath -PathType Leaf

    if ($hasKey -and $hasPub -and -not $ForceKey) {
        Write-Status -Tag 'skip' -Message 'provisioner key pair exists and is kept (use -ForceKey to replace it)'
        return
    }
    if (($hasKey -xor $hasPub) -and -not $ForceKey) {
        Stop-Install -Message 'only one half of the provisioner key pair exists' -Fix 'restore the missing file from a backup, or run again with -ForceKey (this replaces both files; the gateway and SatuVault are both updated)'
    }
    if ($ForceKey -and ($hasKey -or $hasPub)) {
        Write-Status -Tag 'warn' -Message 'replacing the provisioner key pair (-ForceKey). Connections signed with the old key stop working once the gateway and the app pool are updated.'
    }

    $forceArg = ''
    if ($ForceKey) { $forceArg = ' --force' }

    # With -ForceKey the old public key is still on disk, so the Custom path (which cannot report the exit code)
    # is checked by comparing hashes: the file must exist and must have changed.
    $oldPubHash = $null
    if ($hasPub) { $oldPubHash = (Get-FileHash -LiteralPath $pubPath -Algorithm SHA256).Hash }

    if ($Identity -eq 'Custom') {
        # Run as the service account so the DPAPI user-scope key binds to it. Environment variables are not
        # passed through Start-Process -Credential, so set ASPNETCORE_ENVIRONMENT inside cmd.
        $cmdLine = '/k "cd /d "{0}" && set "ASPNETCORE_ENVIRONMENT=Production" && "{1}" gateway-keygen --protection dpapi-user{2} & echo. & echo Close this window when the key is created. & pause"' -f $script:AppDirFull, $script:ExePath, $forceArg
        Write-Status -Tag 'warn' -Message "a console window opens as $($Credential.UserName): the key is created there. Close that window when it finishes."
        Start-Process -FilePath 'cmd.exe' -ArgumentList $cmdLine -Credential $Credential -WorkingDirectory $script:AppDirFull -Wait
    } else {
        $keygenArgs = @('gateway-keygen', '--protection', 'dpapi-machine')
        if ($ForceKey) { $keygenArgs += '--force' }
        $previousEnv = $env:ASPNETCORE_ENVIRONMENT
        $env:ASPNETCORE_ENVIRONMENT = 'Production'
        $code = 0
        try {
            Push-Location $script:AppDirFull
            try {
                & $script:ExePath @keygenArgs
                $code = $LASTEXITCODE
            } finally {
                Pop-Location
            }
        } finally {
            $env:ASPNETCORE_ENVIRONMENT = $previousEnv
        }
        if ($code -ne 0) {
            Stop-Install -Message "SatuVault.exe gateway-keygen failed (exit $code)" -Fix 'read the message above; the key pair was not created'
        }
    }

    if (-not (Test-Path -LiteralPath $pubPath -PathType Leaf)) {
        Stop-Install -Message "gateway-provisioner.pub.pem was not created in $script:KeyDirectory" -Fix 'check the output above and the KeyDirectory ACLs (set by Install-SatuVault.ps1)'
    }
    if ($ForceKey -and $null -ne $oldPubHash) {
        $newPubHash = (Get-FileHash -LiteralPath $pubPath -Algorithm SHA256).Hash
        if ($newPubHash -eq $oldPubHash) {
            Stop-Install -Message 'gateway-provisioner.pub.pem was not replaced by -ForceKey (it is still the old key)' -Fix 'read the console window output (Custom identity) or the message above; make sure the key was not left unchanged, then run again with -ForceKey'
        }
    }
    Write-Status -Tag 'ok' -Message "provisioner key pair created with $(if ($Identity -eq 'Custom') { 'dpapi-user (service account)' } else { 'dpapi-machine' }) protection (private key not shown)"
    Add-Change 'created the gateway provisioner key pair'
}

# ----------------------------------------------------------------------------
# Step 4: gateway config
# ----------------------------------------------------------------------------

function Write-GatewayConfig {
    if (-not (Test-Path -LiteralPath $script:GatewayConfigDir -PathType Container)) {
        New-Item -ItemType Directory -Path $script:GatewayConfigDir | Out-Null
        Write-Status -Tag 'ok' -Message "created $script:GatewayConfigDir"
    }

    # Public key copy. Overwritten only when the content differs.
    $pubSrc = Join-Path $script:KeyDirectory 'gateway-provisioner.pub.pem'
    $srcHash = (Get-FileHash -LiteralPath $pubSrc -Algorithm SHA256).Hash
    $dstHash = $null
    if (Test-Path -LiteralPath $script:GatewayPubKeyCopy -PathType Leaf) {
        $dstHash = (Get-FileHash -LiteralPath $script:GatewayPubKeyCopy -Algorithm SHA256).Hash
    }
    if ($srcHash -eq $dstHash) {
        Write-Status -Tag 'skip' -Message 'gateway-provisioner.pub.pem in the gateway folder is current'
    } else {
        Copy-Item -LiteralPath $pubSrc -Destination $script:GatewayPubKeyCopy -Force
        Write-Status -Tag 'ok' -Message "copied the public key to $script:GatewayPubKeyCopy"
        Add-Change 'copied the public key to the gateway folder'
    }

    $existing = Read-JsonFile -Path $script:GatewayConfigPath -Label 'gateway.json'
    $doc = $existing.Object
    if ($null -eq $doc) { $doc = [pscustomobject]@{} }

    # Snapshot the current content before anything is changed, so the comparison below is valid.
    $beforeText = ''
    if ($null -ne $existing.Object) { $beforeText = ConvertTo-Json -InputObject $existing.Object -Depth 20 }

    $pubForward = $script:GatewayPubKeyCopy.Replace('\', '/')
    $listeners = @([pscustomobject]@{
        InternalUrl = "http://127.0.0.1:$Port"
        ExternalUrl = "http://127.0.0.1:$Port"
    })

    $listenersChanged = $false
    $newListenersJson = ConvertTo-Json -InputObject $listeners -Depth 10
    if ($null -ne $doc.PSObject.Properties['Listeners']) {
        $oldListenersJson = ConvertTo-Json -InputObject @($doc.PSObject.Properties['Listeners'].Value) -Depth 10
        if ($oldListenersJson -ne $newListenersJson) { $listenersChanged = $true }
    } else {
        $listenersChanged = $true
    }

    Set-JsonProperty -Object $doc -Name 'ProvisionerPublicKeyFile' -Value $pubForward
    Set-JsonProperty -Object $doc -Name 'Listeners' -Value $listeners

    # A standalone web app is not used by SatuVault. Disable it when it is present.
    if ($null -ne $doc.PSObject.Properties['WebApp']) {
        $webApp = $doc.PSObject.Properties['WebApp'].Value
        if ($webApp -is [System.Management.Automation.PSCustomObject]) {
            Set-JsonProperty -Object $webApp -Name 'Enabled' -Value $false
        }
    }

    $afterText = ConvertTo-Json -InputObject $doc -Depth 20
    if ($existing.Exists -and $beforeText -eq $afterText) {
        Write-Status -Tag 'skip' -Message 'gateway.json already has the wanted settings'
        return
    }

    if ($listenersChanged -and $existing.Exists -and -not [string]::IsNullOrWhiteSpace($existing.Raw)) {
        Write-Status -Tag 'warn' -Message "the existing Listeners in gateway.json are replaced with the loopback listener (http://127.0.0.1:$Port). The installer defaults (for example 0.0.0.0:7171 and TCP 8181) are removed."
    }
    if ($existing.Exists -and -not [string]::IsNullOrWhiteSpace($existing.Raw)) {
        $bak = "$($script:GatewayConfigPath).bak-$script:Stamp"
        Copy-Item -LiteralPath $script:GatewayConfigPath -Destination $bak
        Write-Status -Tag 'ok' -Message "backed up the previous gateway.json to $bak"
    }

    Write-Utf8NoBom -Path $script:GatewayConfigPath -Text ($afterText + [System.Environment]::NewLine)
    Write-Status -Tag 'ok' -Message "wrote $script:GatewayConfigPath (UTF-8, no BOM; other keys kept)"
    Add-Change 'wrote gateway.json (loopback listener, provisioner public key)'
}

# ----------------------------------------------------------------------------
# Step 5: restart and health check
# ----------------------------------------------------------------------------

function Restart-GatewayService {
    $svc = Get-GatewayService
    if ($null -eq $svc) {
        Stop-Install -Message 'the gateway service was not found' -Fix 'run the script again from step 2 with -MsiPath'
    }
    $name = $svc.Name

    Set-Service -Name $name -StartupType Automatic
    Write-Status -Tag 'ok' -Message "service '$name' startup type is Automatic"

    try {
        Restart-Service -Name $name -Force -ErrorAction Stop
        Write-Status -Tag 'ok' -Message "restarted service '$name'"
    } catch {
        Stop-Install -Message "could not restart service '$name': $($_.Exception.Message)" -Fix "check the Application event log and $(Get-GatewayLogHint)"
    }
    Add-Change "restarted service '$name'"

    $deadline = (Get-Date).AddSeconds(30)
    $running = $false
    while ((Get-Date) -lt $deadline) {
        if ((Get-Service -Name $name).Status -eq 'Running') { $running = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $running) {
        Stop-Install -Message "service '$name' is not Running after 30 seconds" -Fix "check $(Get-GatewayLogHint)"
    }
    Write-Status -Tag 'ok' -Message "service '$name' is Running"

    $healthUrl = "http://127.0.0.1:$Port/jet/health"
    $healthy = $false
    $lastError = 'no response'
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        try {
            $resp = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 5
            if ([int]$resp.StatusCode -eq 200) { $healthy = $true; break }
            $lastError = "HTTP $([int]$resp.StatusCode)"
        } catch {
            $lastError = $_.Exception.Message
        }
        Start-Sleep -Seconds 2
    }
    if (-not $healthy) {
        Stop-Install -Message "$healthUrl did not return 200 within 30 seconds (last: $lastError)" -Fix "check gateway.json (Listeners, ProvisionerPublicKeyFile) and $(Get-GatewayLogHint)"
    }
    Write-Status -Tag 'ok' -Message "$healthUrl returned 200"

    $exposed = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::' })
    if ($exposed.Count -gt 0) {
        Write-Status -Tag 'warn' -Message "something listens on $($exposed[0].LocalAddress):$Port, beyond loopback. The gateway must only listen on 127.0.0.1. Fix: check the Listeners in $script:GatewayConfigPath and restart the service."
    } else {
        Write-Status -Tag 'ok' -Message "nothing listens on 0.0.0.0 or [::] port $Port (loopback only)"
    }
}

# ----------------------------------------------------------------------------
# Step 6: SatuVault config and app pool
# ----------------------------------------------------------------------------

function Restart-AppPoolSafe {
    $state = (Get-WebAppPoolState -Name $PoolName).Value
    if ($state -eq 'Started') {
        Restart-WebAppPool -Name $PoolName
        Write-Status -Tag 'ok' -Message "recycled application pool $PoolName"
    } else {
        Start-WebAppPool -Name $PoolName
        Write-Status -Tag 'ok' -Message "started application pool $PoolName (was $state)"
    }
}

function Set-SatuVaultGatewayConfig {
    $existing = Read-JsonFile -Path $script:SettingsPath -Label 'appsettings.Production.json'
    if ($null -eq $existing.Object) {
        Stop-Install -Message 'appsettings.Production.json is empty' -Fix 'restore it (docs/DEPLOY-IIS.md section 2)'
    }
    $doc = $existing.Object

    # Snapshot before changing anything. Values are never printed.
    $beforeText = ConvertTo-Json -InputObject $doc -Depth 20

    $satu = $null
    if ($null -ne $doc.PSObject.Properties['SatuVault']) { $satu = $doc.PSObject.Properties['SatuVault'].Value }
    if ($satu -isnot [System.Management.Automation.PSCustomObject]) {
        $satu = [pscustomobject]@{}
        Set-JsonProperty -Object $doc -Name 'SatuVault' -Value $satu
    }

    $gw = $null
    if ($null -ne $satu.PSObject.Properties['Gateway']) { $gw = $satu.PSObject.Properties['Gateway'].Value }
    if ($gw -isnot [System.Management.Automation.PSCustomObject]) {
        $gw = [pscustomobject]@{}
        Set-JsonProperty -Object $satu -Name 'Gateway' -Value $gw
    }

    Set-JsonProperty -Object $gw -Name 'Enabled' -Value $true
    Set-JsonProperty -Object $gw -Name 'InternalUrl' -Value "http://127.0.0.1:$Port"
    if ($null -ne $gw.PSObject.Properties['PublicUrl']) {
        $gw.PSObject.Properties.Remove('PublicUrl')
        Write-Status -Tag 'ok' -Message 'removed the stale SatuVault:Gateway:PublicUrl setting'
    }

    $afterText = ConvertTo-Json -InputObject $doc -Depth 20
    if ($beforeText -eq $afterText) {
        Write-Status -Tag 'skip' -Message 'appsettings.Production.json already has SatuVault:Gateway (values not shown)'
        return
    }

    $acct = Get-AccountName
    $bak = "$($script:SettingsPath).bak-$script:Stamp"
    Copy-Item -LiteralPath $script:SettingsPath -Destination $bak
    # The copy would inherit the app folder's ACL, which can be wider than the original. Apply the same grants
    # that Install-SatuVault.ps1 sets on appsettings.Production.json.
    Invoke-Icacls -Arguments @($bak, '/inheritance:r', '/grant:r', "${acct}:R", '*S-1-5-32-544:F', '*S-1-5-18:F')
    Write-Status -Tag 'ok' -Message "backed up appsettings.Production.json to $bak (ACL restricted; it holds secrets)"

    # Write in place so the file object and its ACL stay the same.
    Write-Utf8NoBom -Path $script:SettingsPath -Text ($afterText + [System.Environment]::NewLine)
    Write-Status -Tag 'ok' -Message 'updated SatuVault:Gateway in appsettings.Production.json (Enabled true, InternalUrl loopback; values not shown)'
    Add-Change 'set SatuVault:Gateway in appsettings.Production.json'
}

# ----------------------------------------------------------------------------
# Step 7: summary
# ----------------------------------------------------------------------------

function Write-Summary {
    Write-Host ''
    if ($script:Changes.Count -eq 0) {
        Write-Host 'Changes in this run: none (already in the wanted state).' -ForegroundColor Cyan
    } else {
        Write-Host 'Changes in this run:' -ForegroundColor Cyan
        foreach ($c in $script:Changes) { Write-Host "  - $c" }
    }

    Write-Host ''
    Write-Host 'Remaining manual items:' -ForegroundColor Cyan
    Write-Host '  - Targets must have Network Level Authentication (NLA) enabled. Standard RDP security is not supported.'
    Write-Host '  - Linked credentials need the username in DOMAIN\user form and the password. The gateway logs in with them.'
    Write-Host "  - Firewall: allow only this IIS host to reach target servers on TCP 3389. Do not open port $Port."
    Write-Host '  - To rotate the provisioner key, run this script with -ForceKey (the app pool is recycled unless -SkipAppConfig).'
    Write-Host "  - Keep $(Join-Path $script:KeyDirectory 'gateway-provisioner.key') on this server only. Anyone with it can make the gateway accept connections."
    if ($script:RebootNeeded) {
        Write-Status -Tag 'warn' -Message 'reboot the server: the MSI asked for it'
    }
    if ($SkipAppConfig -and $ForceKey) {
        Write-Status -Tag 'warn' -Message 'the new key was made but -SkipAppConfig was given: recycle the SatuVault app pool, or SatuVault keeps signing with the old key'
    }
}

# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------

if ($Identity -eq 'Custom' -and $null -eq $Credential) {
    Stop-Install -Message '-Identity Custom needs -Credential' -Fix 'pass -Credential (Get-Credential DOMAIN\account)'
}
if ($Identity -ne 'Custom' -and $null -ne $Credential) {
    Stop-Install -Message '-Credential is only valid with -Identity Custom' -Fix 'remove -Credential or set -Identity Custom'
}
$AppPath = '/' + $AppPath.Trim('/')
if ($AppPath -notmatch '^/[A-Za-z0-9_\-/]+$') {
    Stop-Install -Message "-AppPath '$AppPath' is not a simple application alias" -Fix 'use something like /satuvault'
}

Write-Step '1. Prerequisites'
Test-Prerequisite
Test-GatewayPort

Write-Step '2. Gateway service'
Install-GatewayService

Write-Step '3. Provisioner key'
Invoke-GatewayKey

Write-Step '4. Gateway config'
Write-GatewayConfig

Write-Step '5. Restart gateway and health check'
Restart-GatewayService

Write-Step '6. SatuVault config and app pool'
if ($SkipAppConfig) {
    Write-Status -Tag 'skip' -Message '-SkipAppConfig given: appsettings.Production.json and the app pool are not changed'
} else {
    Set-SatuVaultGatewayConfig
    Restart-AppPoolSafe
}

Write-Step '7. Summary'
Write-Summary

Write-Status -Tag 'ok' -Message 'gateway install or repair finished'
