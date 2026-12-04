#Requires -RunAsAdministrator

<#
.SYNOPSIS
Idempotently installs or repairs SatuVault as an application under an existing IIS site.

.DESCRIPTION
Checks the IIS prerequisites (ASP.NET Core Module V2 from the ASP.NET Core Hosting Bundle and the
Microsoft.AspNetCore.App 10 shared runtime), validates the published folder and
appsettings.Production.json (values are never printed), creates or updates the application pool
and the application, sets folder ACLs, creates the master key only when none exists, edits
web.config, recycles the pool and runs smoke checks.

An existing master.key is never deleted or overwritten. Re-running the script is safe.

Run it as Administrator on the IIS server. Windows PowerShell 5.1 is recommended. PowerShell 7 is
accepted, but the WebAdministration module is only supported from 5.1.

.PARAMETER SiteName
Name of the existing IIS site, for example "Default Web Site".

.PARAMETER AppPath
IIS application alias under the site. Default "/satuvault".

.PARAMETER AppDir
Folder that contains the published SatuVault.exe and web.config directly. Default "D:\apps\satuvault".

.PARAMETER PoolName
Application pool name. Default "SatuVault".

.PARAMETER Identity
ApplicationPoolIdentity (default), NetworkService, or Custom. Custom requires -Credential.

.PARAMETER Credential
Domain service account for -Identity Custom. It is used as the pool identity, for the folder ACLs,
and to run "init" so the master key is bound to that account (DPAPI user scope).

.PARAMETER HttpsProxy
Optional outbound proxy URL, written to web.config as HTTPS_PROXY. Also used by the outbound check.

.PARAMETER NoProxy
Optional NO_PROXY value, written to web.config as NO_PROXY.

.PARAMETER BackupPath
Where "init" writes the passphrase-protected key backup. Required only when no master.key exists yet
and -SkipInit is not set. The file must not already exist.

.PARAMETER SkipInit
Do not create a master key, even if none exists.

.PARAMETER EnableStdoutLog
Turn on aspNetCore stdout logging in web.config. Turn it off again afterwards.

.PARAMETER ForceTls12
Write Entra__ForceTls12=true into web.config so the app uses TLS 1.2 only for its calls to Microsoft
sign-in. Use it when the stdout log shows IDX20803 with error 10054 while curl.exe to
login.microsoftonline.com works. Leaving it out keeps an existing value.

.EXAMPLE
.\Install-SatuVault.ps1 -SiteName "Default Web Site" -AppPath /satuvault -AppDir D:\apps\satuvault -Identity NetworkService -EnableStdoutLog

.EXAMPLE
$cred = Get-Credential CORP\svc-satuvault
.\Install-SatuVault.ps1 -SiteName "Default Web Site" -Identity Custom -Credential $cred -BackupPath E:\offline\satuvault-key-backup.json

.EXAMPLE
.\Install-SatuVault.ps1 -SiteName "Default Web Site" -Identity ApplicationPoolIdentity -BackupPath E:\offline\satuvault-key-backup.json -HttpsProxy http://proxy.example.local:8080 -NoProxy localhost,127.0.0.1

.EXAMPLE
.\Install-SatuVault.ps1 -SiteName "Default Web Site" -AppPath /satuvault -AppDir D:\apps\satuvault -Identity NetworkService -ForceTls12
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SiteName,

    [string]$AppPath = '/satuvault',

    [string]$AppDir = 'D:\apps\satuvault',

    [string]$PoolName = 'SatuVault',

    [ValidateSet('ApplicationPoolIdentity', 'NetworkService', 'Custom')]
    [string]$Identity = 'ApplicationPoolIdentity',

    [System.Management.Automation.PSCredential]$Credential,

    [string]$HttpsProxy,

    [string]$NoProxy,

    [string]$BackupPath,

    [switch]$SkipInit,

    [switch]$EnableStdoutLog,

    [switch]$ForceTls12
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:SmokeFailures = 0
$script:AppDirFull = [System.IO.Path]::GetFullPath($AppDir).TrimEnd('\')
$script:KeyDirectory = $null
$script:SettingsPath = Join-Path $script:AppDirFull 'appsettings.Production.json'
$script:TenantId = $null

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

# ----------------------------------------------------------------------------
# Generic helpers
# ----------------------------------------------------------------------------

function Test-SamePath {
    param([string]$A, [string]$B)
    if ([string]::IsNullOrEmpty($A) -or [string]::IsNullOrEmpty($B)) { return $false }
    return ([System.IO.Path]::GetFullPath($A).TrimEnd('\') -eq [System.IO.Path]::GetFullPath($B).TrimEnd('\'))
}

function Test-IsInside {
    param([string]$Child, [string]$Parent)
    $c = $Child.TrimEnd('\') + '\'
    $p = $Parent.TrimEnd('\') + '\'
    return $c.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase)
}

function Resolve-KeyDirectory {
    # Mirrors Program.cs: Path.GetFullPath(KeyDirectory, ContentRootPath)
    param([string]$Value, [string]$BaseDir)
    if ([System.IO.Path]::IsPathRooted($Value)) { return [System.IO.Path]::GetFullPath($Value) }
    return [System.IO.Path]::GetFullPath((Join-Path $BaseDir $Value))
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

function Set-IisSetting {
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [switch]$Secret
    )
    if ($Secret) {
        Set-ItemProperty -Path $Path -Name $Name -Value $Value
        Write-Status -Tag 'ok' -Message "$Path $Name set (value not shown)"
        return
    }
    $current = Get-IisValue -Path $Path -Name $Name
    if ("$current" -eq "$Value") {
        Write-Status -Tag 'skip' -Message "$Path $Name already $Value"
        return
    }
    Set-ItemProperty -Path $Path -Name $Name -Value $Value
    Write-Status -Tag 'ok' -Message "$Path $Name = $Value"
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
        Stop-Install -Message "icacls failed on $($Arguments[0]) (exit $code): $($out -join ' ')" -Fix 'run as Administrator and check that the folder exists and the account name is correct'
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

# ----------------------------------------------------------------------------
# Step 1: prerequisites
# ----------------------------------------------------------------------------

function Test-Prerequisite {
    $hint = 'install dotnet-hosting-10.0.x-win.exe (Hosting Bundle, not the plain runtime), then iisreset'

    $aspNetCoreModule = Join-Path $env:ProgramFiles 'IIS\Asp.Net Core Module\V2\aspnetcorev2.dll'
    $schema = Join-Path $env:windir 'System32\inetsrv\config\schema\aspnetcore_schema_v2.xml'
    if (-not (Test-Path -LiteralPath $aspNetCoreModule) -or -not (Test-Path -LiteralPath $schema)) {
        Stop-Install -Message 'ASP.NET Core Module V2 is not installed (aspnetcorev2.dll or aspnetcore_schema_v2.xml missing)' -Fix $hint
    }
    Write-Status -Tag 'ok' -Message 'ASP.NET Core Module V2 found'

    $runtimes = @()
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $runtimes = @(& dotnet --list-runtimes 2>$null)
    } catch {
        $runtimes = @()
    } finally {
        $ErrorActionPreference = $prev
    }
    if (-not ($runtimes | Where-Object { $_ -like 'Microsoft.AspNetCore.App 10.*' })) {
        Stop-Install -Message 'Microsoft.AspNetCore.App 10.x runtime not found (dotnet --list-runtimes)' -Fix $hint
    }
    Write-Status -Tag 'ok' -Message 'Microsoft.AspNetCore.App 10.x runtime found'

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

    # Browser SSH sessions need the IIS WebSocket Protocol. The script doesn't install features,
    # so only report it; RDP download and the rest of the app work without it.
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
        Write-Status -Tag 'ok' -Message 'IIS WebSocket Protocol installed (browser SSH)'
    } elseif ($webSockets -eq $false) {
        Write-Status -Tag 'warn' -Message 'IIS WebSocket Protocol is not installed: browser SSH sessions will not work. Fix: Server: Install-WindowsFeature Web-WebSockets; client OS: Enable-WindowsOptionalFeature -Online -FeatureName IIS-WebSockets -All; then iisreset (docs/DEPLOY-IIS.md, Browser SSH)'
    } else {
        Write-Status -Tag 'warn' -Message 'could not check the IIS WebSocket Protocol feature; browser SSH needs Web-WebSockets (IIS-WebSockets on client Windows)'
    }
}

# ----------------------------------------------------------------------------
# Step 2: app folder and settings
# ----------------------------------------------------------------------------

function Test-AppFolder {
    if (-not (Test-Path -LiteralPath (Join-Path $script:AppDirFull 'SatuVault.exe')) -or
        -not (Test-Path -LiteralPath (Join-Path $script:AppDirFull 'web.config'))) {
        Stop-Install -Message "SatuVault.exe and web.config must sit directly in $script:AppDirFull" -Fix 'point -AppDir at the publish output folder itself (remove a nested publish\ folder)'
    }
    Write-Status -Tag 'ok' -Message "SatuVault.exe and web.config found in $script:AppDirFull"

    if (-not (Test-Path -LiteralPath $script:SettingsPath)) {
        Stop-Install -Message 'appsettings.Production.json is missing' -Fix 'create it as described in docs/DEPLOY-IIS.md section 2'
    }

    $settings = $null
    try {
        $settings = Get-Content -LiteralPath $script:SettingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Stop-Install -Message 'appsettings.Production.json is not valid JSON' -Fix 'fix the JSON syntax in appsettings.Production.json (values are not printed)'
    }

    $required = @('ConnectionStrings.App', 'Entra.TenantId', 'Entra.ClientId', 'Entra.ClientSecret', 'SatuVault.KeyDirectory')
    $missing = @()
    foreach ($key in $required) {
        $v = [string](Get-SettingValue -Root $settings -Path $key)
        if ([string]::IsNullOrWhiteSpace($v) -or $v -match 'CHANGE_ME') { $missing += $key }
    }
    if ($missing.Count -gt 0) {
        Stop-Install -Message ('appsettings.Production.json has empty or placeholder values: ' + ($missing -join ', ')) -Fix 'fill in these keys (values are not printed)'
    }
    Write-Status -Tag 'ok' -Message 'appsettings.Production.json has the required keys (values not shown)'

    $script:TenantId = [string](Get-SettingValue -Root $settings -Path 'Entra.TenantId')

    $keyDirRaw = [string](Get-SettingValue -Root $settings -Path 'SatuVault.KeyDirectory')
    $script:KeyDirectory = Resolve-KeyDirectory -Value $keyDirRaw -BaseDir $script:AppDirFull
    if (Test-IsInside -Child $script:KeyDirectory -Parent $script:AppDirFull) {
        Stop-Install -Message "KeyDirectory resolves inside AppDir ($script:KeyDirectory)" -Fix 'set SatuVault:KeyDirectory to a folder outside the site, e.g. D:\apps\satuvault-keys'
    }
    Write-Status -Tag 'ok' -Message "KeyDirectory resolves to $script:KeyDirectory (outside AppDir)"

    $admin = [string](Get-SettingValue -Root $settings -Path 'ConnectionStrings.Admin')
    if ([string]::IsNullOrWhiteSpace($admin)) {
        Write-Status -Tag 'ok' -Message 'no ConnectionStrings.Admin left in appsettings'
    } else {
        Write-Status -Tag 'warn' -Message 'ConnectionStrings.Admin is still set; remove it after migrate (docs/DEPLOY-IIS.md section 2)'
    }

    $masterKey = Join-Path $script:KeyDirectory 'master.key'
    if (-not (Test-Path -LiteralPath $masterKey) -and -not $SkipInit) {
        if ([string]::IsNullOrEmpty($BackupPath)) {
            Stop-Install -Message 'no master.key exists and -BackupPath was not given' -Fix 'pass -BackupPath E:\offline\satuvault-key-backup.json (or -SkipInit)'
        }
        if (Test-Path -LiteralPath $BackupPath) {
            Stop-Install -Message "backup file $BackupPath already exists" -Fix 'choose a new -BackupPath so an earlier key backup is not overwritten'
        }
        $backupDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($BackupPath))
        if (-not (Test-Path -LiteralPath $backupDir)) {
            Stop-Install -Message "backup folder $backupDir does not exist" -Fix 'create the folder or choose another -BackupPath'
        }
    }
}

# ----------------------------------------------------------------------------
# Step 3: application pool
# ----------------------------------------------------------------------------

function Set-AppPoolConfig {
    $poolPath = "IIS:\AppPools\$PoolName"
    if (-not (Test-Path -Path $poolPath)) {
        New-WebAppPool -Name $PoolName | Out-Null
        Write-Status -Tag 'ok' -Message "created application pool $PoolName"
    } else {
        Write-Status -Tag 'skip' -Message "application pool $PoolName exists"
    }

    Set-IisSetting -Path $poolPath -Name 'managedRuntimeVersion' -Value ''
    Set-IisSetting -Path $poolPath -Name 'enable32BitAppOnWin64' -Value $false
    Set-IisSetting -Path $poolPath -Name 'processModel.loadUserProfile' -Value $true
    Set-IisSetting -Path $poolPath -Name 'processModel.idleTimeout' -Value ([TimeSpan]::Zero)

    switch ($Identity) {
        'ApplicationPoolIdentity' {
            Set-IisSetting -Path $poolPath -Name 'processModel.identityType' -Value 'ApplicationPoolIdentity'
        }
        'NetworkService' {
            Set-IisSetting -Path $poolPath -Name 'processModel.identityType' -Value 'NetworkService'
        }
        'Custom' {
            Set-IisSetting -Path $poolPath -Name 'processModel.identityType' -Value 'SpecificUser'
            Set-IisSetting -Path $poolPath -Name 'processModel.userName' -Value $Credential.UserName
            Set-IisSetting -Path $poolPath -Name 'processModel.password' -Value $Credential.GetNetworkCredential().Password -Secret
        }
    }
}

# ----------------------------------------------------------------------------
# Step 4: application
# ----------------------------------------------------------------------------

function Set-AppApplication {
    if (-not (Test-Path -Path "IIS:\Sites\$SiteName")) {
        Stop-Install -Message "IIS site '$SiteName' not found" -Fix 'use the exact site name (Get-Website lists them)'
    }

    # Warn about the same alias pointing at another folder in other sites.
    foreach ($site in @(Get-Website)) {
        if ($site.Name -eq $SiteName) { continue }
        foreach ($other in @(Get-WebApplication -Site $site.Name)) {
            if ($other.path -eq $AppPath -and -not (Test-SamePath $other.PhysicalPath $script:AppDirFull)) {
                Write-Status -Tag 'warn' -Message "site '$($site.Name)' already has $AppPath pointing at $($other.PhysicalPath)"
            }
        }
    }

    $app = $null
    foreach ($candidate in @(Get-WebApplication -Site $SiteName)) {
        if ($candidate.path -eq $AppPath) { $app = $candidate }
    }

    if ($null -eq $app) {
        $alias = $AppPath.TrimStart('/')
        New-WebApplication -Site $SiteName -Name $alias -PhysicalPath $script:AppDirFull -ApplicationPool $PoolName | Out-Null
        Write-Status -Tag 'ok' -Message "created application $AppPath under '$SiteName'"
        return
    }

    $appPsPath = "IIS:\Sites\$SiteName$AppPath"
    Set-IisSetting -Path $appPsPath -Name 'physicalPath' -Value $script:AppDirFull
    Set-IisSetting -Path $appPsPath -Name 'applicationPool' -Value $PoolName
}

# ----------------------------------------------------------------------------
# Step 5: folder permissions
# ----------------------------------------------------------------------------

function Set-FolderAcl {
    $acct = Get-AccountName

    Invoke-Icacls -Arguments @($script:AppDirFull, '/grant:r', "${acct}:(OI)(CI)RX")
    Write-Status -Tag 'ok' -Message "AppDir: $acct read and execute"

    $logsDir = Join-Path $script:AppDirFull 'logs'
    if (-not (Test-Path -LiteralPath $logsDir)) {
        New-Item -ItemType Directory -Path $logsDir | Out-Null
        Write-Status -Tag 'ok' -Message "created $logsDir"
    } else {
        Write-Status -Tag 'skip' -Message "$logsDir exists"
    }
    Invoke-Icacls -Arguments @($logsDir, '/grant:r', "${acct}:(OI)(CI)M")
    Write-Status -Tag 'ok' -Message "logs: $acct modify"

    if (-not (Test-Path -LiteralPath $script:KeyDirectory)) {
        New-Item -ItemType Directory -Path $script:KeyDirectory | Out-Null
        Write-Status -Tag 'ok' -Message "created $script:KeyDirectory"
    } else {
        Write-Status -Tag 'skip' -Message "$script:KeyDirectory exists"
    }
    Invoke-Icacls -Arguments @($script:KeyDirectory, '/inheritance:r', '/grant:r', "${acct}:(OI)(CI)M", '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F')
    Write-Status -Tag 'ok' -Message "KeyDirectory: $acct modify, Administrators and SYSTEM full control, inheritance off"

    Invoke-Icacls -Arguments @($script:SettingsPath, '/inheritance:r', '/grant:r', "${acct}:R", '*S-1-5-32-544:F', '*S-1-5-18:F')
    Write-Status -Tag 'ok' -Message 'appsettings.Production.json: read for app account, Administrators and SYSTEM full control, inheritance off'
}

# ----------------------------------------------------------------------------
# Step 6: master key
# ----------------------------------------------------------------------------

function Invoke-KeyInit {
    $masterKey = Join-Path $script:KeyDirectory 'master.key'
    if (Test-Path -LiteralPath $masterKey) {
        Write-Status -Tag 'skip' -Message 'existing master key kept (never overwritten)'
        return
    }
    if ($SkipInit) {
        Write-Status -Tag 'skip' -Message '-SkipInit given and no master key exists; run init before starting the app'
        return
    }

    $exe = Join-Path $script:AppDirFull 'SatuVault.exe'

    if ($Identity -eq 'Custom') {
        # Run init as the service account so the DPAPI user-scope key binds to it. Environment variables are
        # not passed through Start-Process -Credential, so set ASPNETCORE_ENVIRONMENT inside cmd.
        $cmdLine = '/k "cd /d "{0}" && set "ASPNETCORE_ENVIRONMENT=Production" && "{1}" init --protection dpapi-user --backup "{2}" & echo. & echo Copy the one-time setup token shown above, then close this window. & pause"' -f $script:AppDirFull, $exe, $BackupPath
        Write-Status -Tag 'warn' -Message "a console window opens as $($Credential.UserName): enter the backup passphrase there and copy the setup token"
        Start-Process -FilePath 'cmd.exe' -ArgumentList $cmdLine -Credential $Credential -WorkingDirectory $script:AppDirFull -Wait
    } else {
        $previousEnv = $env:ASPNETCORE_ENVIRONMENT
        $env:ASPNETCORE_ENVIRONMENT = 'Production'
        try {
            Push-Location $script:AppDirFull
            try {
                & $exe init --protection dpapi-machine --backup $BackupPath
                $code = $LASTEXITCODE
            } finally {
                Pop-Location
            }
            if ($code -ne 0) {
                Stop-Install -Message "SatuVault.exe init failed (exit $code)" -Fix 'read the message above; the key was not created'
            }
        } finally {
            $env:ASPNETCORE_ENVIRONMENT = $previousEnv
        }
    }

    if (-not (Test-Path -LiteralPath $masterKey)) {
        Stop-Install -Message "master.key was not created at $masterKey" -Fix 'check the init output above and the folder ACLs'
    }
    Write-Status -Tag 'ok' -Message 'master key created; the one-time setup token was printed by init (not stored by this script)'
    Write-Status -Tag 'warn' -Message "move the key backup off this server: $BackupPath (keep the passphrase separately)"
}

# ----------------------------------------------------------------------------
# Step 7: web.config
# ----------------------------------------------------------------------------

function Set-EnvVariableEntry {
    param($Doc, $Container, [string]$Name, [string]$Value)
    $entry = $null
    foreach ($child in @($Container.ChildNodes)) {
        if ($child -is [System.Xml.XmlElement] -and $child.GetAttribute('name') -eq $Name) { $entry = $child }
    }
    if ($null -eq $entry) {
        $entry = $Doc.CreateElement('environmentVariable')
        $entry.SetAttribute('name', $Name)
        $entry.SetAttribute('value', $Value)
        $Container.AppendChild($entry) | Out-Null
        return 'added'
    }
    if ($entry.GetAttribute('value') -eq $Value) { return 'unchanged' }
    $entry.SetAttribute('value', $Value)
    return 'updated'
}

function Set-WebConfigSetting {
    $wcPath = Join-Path $script:AppDirFull 'web.config'
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.Load($wcPath)

    $node = $doc.SelectSingleNode('/configuration/location/system.webServer/aspNetCore')
    if ($null -eq $node) {
        Stop-Install -Message 'aspNetCore element not found in web.config' -Fix 'restore web.config from the publish output'
    }

    $changed = $false

    $wantLog = 'false'
    if ($EnableStdoutLog) { $wantLog = 'true' }
    if ($node.GetAttribute('stdoutLogEnabled') -ne $wantLog) {
        $node.SetAttribute('stdoutLogEnabled', $wantLog)
        $changed = $true
        Write-Status -Tag 'ok' -Message "web.config stdoutLogEnabled = $wantLog"
    } else {
        Write-Status -Tag 'skip' -Message "web.config stdoutLogEnabled already $wantLog"
    }

    $wanted = @()
    if (-not [string]::IsNullOrEmpty($HttpsProxy)) { $wanted += @{ Name = 'HTTPS_PROXY'; Value = $HttpsProxy } }
    if (-not [string]::IsNullOrEmpty($NoProxy)) { $wanted += @{ Name = 'NO_PROXY'; Value = $NoProxy } }
    if ($ForceTls12) { $wanted += @{ Name = 'Entra__ForceTls12'; Value = 'true' } }

    if ($wanted.Count -gt 0) {
        $envNode = $node.SelectSingleNode('environmentVariables')
        if ($null -eq $envNode) {
            $envNode = $doc.CreateElement('environmentVariables')
            $node.AppendChild($envNode) | Out-Null
        }
        foreach ($w in $wanted) {
            $result = Set-EnvVariableEntry -Doc $doc -Container $envNode -Name $w.Name -Value $w.Value
            if ($result -eq 'unchanged') {
                Write-Status -Tag 'skip' -Message "web.config $($w.Name) already set (value not shown)"
            } else {
                $changed = $true
                Write-Status -Tag 'ok' -Message "web.config $($w.Name) $result (value not shown)"
            }
        }
    }

    if ($changed) {
        $settings = New-Object System.Xml.XmlWriterSettings
        $settings.Encoding = New-Object System.Text.UTF8Encoding($false)
        $settings.Indent = $false
        $writer = [System.Xml.XmlWriter]::Create($wcPath, $settings)
        try {
            $doc.Save($writer)
        } finally {
            $writer.Close()
        }
    }
}

# ----------------------------------------------------------------------------
# Step 8: recycle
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

# ----------------------------------------------------------------------------
# Step 9: smoke checks
# ----------------------------------------------------------------------------

function Test-Outbound {
    $url = "https://login.microsoftonline.com/$script:TenantId/v2.0/.well-known/openid-configuration"
    $oldProtocol = [System.Net.ServicePointManager]::SecurityProtocol
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = $oldProtocol -bor [System.Net.SecurityProtocolType]::Tls12
        $params = @{ Uri = $url; UseBasicParsing = $true; TimeoutSec = 30 }
        if (-not [string]::IsNullOrEmpty($HttpsProxy)) { $params['Proxy'] = $HttpsProxy }
        $r = Invoke-WebRequest @params
        Write-Status -Tag 'ok' -Message "outbound HTTPS to Microsoft sign-in metadata works from this console (HTTP $([int]$r.StatusCode))"
        if ([string]::IsNullOrEmpty($HttpsProxy)) { Test-DirectOutbound -Url $url }
    } catch {
        $script:SmokeFailures++
        Write-Status -Tag 'FAIL' -Message "outbound HTTPS to login.microsoftonline.com failed from this console: $($_.Exception.Message). Fix: check -HttpsProxy/-NoProxy, the firewall, and TLS inspection"
    } finally {
        [System.Net.ServicePointManager]::SecurityProtocol = $oldProtocol
    }
}

function Get-CurlExe {
    $curl = Join-Path $env:windir 'System32\curl.exe'
    if (Test-Path -LiteralPath $curl) { return $curl }
    return $null
}

function Test-DirectOutbound {
    # The console may reach the internet only through the logged-in user's proxy settings, which the
    # app pool account does not have. Repeat the request with no proxy, the way the app pool makes it.
    param([string]$Url)
    $curl = Get-CurlExe
    if ($null -eq $curl) { return }
    $consoleProxy = $null
    try {
        $p = [System.Net.WebRequest]::GetSystemWebProxy().GetProxy([Uri]$Url)
        if ($p.Host -ne ([Uri]$Url).Host) { $consoleProxy = $p.GetLeftPart([System.UriPartial]::Authority) }
    } catch { $consoleProxy = $null }

    $code = & $curl -s -o NUL --max-time 20 --noproxy '*' -w '%{http_code}' $Url 2>$null
    if ($LASTEXITCODE -eq 0 -and $code -eq '200') {
        Write-Status -Tag 'ok' -Message 'outbound HTTPS to Microsoft sign-in also works with no proxy (as the app pool makes it)'
        return
    }
    $defaultExit = $LASTEXITCODE
    # Some firewalls reset the TLS 1.3 handshake but let TLS 1.2 through; -ForceTls12 covers that case.
    $code = & $curl -s -o NUL --max-time 20 --noproxy '*' --tls-max 1.2 -w '%{http_code}' $Url 2>$null
    if ($LASTEXITCODE -eq 0 -and $code -eq '200') {
        if ($ForceTls12) {
            Write-Status -Tag 'ok' -Message "outbound HTTPS to Microsoft sign-in works with TLS 1.2 and no proxy (TLS 1.3 failed, curl exit $defaultExit); -ForceTls12 is set, so the app uses TLS 1.2"
        } else {
            $script:SmokeFailures++
            Write-Status -Tag 'FAIL' -Message "outbound HTTPS to Microsoft sign-in fails with TLS 1.3 (curl exit $defaultExit) but works with TLS 1.2. Fix: rerun with -ForceTls12"
        }
        return
    }
    $script:SmokeFailures++
    $hint = if ($consoleProxy) { "this console goes through the proxy $consoleProxy. Rerun with -HttpsProxy $consoleProxy -NoProxy localhost,127.0.0.1" } else { 'find the corporate proxy (netsh winhttp show proxy, or the PAC file in Internet Options) and rerun with -HttpsProxy <proxy>' }
    Write-Status -Tag 'FAIL' -Message "outbound HTTPS to login.microsoftonline.com fails with no proxy (curl exit $LASTEXITCODE), so the app pool cannot reach it. Fix: $hint"
}

function Show-StdoutTail {
    $logs = Join-Path $script:AppDirFull 'logs'
    $latest = Get-ChildItem -LiteralPath $logs -Filter 'stdout_*.log' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($null -eq $latest) {
        Write-Status -Tag 'warn' -Message "no stdout_*.log in $logs; rerun with -EnableStdoutLog to capture the app error"
        return
    }
    $tail = @(Get-Content -LiteralPath $latest.FullName -Tail 40)
    # Redact anything that looks like a credential before printing.
    $safe = $tail | ForEach-Object { $_ -replace '(?i)(password|pwd|clientsecret)\s*[=:]\s*[^;,\s"]+', '$1=***' }
    Write-Host "--- tail of $($latest.Name) ---"
    $safe | ForEach-Object { Write-Host $_ }
    Write-Host '--- end of tail ---'
    if (($tail -join "`n") -match 'IDX20803') {
        $script:SmokeFailures++
        Write-Status -Tag 'FAIL' -Message 'IDX20803: the app cannot reach Microsoft sign-in. If curl.exe to login.microsoftonline.com works from this server, the firewall is likely resetting .NET''s TLS 1.3 handshake: rerun with -ForceTls12. Otherwise check -HttpsProxy, or ask the network team to allow this server -> login.microsoftonline.com:443'
    }
}

function Get-SiteHostName {
    # First host name on the site's HTTPS bindings, or $null when every binding has an empty host header.
    foreach ($b in @(Get-WebBinding -Name $SiteName -Protocol https -ErrorAction SilentlyContinue)) {
        $parts = ([string]$b.bindingInformation).Split(':')
        if ($parts.Count -ge 3 -and -not [string]::IsNullOrEmpty($parts[2])) { return $parts[2] }
    }
    return $null
}

function Test-LocalSite {
    # curl.exe (part of Windows) is sent straight to 127.0.0.1 with the binding's host name for SNI and no
    # proxy, so neither DNS, a load balancer nor the console's proxy settings get in the way.
    $siteHost = Get-SiteHostName
    if ([string]::IsNullOrEmpty($siteHost)) { $siteHost = 'localhost' }
    $url = "https://$siteHost$AppPath/"
    $curl = Get-CurlExe
    if ($null -eq $curl) {
        Write-Status -Tag 'warn' -Message "curl.exe not found; open $url in a browser on the server instead"
        return
    }
    $out = & $curl -s -k -o NUL --max-time 60 --noproxy '*' --resolve "${siteHost}:443:127.0.0.1" -w '%{http_code} %{redirect_url}' $url 2>$null
    if ($LASTEXITCODE -ne 0) {
        $script:SmokeFailures++
        Write-Status -Tag 'FAIL' -Message "no HTTP response from $url via 127.0.0.1 (curl exit $LASTEXITCODE). Fix: check the site's HTTPS binding on port 443 and that the pool is running"
        return
    }
    $code, $loc = ([string]$out).Split(' ', 2)
    if ($code -eq '302' -and $loc -match 'login\.microsoftonline\.com') {
        Write-Status -Tag 'ok' -Message "$url returned 302 to Microsoft sign-in"
    } else {
        $script:SmokeFailures++
        Write-Status -Tag 'FAIL' -Message "$url returned HTTP $code (expected 302 to login.microsoftonline.com). Fix: see the stdout tail below and docs/DEPLOY-IIS.md Troubleshooting"
        if ($code -eq '500') { Show-StdoutTail }
    }
}

# ----------------------------------------------------------------------------
# Step 10: summary
# ----------------------------------------------------------------------------

function Write-Summary {
    $hostName = Get-SiteHostName
    if ([string]::IsNullOrEmpty($hostName)) { $hostName = '<your-host>' }

    Write-Host ''
    Write-Host 'Register these in the Entra app registration (Web platform):' -ForegroundColor Cyan
    Write-Host "  Redirect URI:             https://$hostName$AppPath/signin-oidc"
    Write-Host "  Front-channel logout URL: https://$hostName$AppPath/signout-callback-oidc"
    if ($EnableStdoutLog) {
        Write-Status -Tag 'warn' -Message 'stdout logging is ON. Rerun without -EnableStdoutLog once you are done debugging.'
    }
    Write-Status -Tag 'warn' -Message 'keep the key backup and its passphrase off this server (docs/DEPLOY-IIS.md section 4)'
    Write-Status -Tag 'warn' -Message 'the script does not run MySQL setup or migrate; see docs/DEPLOY-IIS.md section 2'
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

Write-Step '2. App folder and settings'
Test-AppFolder

Write-Step '3. Application pool'
Set-AppPoolConfig

Write-Step '4. Application'
Set-AppApplication

Write-Step '5. Folder permissions'
Set-FolderAcl

Write-Step '6. Master key'
Invoke-KeyInit

Write-Step '7. web.config'
Set-WebConfigSetting

Write-Step '8. Recycle application pool'
Restart-AppPoolSafe

Write-Step '9. Smoke checks'
Test-Outbound
Test-LocalSite

Write-Step '10. Summary'
Write-Summary

if ($script:SmokeFailures -gt 0) {
    Write-Status -Tag 'FAIL' -Message "$script:SmokeFailures smoke check(s) failed; see the lines above"
    exit 1
}
Write-Status -Tag 'ok' -Message 'install or repair finished'
