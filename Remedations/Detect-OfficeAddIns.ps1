<#PSScriptInfo
.VERSION        1.0.0
.GUID           feedbeef-beef-4dad-beef-000000000011
.AUTHOR         @MrTbone_se (T-bone Granheden)
.COPYRIGHT      (c) 2026 T-bone Granheden. MIT License - free to use with attribution.
.TAGS           Intune Remediation Office AddIns Inventory M365Apps
.LICENSEURI     https://opensource.org/licenses/MIT
.PROJECTURI     https://github.com/Mr-Tbone/Intune
.RELEASENOTES
    1.0.0 2026-09-10 Initial version
#>

<#
.SYNOPSIS
    Detection script that inventories the Office add-ins actually present on a device.

.DESCRIPTION
    Enumerates COM/VSTO add-ins and web add-in registrations from the registry for all Office
    applications, for both the machine hive and every loaded/loadable user hive. This is the only
    reliable way to see add-ins that users installed themselves outside centralized deployment.
    Run as an Intune remediation detection script in SYSTEM context, output is written as JSON to
    stdout so it can be collected from the "Pre-remediation detection output" column.
    Note that Intune truncates the output column at 2048 characters, use -OutputPath or a Log
    Analytics ingestion for the full inventory.

.EXAMPLE
    .\Detect-OfficeAddIns.ps1
    Writes the add-in inventory as JSON to stdout and exits with 0.

.EXAMPLE
    .\Detect-OfficeAddIns.ps1 -OutputPath "C:\ProgramData\AddInInventory.json" -IncludeDisabled
    Saves the full inventory including add-ins with LoadBehavior 0 to a file.
#>

[CmdletBinding()]
param (
    # Optional file path where the full inventory is saved as JSON
    [Parameter()][string]$OutputPath,

    # Include add-ins that are registered but never loaded (LoadBehavior 0)
    [Parameter()][switch]$IncludeDisabled,

    # Emit a compact summary string instead of full JSON, useful for the Intune output column
    [Parameter()][switch]$Summary
)

$ErrorActionPreference = 'SilentlyContinue'

$officeApps = @('Word', 'Excel', 'PowerPoint', 'Outlook', 'OneNote', 'Access', 'Publisher', 'Project', 'Visio', 'MSProject')
$loadBehaviorMap = @{
    0 = 'Disconnected (disabled)'
    1 = 'Connected, load on demand'
    2 = 'Load at startup (currently unloaded)'
    3 = 'Load at startup (connected)'
    8 = 'Load on demand (unloaded)'
    9 = 'Load on demand'
    16 = 'Load first time, then on demand'
}

function Get-UserHives {
    # Maps each local profile to its registry hive, loading unloaded hives temporarily
    $profiles = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' |
        ForEach-Object {
            [PSCustomObject]@{
                Sid  = Split-Path $_.Name -Leaf
                Path = (Get-ItemProperty $_.PSPath).ProfileImagePath
            }
        } | Where-Object { $_.Sid -match '^S-1-12-1-|^S-1-5-21-' -and $_.Path }

    foreach ($profile in $profiles) {
        $loaded = Test-Path "Registry::HKEY_USERS\$($profile.Sid)"
        $datFile = Join-Path $profile.Path 'NTUSER.DAT'
        if (-not $loaded -and (Test-Path $datFile)) {
            $null = reg.exe load "HKU\$($profile.Sid)" $datFile 2>&1
            $mounted = Test-Path "Registry::HKEY_USERS\$($profile.Sid)"
        }
        else { $mounted = $loaded }
        if ($mounted) {
            [PSCustomObject]@{
                Sid          = $profile.Sid
                User         = Split-Path $profile.Path -Leaf
                Root         = "Registry::HKEY_USERS\$($profile.Sid)"
                WasUnloaded  = (-not $loaded)
            }
        }
    }
}

function Get-AddInsFromRoot {
    param (
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Scope,
        [string]$User = 'Machine'
    )
    $results = @()
    foreach ($app in $officeApps) {
        foreach ($basePath in @("$Root\Software\Microsoft\Office\$app\Addins",
                                "$Root\Software\WOW6432Node\Microsoft\Office\$app\Addins")) {
            if (-not (Test-Path $basePath)) { continue }
            foreach ($key in Get-ChildItem -Path $basePath) {
                $props = Get-ItemProperty -Path $key.PSPath
                $loadBehavior = $props.LoadBehavior
                if (-not $IncludeDisabled -and $loadBehavior -eq 0) { continue }

                $progId = Split-Path $key.Name -Leaf
                $results += [PSCustomObject]@{
                    ComputerName     = $env:COMPUTERNAME
                    Scope            = $Scope
                    User             = $User
                    Product          = $app
                    AddInType        = if ($props.Manifest) { 'VSTO' } else { 'COM' }
                    ProgId           = $progId
                    FriendlyName     = $props.FriendlyName
                    Description      = $props.Description
                    LoadBehavior     = $loadBehavior
                    LoadBehaviorText = $loadBehaviorMap[[int]$loadBehavior]
                    Manifest         = $props.Manifest
                    CommandLineSafe  = $props.CommandLineSafe
                }
            }
        }

        # Web add-ins (Office Store / sideloaded) register their manifest cache under WEF
        foreach ($version in @('16.0', '15.0')) {
            $wefPath = "$Root\Software\Microsoft\Office\$version\WEF\Developer"
            if (Test-Path $wefPath) {
                foreach ($key in Get-ChildItem -Path $wefPath) {
                    $props = Get-ItemProperty -Path $key.PSPath
                    $results += [PSCustomObject]@{
                        ComputerName     = $env:COMPUTERNAME
                        Scope            = $Scope
                        User             = $User
                        Product          = 'M365Apps (Web add-in)'
                        AddInType        = 'WebAddIn-Sideloaded'
                        ProgId           = Split-Path $key.Name -Leaf
                        FriendlyName     = $props.DisplayName
                        Description      = $props.UseDirectDebugger
                        LoadBehavior     = $null
                        LoadBehaviorText = 'Sideloaded'
                        Manifest         = $props.'(default)'
                        CommandLineSafe  = $null
                    }
                }
            }
        }
    }

    # Add-ins the user or Office disabled after a crash
    foreach ($version in @('16.0', '15.0')) {
        foreach ($app in $officeApps) {
            $disabledPath = "$Root\Software\Microsoft\Office\$version\$app\Resiliency\DisabledItems"
            if (Test-Path $disabledPath) {
                $props = Get-ItemProperty -Path $disabledPath
                foreach ($name in ($props.PSObject.Properties.Name | Where-Object { $_ -notlike 'PS*' })) {
                    $results += [PSCustomObject]@{
                        ComputerName     = $env:COMPUTERNAME
                        Scope            = $Scope
                        User             = $User
                        Product          = $app
                        AddInType        = 'DisabledItem'
                        ProgId           = $name
                        FriendlyName     = $null
                        Description      = 'Blocked by Office resiliency'
                        LoadBehavior     = 0
                        LoadBehaviorText = 'Hard disabled by Office'
                        Manifest         = $null
                        CommandLineSafe  = $null
                    }
                }
            }
        }
    }
    return $results
}

$inventory = @()
$inventory += Get-AddInsFromRoot -Root 'Registry::HKEY_LOCAL_MACHINE' -Scope 'Machine'

foreach ($hive in Get-UserHives) {
    $inventory += Get-AddInsFromRoot -Root $hive.Root -Scope 'User' -User $hive.User
    if ($hive.WasUnloaded) {
        [gc]::Collect()
        $null = reg.exe unload "HKU\$($hive.Sid)" 2>&1
    }
}

if ($OutputPath) {
    $inventory | ConvertTo-Json -Depth 3 | Out-File -FilePath $OutputPath -Encoding UTF8 -Force
}

if ($Summary) {
    $grouped = $inventory | Group-Object Product | ForEach-Object { "$($_.Name)=$($_.Count)" }
    Write-Output ("AddIns: {0} | {1}" -f $inventory.Count, ($grouped -join '; '))
}
else {
    Write-Output ($inventory | ConvertTo-Json -Depth 3 -Compress)
}
exit 0
